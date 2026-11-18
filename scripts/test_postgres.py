"""Run migrations and integration tests against a fresh, unpublished tmpfs database."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-image", default="onus-offline-review:local")
    parser.add_argument("--postgres-image", default="postgres:16-alpine")
    parser.add_argument("--redis-image", default="redis:7-alpine")
    parser.add_argument("--qa-deps", type=Path, help="Optional existing Linux test dependencies")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["POSTGRES_PASSWORD"] = secrets.token_hex(32)
    env["DATABASE_URL"] = f"postgresql://review:{env['POSTGRES_PASSWORD']}@127.0.0.1/review"
    env["SECRET_KEY"] = secrets.token_hex(32)
    pg = subprocess.check_output([
        "docker", "run", "--pull=never", "--detach", "--rm", "--network", "none",
        "--tmpfs", "/var/lib/postgresql/data:size=192m", "--memory", "512m", "--cpus", "1",
        "--pids-limit", "128", "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_USER=review",
        "-e", "POSTGRES_DB=review", args.postgres_image,
    ], env=env, text=True).strip()
    broker = None
    worker = None
    try:
        for _ in range(30):
            ready = subprocess.run(["docker", "exec", pg, "pg_isready", "-h", "127.0.0.1",
                                    "-U", "review", "-d", "review"], stdout=subprocess.DEVNULL)
            if ready.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("Disposable PostgreSQL failed its readiness check")

        env["REDISCLI_AUTH"] = secrets.token_hex(32)
        env["REDIS_URL"] = f"redis://:{env['REDISCLI_AUTH']}@127.0.0.1:6379/0"
        broker = subprocess.check_output([
            "docker", "run", "--pull=never", "--detach", "--rm", "--network", f"container:{pg}",
            "--tmpfs", "/data:size=16m", "--memory", "96m", "--pids-limit", "64",
            "-e", "REDISCLI_AUTH", args.redis_image, "sh", "-c",
            'exec redis-server --save "" --appendonly no --bind 127.0.0.1 --requirepass "$REDISCLI_AUTH"',
        ], env=env, text=True).strip()
        app = ["docker", "run", "--pull=never", "--rm", "--network", f"container:{pg}",
               "--read-only", "--tmpfs", "/tmp:size=192m", "--user", "1000:1000",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "768m",
               "--cpus", "2", "--pids-limit", "128", "-w", "/review", "-e", "SECRET_KEY",
               "-e", "DATABASE_URL", "-e", "REDIS_URL", "-e", "OPERATOR_EMAILS=operator@fixture.invalid",
               "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "ONUS_DISPOSABLE_DB_TEST=1"]
        for name in ("backend", "migrations", "alembic.ini"):
            app.extend(["--mount", f"type=bind,source={root / name},target=/review/{name},readonly"])
        path = "/review/backend"
        if args.qa_deps:
            deps = args.qa_deps.resolve(strict=True)
            app.extend(["--mount", f"type=bind,source={deps},target=/qa,readonly"])
            path += ":/qa"
        app.extend(["-e", f"PYTHONPATH={path}"])
        worker = subprocess.check_output([*app, "--detach", "--entrypoint", "celery", args.app_image,
                                          "-A", "tasks.celery_app", "worker", "--pool=solo",
                                          "--concurrency=1", "--without-mingle", "--without-gossip"],
                                         env=env, text=True).strip()
        app.extend(["--entrypoint", "python", args.app_image])
        subprocess.run([*app, "-m", "alembic", "upgrade", "head"], check=True, env=env)
        subprocess.run([*app, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "backend/tests/test_candidate_postgres.py"], check=True, env=env)
    finally:
        owned = [container for container in (worker, broker, pg) if container]
        subprocess.run(["docker", "stop", *owned], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main()
