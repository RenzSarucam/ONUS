"""Resolve production/acceptance templates with synthetic inputs, no daemon calls."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from check_acceptance import topology
from check_production_config import validate


def main():
    root = Path(__file__).resolve().parents[1]
    image = 'fixture@sha256:' + 'f' * 64
    with tempfile.TemporaryDirectory(prefix='onus-compose-') as directory:
        folder = Path(directory)
        signing, database, broker, admin = (secrets.token_hex(32) for _ in range(4))
        runtime = folder / 'runtime.env'
        runtime.write_text(f'SECRET_KEY={signing}\nDATABASE_URL=postgresql://onus:{database}@postgres:5432/onus\n'
                           f'REDIS_URL=redis://:{broker}@redis:6379/0\nSMTP_HOST=smtp.fixture.invalid\n')
        env = dict(os.environ, ONUS_RUNTIME_ENV_FILE=str(runtime),
                   ONUS_REGISTRY_FILE=str(root / 'backend/approved_targets.example.json'),
                   ONUS_HOST='onus.fixture.invalid', ONUS_TLS_EMAIL='operator@fixture.invalid',
                   ONUS_DB_PASSWORD=database, ONUS_DB_ADMIN_PASSWORD=admin, ONUS_REDIS_PASSWORD=broker)
        for role in ('APP', 'FRONTEND', 'POSTGRES', 'REDIS', 'INGRESS'):
            env[f'ONUS_{role}_IMAGE'] = image
        env['ONUS_ACCEPTANCE_PROJECT'] = 'onus-acceptance-config-only'
        env['ONUS_ACCEPTANCE_EMAIL'] = 'operator@fixture.invalid'
        for role in ('ADMIN_PASSWORD', 'DB_PASSWORD', 'REDIS_PASSWORD', 'SIGNING_KEY'):
            env[f'ONUS_ACCEPTANCE_{role}'] = secrets.token_hex(32)
        for role in ('APP', 'PG', 'REDIS', 'FRONT', 'MAIL', 'LAB'):
            env[f'ONUS_ACCEPTANCE_{role}_IMAGE'] = image
        env['SECRET_KEY'] = signing
        env['DATABASE_URL'] = f'postgresql://review:{database}@127.0.0.1:1/review'
        for filename in ('compose.yaml', 'compose.production.yaml', 'compose.acceptance.yaml'):
            result = subprocess.run(['docker', 'compose', '--env-file', str(runtime), '-f', str(root / filename),
                                     '--profile', 'lab', 'config', '--format', 'json'],
                                    env=env, capture_output=True, text=True, check=True)
            config = json.loads(result.stdout)
            if filename == 'compose.production.yaml':
                validate(config)
            elif filename == 'compose.acceptance.yaml':
                topology(config, env['ONUS_ACCEPTANCE_PROJECT'])
            print(f'{filename}: resolved and validated synthetic configuration')


if __name__ == '__main__':
    main()
