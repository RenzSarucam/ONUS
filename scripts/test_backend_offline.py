"""Run backend acceptance regressions with Python TCP limited to test-owned loopback listeners."""
import os
import argparse
from pathlib import Path
import secrets
import sys
from weakref import WeakSet


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--without-node-fixture', action='store_true', help='Python-only QA image; native PostgreSQL CI covers storage separately')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    os.chdir(root)
    sys.path.insert(0, str(root / "backend"))
    password = secrets.token_hex(32)
    os.environ.update(SECRET_KEY=secrets.token_hex(32), REQUIRE_AUTH="true", OPERATOR_EMAILS="operator@fixture.invalid",
                      DATABASE_URL=f"postgresql://review:{password}@127.0.0.1:1/review",
                      REDIS_URL=f"redis://:{password}@127.0.0.1:1/0", ONUS_DISPOSABLE_DB_TEST="0")
    import pytest
    listeners = WeakSet()
    def guard(event, args):
        if event == "socket.getaddrinfo" and args[0] not in ("127.0.0.1", "::1"):
            raise RuntimeError("External DNS disabled in offline suite")
        if event == "socket.bind":
            sock, addr = args
            if not isinstance(addr, tuple) or addr[0] not in ("127.0.0.1", "::1") or addr[1] != 0:
                raise RuntimeError("Expected an ephemeral loopback fixture")
            listeners.add(sock)
        if event == "socket.connect":
            addr = args[1]
            if not any(s.fileno() >= 0 and s.getsockname()[:2] == addr[:2] for s in list(listeners)):
                raise RuntimeError("Destination outside suite-owned listeners")
    sys.addaudithook(guard)
    paths = ["backend/tests", "scripts/tests"]
    if not args.without_node_fixture:
        paths.append("scripts/fixtures/test_evidence_store.py")
    return pytest.main(["-q", "--tb=short", *paths])


if __name__ == "__main__":
    sys.exit(main())
