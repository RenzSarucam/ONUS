# Production candidate

`compose.production.yaml` is separate from the fixture-only acceptance/Mailpit stack.
It supplies API, worker, frontend, migrations, PostgreSQL, persistent Redis and Caddy
HTTPS ingress. It does not enable unaccepted scanner tools. Application containers
run as UID 1000 with read-only roots, dropped capabilities, resource limits and
readiness checks. PostgreSQL's application role is not a superuser.

Before deployment, complete the outstanding current-image security, migration,
authentication, queue, containment, report and restore acceptance gates recorded
in `REMEDIATION_STATUS.md`. No deployment was performed during remediation.

1. Keep a copy of `.env.example` outside the checkout with owner-only permissions.
   Generate a separate random 32-byte or longer value for each secret; hexadecimal
   database/broker passwords avoid URL escaping ambiguity. Set `DATABASE_URL` and
   `REDIS_URL` to the matching internal service credentials. `ONUS_RUNTIME_ENV_FILE`
   points to that protected file. Environment files contain secrets and Docker
   administrators can inspect container environments; use your deployment's secret
   injection mechanism for stronger isolation. Never commit credentials.
2. Set a public DNS hostname, ACME email and authenticated SMTP service. SMTP uses
   STARTTLS with certificate verification; the example enforces secure cookies and
   same-origin HTTPS. Configure optional OAuth callbacks under the same HTTPS origin.
   Expose only ingress ports 80/443; database, broker and API have no published ports.
3. Mount a reviewed authorization registry using `ONUS_REGISTRY_FILE`. Start with
   `{"targets": []}` and grant only the exact approved targets/modes. The production
   profile explicitly disables the Juice Shop lab exception.
4. Build exact reviewed source with `docker build --target runtime -f
   backend/Dockerfile ...` and `docker build -f frontend/Dockerfile --build-arg
   NEXT_INTERNAL_API_URL=http://backend:8000 frontend ...`. These are illustrative
   build commands; choose your artifact tag/output arguments. Backend defaults to
   `runtime`; `qa` installs the separate test dependency lock. Both paths require
   hashes and binary wheels for CPython 3.11 Linux x86_64/manylinux_2_28. Use linux/amd64
   builds; other architectures need separately reviewed locks. Frontend uses npm ci.
   Base manifest digests are pinned; apt uses the reviewed Debian snapshot in
   `backend/acceptance.sources`. Refresh snapshots and dependency advisories regularly;
   expired snapshot metadata intentionally fails. For offline builds use the existing
   `dependency_archives` build context and `REQUIRE_ACCEPTANCE_ARCHIVES=1` protocol.
5. Supply reviewed **digest** references for all five production image variables,
   including your built app/frontend artifacts. Validate before any rollout:
   `docker compose --env-file /protected/onus.env -f compose.production.yaml config
   --quiet`. Compose requires nonempty values; deployment policy must verify digest
   format/provenance and image/SBOM scans. Do not use floating tags for rollout.
   Also run `python scripts/check_production_config.py --env-file
   /protected/onus.env` to enforce digest, HTTPS, independent secret, credential
   alignment and published-port constraints without starting any service.
6. Back up PostgreSQL (including stored PDF/evidence), Redis state and Caddy ACME
   storage to protected off-host storage. Run the disposable restore verification
   in `scripts/test_postgres.py` before release, and schedule real restore drills.
   Monitor backend readiness, Celery worker ping, database/broker health, queue age,
   SMTP failures, storage pressure and TLS expiry. Healthchecks expose failures;
   external alerting and backup scheduling remain deployment responsibilities.

The workflow runs safe offline backend tests, frontend unit/browser/type/build
checks, separate npm production/all dependency audits, complete locked Python
PyPI advisory checks, and disposable PostgreSQL/Redis queue/restore tests on pushes
and PRs. Configure required checks in repository rules separately; a workflow file
cannot establish branch protection. Tool-network acceptance, SBOM/OS scans and a
real rolling deployment are additional release gates.

To refresh Python locks, use uv 0.13.9 `pip compile` on requirements.txt and
requirements-dev.txt with `-c backend/requirements-sqlalchemy.txt --python-version
3.11 --python-platform x86_64-manylinux_2_28 --only-binary :all: --no-header
--no-annotate`, then render each resolution with
`python scripts/lock_python_dependencies.py <resolved> <destination.lock>`.
Review updates, audit both locks and stage/re-hash archives before building.
