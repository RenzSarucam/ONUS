# ONUS local review candidate

This clean-history package contains the operator dashboard, API, database migrations, authorization checks, guarded HTTP header assessment, deterministic risk scoring and PDF reporting. All eight module IDs are registered. Recon, Web Scan, TLS, OWASP, Technology Fingerprint, Nuclei and Enumeration return a restricted or denied outcome at worker admission. The package has no executable integrations for those seven modules. The accepted input registry example is empty. This branch is for isolated offline review.

## Run the backend checks

From the project root, generate short-lived fixture values in PowerShell. The Compose service has no network or host ports. Building the image requires dependency access and sufficient Docker storage.

```powershell
$env:SECRET_KEY = [guid]::NewGuid().ToString('N')
$env:DATABASE_URL = "postgresql://review:$([guid]::NewGuid().ToString('N'))@127.0.0.1/review"
docker compose -f compose.yaml config --quiet
docker compose -f compose.yaml build offline-tests
docker compose -f compose.yaml run --rm offline-tests
```

The PostgreSQL integration case skips in this unit suite. For separate acceptance, migrate a new disposable database named `review` on loopback, supply its connection URL, set `ONUS_DISPOSABLE_DB_TEST=1`, and run `python -m pytest backend/tests/test_candidate_postgres.py` from the root with `PYTHONPATH=backend`. Use a separate network namespace and volumes. Operational database credentials and data are outside the test inputs.

## Run the frontend checks

Use Node 24 in the frontend directory. The dashboard uses local font fallbacks and renders rule-based analysis provenance.

```shell
npm ci
node --test tests/scan-target.test.mjs
npm run typecheck
npm run build -- --webpack
```

## Architecture and acceptance

The dashboard calls the FastAPI API through a same-origin proxy. PostgreSQL holds user, scan and report rows. The worker rechecks scope from the database and reads the target registry at admission. The enabled transport pins DNS results and verifies the original TLS name. Incomplete coverage is recorded in module outcomes. Report generation runs locally. The included Compose file runs offline tests only. No deployment profile has live acceptance. See [controlled local acceptance](docs/CONTROLLED_LOCAL_ACCEPTANCE.md) for the operator gates and rollback procedure.
