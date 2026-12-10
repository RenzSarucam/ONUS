# ONUS

ONUS is a security assessment workspace with an operator dashboard, authorized
target scanning, evidence-based findings and downloadable PDF reports. It uses
Next.js and React, FastAPI, Celery, PostgreSQL and Redis. Local AI explains
findings while numeric scoring stays deterministic.

## Preview

Actual frontend screenshots, captured on **10 December 2026** without a running
backend. No sample accounts, findings or successful scans were fabricated.
The authentication warning and disabled assessment button are expected in
this frontend-only preview.

![ONUS assessment page with the backend unavailable](docs/images/onus-preview.png)

<details>
<summary>Sign-in screen</summary>

![ONUS operator sign-in screen](docs/images/onus-sign-in.png)

</details>

## View the interface without Docker

Use Node.js 24 and npm. From the repository root:

```powershell
cd frontend
npm ci
npm run dev -- --webpack --hostname 127.0.0.1
```

If dependencies are already installed, skip `npm ci`. Open
[ONUS preview](http://127.0.0.1:3002) or the
[sign-in screen](http://127.0.0.1:3002/sign-in). Stop with `Ctrl+C`.
The explicit Webpack option supports local dependency layouts that Turbopack
cannot resolve.

This starts the interface only. Login, scan execution, history and report
downloads need the backend and its services. Without them, the frontend shows
service-unavailable messages. A visible page does not establish scanner health.

The frontend proxies `/api/*` to `http://localhost:8000` by default. To use an
existing backend, set its address before starting the frontend:

```powershell
$env:NEXT_INTERNAL_API_URL = 'http://127.0.0.1:8000'
npm run dev -- --webpack --hostname 127.0.0.1
```

## Scanner capabilities and recorded status

The latest recorded local release is **2 December 2026**. Its accepted original
execution profile ran all eight modules in a controlled Full assessment,
including authenticated testing and PDF delivery. This describes the accepted
deployment at that time; it is not a live health check today.

| Module | Original execution profile |
| --- | --- |
| Recon | Network/service discovery, DNS and reconnaissance tools |
| Web Scan | ZAP, Katana and Nikto scanning |
| SSL/TLS | Protocol, cipher and certificate checks using testssl and sslscan |
| Security Headers | Response-specific header and cookie checks |
| OWASP | Same-origin crawling and original test families, including authenticated checks |
| Technology Fingerprint | WhatWeb, WAFW00F and version analysis |
| Nuclei | Packaged templates and normalized scanner findings |
| Enumeration | FFUF, wordlists and sensitive-path checks |

Actual execution depends on accepted images, assets, authorization, the broker
and target applicability. Controlled fixtures do not prove every real target
or upstream capability. HTTP targets have no TLS session; failed, partial,
skipped and unknown coverage remain visible in results.

The accuracy release corrected header applicability, cookie purpose, CSP
interpretation and inventory claims. Reports distinguish observed scores from
overall application safety. Historical reports retain their original content.

See [current status](docs/CURRENT_STATUS.md),
[continuation and deployment evidence](docs/CONTINUE_ONUS.md) and
[original runtime assets](docs/original-runtime-assets.md).

## Docker and the full application

The default `compose.yaml` runs **offline backend tests only**.
`docker compose up` in this checkout does not launch the ONUS dashboard.

| Configuration | Purpose |
| --- | --- |
| `compose.yaml` | Isolated offline backend checks |
| `compose.acceptance.yaml` | Controlled local acceptance and lab services |
| `compose.production.yaml` | Production candidate with explicit images and protected configuration |
| `.env.example` | Template; contains no working deployment credentials |

The existing owner installation was recorded at `http://127.0.0.1:23000`.
Its accepted configuration and data are separate from this public checkout.
Recover it with its existing deployment configuration and preserve its database
volumes.

If Docker Desktop is unavailable, use the frontend preview above. For
read-only Docker diagnostics in PowerShell:

```powershell
docker version
docker context show
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
```

A missing Server section or daemon connection error means the CLI cannot reach
the Docker engine. Once Docker Desktop's Linux engine is running, inspect the
existing ONUS services and their health. Full scanning also needs the accepted
host broker.

See [production setup](docs/PRODUCTION.md),
[controlled local acceptance](docs/CONTROLLED_LOCAL_ACCEPTANCE.md) and
[tool runtime](docs/TOOL_RUNTIME.md). Older guides contain historical gates;
use the latest continuation checkpoint for the owner installation.

## Development checks

Frontend checks, from `frontend/` after installing dependencies:

```powershell
node --test tests/scan-target.test.mjs tests/report-ux.test.mjs
npm run typecheck
npm run build -- --webpack
```

Offline backend checks, from the repository root with Docker available:

```powershell
$env:SECRET_KEY = [guid]::NewGuid().ToString('N')
$env:DATABASE_URL = "postgresql://review:$([guid]::NewGuid().ToString('N'))@127.0.0.1/review"
docker compose -f compose.yaml config --quiet
docker compose -f compose.yaml build offline-tests
docker compose -f compose.yaml run --rm offline-tests
```

Building requires dependency access and sufficient storage. Service-dependent
tests need separate disposable fixtures; offline checks alone do not establish
full application acceptance.

## Project layout

```text
frontend/                  Next.js operator interface
backend/                   API, workers, scoring and report generation
backend/restored_scanners/ Original scanner integrations
scripts/                   Verification, fixtures and local runtime helpers
docs/                      Status, deployment records and supporting evidence
```

Scan only targets you own or are authorized to assess. Local
`operator_confirmation` mode requires a fresh confirmation for the exact target;
the default `managed` policy retains its approval requirements.

Earlier README checkpoints are preserved in
[README history](docs/README_HISTORY.md). They describe historical stages.
