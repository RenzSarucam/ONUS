# ONUS local review candidate

**Continuation, 26 November 2026:** actual scanner coverage is the current
priority. The new Nuclei candidate adds independently corroborated Git HEAD
metadata exposure detection beside CSP. See [current status and remaining
work](docs/CURRENT_STATUS.md) for candidate verification versus the existing
local deployment. The dated snapshots below are historical.

**Local update, 25 November 2026:** the owner's installation now exposes all eight
Full scan modules using the bounded contained-tool profile. HTTPS browser
submission, persisted findings and PDF download passed; existing accounts and
reports were preserved. Web Scan/OWASP remain partial, and an earlier Nikto
refusal is disclosed in [the current runtime record](docs/FULL_RUNTIME_2026-11-25.md).
The historical snapshots below do not describe the latest local activation.

Operator-confirmed scanning is available for an owner's local installation with
`SCAN_AUTHORIZATION_POLICY=operator_confirmation` on the API and worker. Verified
operator login and a fresh authorization checkbox remain required. The form
obtains its requirements from `/api/scan/modules`; this mode needs no application
registration, developer-approval selection, or domain challenge. Public defaults
remain `managed`.

Each local submission retains the operator, exact canonical HTTP(S) URL, selected
modules, confirmation time, and a signature bound to that scan ID. URL scheme,
port, path and query survive submission and worker execution. Intentional LAN
access requires the exact RFC1918 IPv4 literal; hostname confirmations do not
grant access to private DNS answers. Loopback, metadata/link-local, multicast and
other forbidden destinations remain blocked. Network reachability still depends
on the contained deployment.

All eight bounded modules have local synthetic HTTPS/browser acceptance in the
25 November runtime record. Broad upstream scanner parity remains unfinished;
see the [coverage comparison](docs/UPSTREAM_PARITY_RESEARCH_2026-11-25.md).
The [operator-confirmation verification](docs/operator-confirmed-scanning-verification.md)
records the earlier policy implementation and its then-current collector limits.

## Historical remediation source, 20 November 2026

Security, report accuracy, durable developer approval and frontend fixes are being
implemented on local `main`. See [Remediation status](docs/REMEDIATION_STATUS.md)
for current verification and remaining gates. Changes are not deployed or pushed.
The contained tool broker has source and offline checks, but Docker is currently
unavailable; Nuclei, FFUF and Web Scan remain disabled without accepted runtime
manifests. Earlier runtime snapshots below are historical evidence only.


This clean-history candidate contains the operator dashboard, authenticated API, database migrations, guarded collectors, deterministic scoring and downloadable PDF reports. All eight module IDs remain registered. The default target registry is empty. Execution requires exact current authorization and independent module gates.




## Historical functionality, 19 November 2026

Windows loopback login, real local Mailpit OTP, session revocation, native PostgreSQL findings and browser PDF download have passed. Headers and shared-response Technology Fingerprint executed in Quick and Full lab jobs. Fixture-only TLS completed a verified pinned handshake and passed live timeout, cancellation and retry/recovery tests. Full-lab Recon performs approved DNS/robots observations, and OWASP performs five bounded indicator checks with an explicit partial result. These profiles remain synthetic-lab opt-ins.

The Full trial stored seven findings, risk score 3, and a six-page PDF. Nuclei, FFUF and Web Scan remain disabled while kernel-level tool isolation is implemented. Recon is not a port/subdomain enumerator and OWASP does not claim full Top 10 coverage. The complete eight-scanner goal remains unfinished.

Latest host regression: **470 passed, 0 failed, 8 skipped**, plus 32 passing subtests. Earlier Linux image regression: 421 passed/7 skipped. Earlier native integration: 7 passed with seven tables/three reports restored. Runs overlap. New dormant tool-capability code is source-only, not in the running candidate. Full results, failed attempts, per-module limits, runtime state and rollback are in [Controlled local acceptance](docs/CONTROLLED_LOCAL_ACCEPTANCE.md).

Further builds and service creation are held for storage review, with about 5.1 GiB free on C: at the latest snapshot. Existing operational data and containers remain untouched. No new GitHub publication occurred. This candidate is ready for its stated local lab workflows, with internal/public deployment blocked.

## Earlier implementation and acceptance snapshots

The following entries preserve prior evidence and are superseded by the current status above.

## Windows loopback acceptance

The acceptance Compose profile uses a non-root fixed-upstream ingress for 127.0.0.1 ports 23000 and 23025. Frontend and Mailpit retain internal-only memberships. The original five networks remain internal, with one added edge network used exclusively by ingress. Worker, lab, database and broker have no membership on edge. Candidate totals are nine containers including migration, six networks, 4224 MiB configured RAM, 7.5 CPU quota units and 960 PIDs.

Windows Edge passed actual signup, Mailpit OTP, password login, logout/revocation, a scoped Juice Shop Quick job and report PDF download. Current full host regression has 321 passes and six service skips. Fresh native integration passed six tests and restored seven tables/two reports. The Quick trial stored five header findings and risk score 3, with TLS/Technology correctly skipped. These runs overlap and counts must remain separate.

The Technology Fingerprint collector candidate has positive fixture tests for one guarded request, bounded headers, redirect/error denial and authorization rechecks. Its worker gate remains disabled. SSL/TLS and Technology imported evidence remain separately labelled. All seven live restricted collectors still need independent acceptance. The eight-scanner objective remains incomplete.

Use scripts/verify_acceptance_runtime.py and scripts/fixtures/browser-login.mjs --approved-disposable-login, optionally followed by --approved-lab-quick for the operator-approved local trial. The optional trial requires an unexpired local lab registry, a fresh synthetic allowlisted account and a private ONUS_ACCEPTANCE_EVIDENCE_DIR. Preserve the acceptance session and PostgreSQL volume. Check queue work before project-specific stop/recreation. The source changes reuse existing verified images for ingress, with its script mounted as a read-only Compose config.

## Approved candidate build and test status, 19 November 2026

API/worker and frontend images built at source 0df5564 after fixing TSX encoding. Native PostgreSQL/Redis/Celery tests passed all six cases, including concurrent imports and backup/restore. Current full host tests passed 316 with six service skips. Built API image tests passed 300 with six skips. Five browser fixtures passed. Counts overlap.

A disposable isolated Quick lab job completed using the Headers collector, saved five findings, and returned its PDF. TLS and Technology stayed skipped. The other five scanners remain restricted. This is an incomplete eight-module implementation.

The actual Windows browser runner failed because the configured internal networks had empty effective host bindings. Startup verification now detects this. Internal frontend-to-Mailpit authentication passed, with the host-browser flow still failed. No unrestricted ingress/egress workaround was enabled. Candidate services were stopped after checking idle task counts, preserving their fresh synthetic volume.

Publication remains on hold pending the release gates. Existing operator approval covers the previously scoped builds, disposable integration and lab trials. The detailed private handoff records actual image identities, evidence, operational status, resource changes and retained volume. Existing operational data and services were preserved.

## Current implementation and acceptance limits

The current reporting pipeline redacts recognized credential/email patterns in copied PDF content and shows report identity and assessment limitations. Review exported PDFs for other private application data before sharing.

Security Headers has a guarded live handler. SSL/TLS and Technology Fingerprint produce imported-evidence supplements and have successful offline fixtures. Recon, OWASP, Nuclei, FFUF and Web Scan have registration and execution gates with positive execution pending. All eight require authorized lab acceptance before the complete platform objective can be claimed.

Latest regression selection has 315 pytest passes, six service-dependent skips, and five browser/form test passes. Native PostgreSQL concurrency, restore and real Mailpit login remain pending. See docs/CONTROLLED_LOCAL_ACCEPTANCE.md for image acquisition, build, startup and rollback commands. Image pulls/builds, disposable services and lab traffic require operator approval. No new GitHub publication is authorized.

## Run the backend checks

From the project root, generate short-lived fixture values in PowerShell. The Compose service has no network or host ports. Building the image requires dependency access and sufficient Docker storage.

```powershell
$env:SECRET_KEY = [guid]::NewGuid().ToString('N')
$env:DATABASE_URL = "postgresql://review:$([guid]::NewGuid().ToString('N'))@127.0.0.1/review"
docker compose -f compose.yaml config --quiet
docker compose -f compose.yaml build offline-tests
docker compose -f compose.yaml run --rm offline-tests
```

The offline suite skips the three disposable service tests. After building the offline image, make the PostgreSQL 16 Alpine and Redis 7 Alpine images available locally and run `python scripts/test_postgres.py`. It runs migrations, starts a non-root worker, exercises the application against fresh database and broker instances and cleans up only the containers it created. No operational credentials, published ports or existing volumes are required.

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
