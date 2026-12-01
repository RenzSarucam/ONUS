# ONUS remediation status — 20 November 2026

**26 November continuation:** use [current status](CURRENT_STATUS.md) for the
active coverage work and remaining gates. Everything dated 20 November below
is historical and must not override the later accepted local runtime record.

**Current local runtime, 25 November:** bounded operator-confirmed Full scanning
is activated with all eight module capabilities. Browser-to-PDF acceptance,
data preservation, partial coverage and the earlier unproven Nikto refusal are
recorded in [Full runtime continuation](FULL_RUNTIME_2026-11-25.md). The dated
snapshots below remain historical; production readiness is not claimed.

Source baseline for Docker verification: `982294a5032f95878dfdddbad08cc7002756c813`, branch `main`.
The earlier remediation was committed before this Docker session. New runtime/test fixes remain uncommitted; no commit, push or deployment was performed in this verification. `ONUS_FULL_CODEBASE_AUDIT.md` remains the historical audit baseline.

## Implemented source changes

- Identity: invalidate unverified planted passwords, stage browser-bound password enrollment, honor Google verification claims, bind/atomically consume OAuth state, verify SMTP relay certificates, and use Secure `__Host-` cookies consistently for secure signup/OAuth/session flows. Existing secure deployments require a fresh sign-in; Domain cookie configuration is intentionally ignored in secure mode.
- Findings/reports: correct SameSite handling, carry execution coverage/provenance/details to the browser, remove unsupported Recon/clean-target claims, retain complete evidence, paginate PDF evidence, structured credential redaction, stricter CVSS parsing and consistent labels.
- Authorization: durable application/approval records and original domain-verification IDs; owner-scoped application/approval APIs and UI; approval/claim revalidation on admission and worker requests, revocation/expiry checks, and refresh of existing-session ownership state. Approval records are operator attestations of independently retained developer authorization, not verified electronic signatures.
- Frontend: approval selection/submission and clearance retry, capability outage recovery, safe deep-link destinations, modal keyboard/focus behavior, contrast/label improvements, meaningful error states, remediation formatting and corrected navigation.
- Infrastructure/dependencies: patched matching Next.js packages, runtime/development hash locks, distinct non-root runtime/QA images, production candidate configuration, bounded liveness/readiness, automated source-quality/configuration/dependency/frontend/native-test CI.
- General collectors: explicit opt-in approved HTTPS/TLS profiles, verified public numeric peer selection, Full-only TLS evidence support, generic bounded OWASP indicators, and truthful unsupported-category descriptions. These remain bounded profiles, not comprehensive OWASP/port/subdomain/cipher enumeration.
- Tool integration source: worker-to-host-broker lease handoff, original accepted-image binding/revalidation, shared budgets and abandonment, Unix proxy and network-none loopback relay, fixed scanner commands, pinned archive staging and bounded result adapters. Host Docker output, scanner output files, parser time and resource cleanup are bounded. Per-tool outcomes/images and charged request counts survive reporting. Tool activation still requires an independently accepted immutable runtime manifest; none has been accepted.
- Public API boundary: Caddy denies internal capability routes, and the frontend reserves them locally with 404 responses. The API proxy uses fallback rewrites so it cannot bypass those local routes.

## Verified results so far

**Docker follow-up completed:** [actual image/native/scanner evidence](DOCKER_VERIFICATION_2026-11-20.md). Final host suite: **625 passed, 9 skipped, 32 passing subtests** (`D:/onus-host-verified-20261120.log`). Final Linux QA suite: **613 passed, 20 skipped, 32 passing subtests**; separate native run: **8 passed**, restore verified 9 tables/3 stored reports. All five scanner binaries completed under the contained fixture profile and production parsers, plus kernel/proxy/deadline/output/cleanup probes. Frontend Docker build and hardened container smoke passed. Earlier source-only results below are historical, overlapping coverage; do not sum them.

Runtime fixes include archive extraction inside Linux, Nikto dependencies/default config/loopback Host compatibility, isolated hash-pinned ZAP Python dependencies and required packaged add-ons, bounded ZAP library workspace/report path, and exact origin-only root URL normalization. These are regression-tested; no runtime manifest has been activated.

Final source checks on 20 November 2026 (overlapping coverage; do not sum focused runs):

- Full safe backend suite: **622 passed, 9 skipped, 32 passing subtests**, exit 0. The 334 warnings include legacy UTC deprecations; they have not been represented as resolved. Log: `D:/onus-final-backend-20261120.log`.
- Identity/engagement/mailbox focused review: 66 passed, including secure-cookie, owner refresh and original claim revocation cases; included in final full-suite coverage.
- Frontend: **20 passed**, zero failures/skips (14 browser cases using mocked API responses, 6 Node unit/config cases). Log: `D:/onus-final-frontend-20261120.log`.
- Default Next.js 16.4.6 Turbopack production build and TypeScript passed on current frontend source in a physical dependency/source copy. Log: `D:/onus-final-build-20261120.log`.
- Built standalone-server smoke: ephemeral loopback instance returned the local JSON 404 for GET/POST at both `/api/internal` and `/api/internal/contained/permit`; owned process stopped afterward. Initial smoke exposed a rewrite-order defect, which was corrected and regression-tested before this passing run.
- All 135 Python source files parsed; Alembic rendered upgrade SQL through `ab19f0c2d671` without connecting to any database. This does not prove a native database migration.
- Compose configurations: all three existing default/acceptance/production templates resolve and validate with synthetic inputs.
- Dependency review: production/full npm audits reported zero advisories; exact-version Python metadata review covered 80 pins with zero advisories; 80 wheel hashes matched; offline Linux resolution checked 65 runtime/80 acceptance packages.

One earlier independent test invocation omitted the required 64-bit PDF DLL configuration and reported 23 PDF-related import failures (x86 GTK mismatch), 571 passes and 9 skips. The final 622-pass run above used the correct library configuration and resolves that verification gap. The local PDF dependencies are `D:/onus-r2-host-tools/v70.0` and `D:/onus-r2-host-tools/fonts.conf`; these machine paths are not deployment requirements.

## Historical remaining gates, 20 November 2026

1. Docker availability is resolved. Native PostgreSQL/Redis/Celery migrations, queue/report and backup/restore checks now pass; all five tool binaries and selected kernel isolation probes now pass on actual Linux containers.
2. The contained scanner fixture deliberately uses a synthetic capability API. Native durable authorization tests are separate. Verify the real authenticated API, persisted approvals/claims, worker leases and host broker together, including revocation/cancellation races and retry exhaustion with actual tools.
3. Complete authenticated browser acceptance of all eight modules through persistence/API/PDF on the exact candidate images, and current-image OS/SBOM review. Bounded tool profiles remain partial coverage even after successful binary execution.
4. Keep accepted runtime manifests absent/false until the remaining acceptance evidence exists. No production service was replaced. Existing six operational container identities/images/start times were verified unchanged; all new test containers/networks/volumes were cleaned by ownership label.

## Readiness

### Local test cutover, 20 November 2026

At the user's request, the current `1ae7e6782bd113f0062598f138125cde5a700f8b` application images were started as a separate local test project, `onus-acceptance-current-1ae7e67`. `http://localhost:3000` now reaches the updated frontend/API, with a local SMTP capture inbox at `http://localhost:23025`. Backend/worker/frontend image revision labels, migration exit, service health, database/broker readiness, anonymous authorization refusal and internal-route denial were checked after cutover. The old backend/worker/frontend containers were stopped after verifying no active legacy scans; their database and volumes were retained and a PostgreSQL archive backup was saved outside the checkout. The new local database is separate. No operator password was assigned; the user completes signup and chooses a password.

Private runtime inputs, start/stop helpers, backup and deployment evidence are under `D:/ONUS-current-local`, outside Git with restricted filesystem access. This is a local test deployment, not production acceptance. The target registry starts empty and no scanner runtime manifest is activated. The exact private target `http://10.10.99.81:99/` remains unsupported by the current host-only scope/transport contract; this cutover does not enable or verify all eight modules for that target. Do not bypass the authorization/transport gates to make a legacy scan run.

The user-requested full eight-module platform is **not yet verified complete or production-ready**. Security and accuracy fixes are implemented and regression-tested; actual contained fixture/runtime and native storage acceptance now pass within the limits above. The updated local application is running as described above; production acceptance remains outstanding. Legacy databases/history were retained, and no third-party or production vulnerability scans were run.

### Security theme and report branding follow-up

The user-requested navy/cyan security UI and configurable escaped PDF ?Prepared by? branding are deployed to the current LAN test app. Source repository/promotional/upstream developer text was removed from new PDFs; LICENSE retained. Existing accounts/database were preserved with a fresh archive backup before rollout. Stored historical PDFs are unchanged. Final checks:628 host backend tests passed/9 skips/32 subtests,20 frontend tests, typecheck and production build,12 browser visual snapshots at1440/390/320 using synthetic API fixtures, built/deployed source fingerprints, actual deployed report generation and LAN readiness. Runtime helpers now verify the exact source manifest so this uncommitted theme snapshot cannot be confused with clean HEAD. This does not change scanner scope/activation or establish eight-module target acceptance.
