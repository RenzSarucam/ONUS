# ONUS remediation status — 20 November 2026

Base commit: `bd0b3b6d080bf8f416cecf87af751b5f707e5c36`, branch `main`.
Changes are uncommitted and unpublished. `ONUS_FULL_CODEBASE_AUDIT.md` remains the historical audit baseline.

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

## Remaining gates

1. Docker Linux engine remains unavailable (named pipe absent, rechecked 20 November). No Desktop startup was attempted because it could restart existing operational containers. New image builds, disposable native PostgreSQL/Redis/Celery acceptance, and actual network-none/tool execution remain blocked by runtime availability.
2. Eight native tests now seed real application, approval and original domain records. They remain skipped, alongside one Linux-specific deadline test; none is counted as passing.
3. After Docker is available in an appropriate isolated test window, verify image source provenance, denied off-scope/control-plane connections, positive execution for Nuclei/FFUF/ZAP/Nikto/Katana, cancellation/timeouts/budgets, native persistence and PDF output, then backup/restore and browser end-to-end acceptance.
4. Keep accepted runtime manifests absent/false until the required runtime proof exists. Pinned scanner archives were hash-verified and staged outside the checkout; downloading/staging binaries is not positive execution or image acceptance.

## Readiness

The user-requested full eight-module platform is **not yet verified complete or production-ready**. Security and accuracy fixes are implemented and substantially regression-tested. Source changes are not running deployments. No operational database/history, services or images were replaced; no third-party or production vulnerability scans were run.
