# ONUS audit remediation implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** Correct audited security, assessment accuracy, authorization, scanner integration and delivery defects with verified changes.
**Architecture:** Preserve existing stack and fail-closed admission. Independent identity, reporting and infrastructure fixes run in separate owned files; scanner work follows durable permission contracts and contained runtime acceptance.
**Tech Stack:** Python/FastAPI, SQLAlchemy/Alembic/PostgreSQL, Redis/Celery, Next.js/TypeScript, Docker.
**Spec:** `docs/superpowers/specs/2026-11-19-audit-remediation-design.md` and `ONUS_FULL_CODEBASE_AUDIT.md`.

## Global constraints

No operational service/data changes, commits, pushes or external target scans. Work in the requested main workspace. Do not enable subprocess tools without verified containment. Tests distinguish mock/offline/native/live coverage. Keep the audit unchanged as historical baseline.

## Review focus

- Unverified passwords survive identity linking: reproduce retained credential and require invalidation.
- Wrong-browser/replayed callbacks: require browser binding and atomic consumption.
- Revocation after queue admission: persist original permission and recheck before/during work.
- Partial/zero findings: never infer complete coverage or target safety.
- Arbitrary process outputs/destinations: enforce bounded scope and resource contracts before accepting results.

## Tasks and ledger

### 1. Identity and mail security
Files: `backend/oauth.py`, `routers/auth.py`, `email_service.py`, identity tests.
- [x] Reproduce planted-password, false Google verification, callback browser/replay and SMTP context defects with failing tests.
- [x] Invalidate unverified password on verified linking; bind callback state to browser and consume atomically; validate claims and SMTP certificates.
- [x] Run focused tests and independent code review. Preserve established verified account credentials.

### 2. Header correctness and reporting/evidence contracts
Files: headers/analyzer tests, report generator/template/sanitizer, aggregation/scoring, schemas/findings response, frontend report components.
- [x] Add failing complete-analyzer Strict/Lax tests and incomplete-report/evidence regressions.
- [x] Preserve cookie values, execution/provenance fields and complete evidence; remove invented topology and clean-target claims; redact structured credentials; validate vectors and unify labels.
- [ ] Run PDF/browser/report tests, visually inspect long evidence and review changes.

### 3. Dependencies, builds and CI
Files: frontend/backend manifests/locks, Dockerfiles/Compose, workflow, readiness and associated scripts/tests.
- [x] Refresh advisory/reachability inventory and choose supported patched dependency sets.
- [x] Update lock/hash artifacts, reproducible non-root runtime builds and PR/push/frontend checks.
- [x] Verify dependency audits, builds/configs and readiness behavior; record image/runtime gaps honestly.

### 4. Frontend usability/accessibility
Files: auth-gate/API, app-shell, login, format, clearance/palette and styles.
- [x] Add outage/deep-link/remediation/navigation interaction regressions.
- [x] Fix error handling, fake status route, keyboard modal behavior, contrast and label disclosure.
- [x] Run browser/typecheck/build and review.

### 5. Durable original authorization
Files: models/migration/schemas, registry, scan/verify routers and worker dispatch; targeted tests.
- [x] Define durable approval binding and reproduce accepted-but-refused Full claim behavior.
- [x] Implement exact owner/domain/mode/validity/revocation binding; reject unsupported admission before enqueue.
- [x] Verify original claim survives queueing while valid and revocation/expiry refuses work.

### 6. Contained tool execution
Files: contained lease/broker/proxy/runner interfaces, worker dispatch and three tool adapters, container profiles/tests.
- [x] Inspect and test pending/claim/result lifecycle and refusal cases first.
- [x] Implement bounded worker-to-broker handoff and isolated fixed tool invocation without exposing control-plane credentials/socket to tools.
- [ ] Prove denied off-scope/control-plane egress, cancellation/deadline budgets and positive outputs for each tool before enabling.

### 7. General collector capability profiles
Files: TLS, technology, bounded Recon/OWASP, module metadata and tests.
- [x] Define supported checks and per-target gates with truthful not-assessed metadata.
- [x] Implement safe general approved-destination integration where supported; retain explicit partial classifications.
- [x] Verify positive/negative scope, TLS/name, redirects, budget/cancel and report paths.

### 8. Current-source acceptance
- [x] Run full safe suite, frontend checks, migration SQL and Compose validations on final source.
- [x] Review all changes independently and resolve material findings.
- [ ] Perform disposable native/tool/image verification only when isolated resources/capacity permit; never replace it with historical acceptance.
- [x] Record completed fixes, actual results and unresolved gates in `docs/REMEDIATION_STATUS.md`.

## Execution rulings

- The user's request to fix all issues approves the preceding concrete ten-point scope and implementation order. Do not reopen that scope with another permission question.
- Use independent agents for identity, report/UI, and dependency/CI tasks under the parallel-agent skill; parent owns authorization/scanner integration and final verification.
- No automatic commits: changes remain reviewable in the shared workspace.

## Final source verification ? 20 November 2026

See `docs/REMEDIATION_STATUS.md` for 622 passed backend tests, 9 explicit skips, 32 passing subtests, 20 frontend tests, current-source typecheck/build, built internal-route smoke, offline migration SQL and three Compose configuration checks. The PDF line remains unchecked because full visual acceptance is not established here; automated long-evidence PDF geometry/content checks pass in the full suite. Runtime/image/native acceptance remains blocked by the unavailable Docker Linux engine. No accepted tool manifest or operational deployment was created.

## Docker follow-up - 20 November 2026

Engine availability resolved. Actual current native eight tests and 9-table/3-report restore pass, frontend image/runtime smoke passes, Linux suite613 passes/20 explicit skips/32 subtests, host suite625 passes/9 skips/32 subtests, five binary contained-fixture runs and selected kernel/proxy/resource/cleanup probes pass. Source fixes and exact IDs are in `docs/DOCKER_VERIFICATION_2026-11-20.md`. Activation and full authenticated eight-module API/queue/broker/browser/report acceptance remain unchecked; synthetic fixture permit responses do not establish real integrated authorization.
