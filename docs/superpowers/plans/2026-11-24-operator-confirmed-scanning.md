# Operator-confirmed Scanning Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a verified local operator submit an exact target with a per-scan authorization confirmation, without application registration or developer-approval selection.

**Architecture:** Add a deployment policy and persist its selection and canonical target with each new scan. Route admission, worker checks, and leases through the same authorization validator; preserve existing managed and legacy behavior. Pass the canonical target through guarded transports rather than reconstructing URLs from a hostname.

**Tech Stack:** FastAPI, Pydantic, SQLAlchemy/PostgreSQL, Alembic, Celery, Next.js/TypeScript, pytest, Node test runner, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-11-20-operator-confirmed-scanning-design.md` (approved 2026-11-24).

## Global Constraints

- Keep operator login and email verification.
- Require explicit authorization on every submission; reject unchecked requests at the API.
- Existing scans, account data, PDFs, and managed approvals remain intact. Existing jobs retain their original authorization semantics.
- Do not bypass target defenses or IP bans.
- Unsupported execution must be reported explicitly rather than marked successful.
- Deploy without deleting database volumes or automatically scanning an external target.
- Preserve unrelated uncommitted work, including current frontend branding and report changes.

## Review Focus

- Changing deployment policy while jobs wait must not reinterpret their authorization; Task 2 and Task 3 test this.
- A repeated submission must retain a new scan-specific confirmation rather than silently reuse a different target or authorization record; Task 2 tests this.
- DNS rebinding, mixed public/forbidden DNS answers, and IPv4-mapped IPv6 must not escape destination checks; Task 3 tests these.
- Encoded path traversal and redirects to sibling paths, ports, schemes, or discovered hosts must not widen exact scope; Task 1 and Task 3 test these.
- Capability loading errors and stale browser state must never manufacture authorization or show a local workflow against a managed server; Task 4 tests these.

## File Responsibilities

- `backend/scan_target.py` (new): immutable canonical target parsing and URL scope matching.
- `backend/config.py`: validate deployment policy; retain verified operator requirements.
- `backend/models.py` and an additive migration: store policy, exact target, confirmation time, and selected modules separately from mutable findings.
- `backend/engagements.py`: validate persisted scan authorization while preserving managed approval and original claim validation.
- `backend/routers/scan.py`, `backend/schemas.py`: admission, capabilities, and wire contracts.
- `backend/tasks/dispatch.py`, `backend/net_guard.py`, `backend/contained_leases.py`, and transport consumers: propagate and enforce the persisted scope.
- `frontend/lib/api.ts`, `frontend/lib/scan-target.ts`, `frontend/components/new-scan.tsx`: capability-driven form and lossless target submission.
- `.env.example`, `README.md`, and private local deployment overlays: document and enable the local policy only for the owner's installation.

### Task 1: Define canonical target semantics

**Files:** Create `backend/scan_target.py`, `backend/tests/test_scan_target.py`; modify `backend/schemas.py`, `frontend/lib/scan-target.ts`, `frontend/tests/scan-target.test.mjs`.

**Interfaces:** `parse_scan_target(value: str) -> ScanTarget`; immutable `ScanTarget` contains `url`, `host`, `scheme`, `port`, and `path`. `target_allows_url(target: ScanTarget, candidate: str) -> bool`. Frontend `normalizeTargetInput(value: string): string` returns the canonical URL rather than just a host. Keep `normalize_domain` for existing application and ownership endpoints.

- [ ] Write tests asserting `http://192.168.1.20:8080/App/` retains scheme, port, and case-sensitive path; a bare hostname defaults to HTTPS `/`; reject credentials, unsupported schemes, malformed ports, and fragments. Retain query strings as part of the submitted URL; requests may not change the confirmed query. Scope paths to the confirmed path or descendants separated by `/`; reject encoded traversal and ambiguous separators rather than broadening scope.
- [ ] Run `python -m pytest backend/tests/test_scan_target.py -q` and `node --test frontend/tests/scan-target.test.mjs`; confirm failures exercise the missing contract.
- [ ] Implement parsing and equivalent frontend serialization. Syntax parsing must not grant network permission. Preserve host-only managed target registration behavior.
- [ ] Repeat both commands; require passing assertions including unchanged explicit default-port intent where relevant to the audit record.

### Task 2: Persist policy and enforce admission

**Files:** Modify `backend/config.py`, `backend/models.py`, `backend/schemas.py`, `backend/engagements.py`, `backend/routers/scan.py`; create an additive migration based on the actual Alembic head and `backend/tests/test_operator_confirmation.py`; extend `backend/tests/test_engagement_api.py` and `backend/tests/test_engagement_policy.py`.

**Interfaces:** `SCAN_AUTHORIZATION_POLICY: Literal['managed', 'operator_confirmation']`, default `managed`. Add nullable `Scan.authorization_policy`, `Scan.target_url`, `Scan.authorization_confirmed_at`, and `Scan.authorized_modules` JSONB. Existing rows remain NULL and take the legacy validation path. `require_scan_authorization(db, scan, *, lock=False) -> None` dispatches by the persisted policy. Unknown values fail closed.

- [ ] Write admission tests for verified/unverified/missing users, `authorized=false`, Quick/Full module binding, LAN targets, forbidden targets, repeated submissions, and policy changes after enqueue. Assert local admission does not require approval/application/claim records; managed admission still does. Assert a local record contains operator ID, exact URL, mode modules, timestamp, and explicit policy without claiming developer approval.
- [ ] Run `python -m pytest backend/tests/test_operator_confirmation.py backend/tests/test_engagement_api.py backend/tests/test_engagement_policy.py -q`; confirm new behavior fails before implementation.
- [ ] Add migration and shared validator. Require authentication and verified allowed operators in local mode regardless of legacy authentication toggles. Preserve rate limits, concurrency limits, credentialed-execution rejection, and managed expiry/revocation checks. Local registry exceptions must be confined to the explicit local policy. Disable scan reuse for local confirmations so each accepted submission has its own durable record.
- [ ] Repeat focused tests. Verify migration against disposable PostgreSQL with representative existing rows; assert legacy fields, reports, approvals, and row counts remain intact and legacy policy fields remain NULL.

### Task 3: Enforce exact scope during execution

**Files:** Modify `backend/tasks/dispatch.py`, `backend/net_guard.py`, `backend/contained_leases.py`, `backend/tasks/contained_tool.py`, and affected guarded collector/proxy consumers; extend `backend/tests/test_worker_scope.py`, `backend/tests/test_candidate_transport.py`, `backend/tests/test_contained_leases.py`, `backend/tests/test_tool_proxy.py`.

**Interfaces:** Workers and leases call Task 2's `require_scan_authorization`; transports receive Task 1's `ScanTarget` from persisted data. Existing host-based function entrypoints may retain their signatures, but load the canonical target from the scan before making requests. No ambient deployment flag alone may authorize private destinations.

- [ ] Write tests for queued policy changes, tampered URL/module/owner/confirmation records, cancelled jobs, changed lease scope, and managed approval revocation. Mock DNS and sockets to test exact intentional RFC1918 addresses, forbidden ranges, mixed DNS answers, rebinding, mapped IPv6, out-of-scope redirects, and discovered hosts. Assert wrong port/path never opens a connection.
- [ ] Run `python -m pytest backend/tests/test_worker_scope.py backend/tests/test_candidate_transport.py backend/tests/test_contained_leases.py backend/tests/test_tool_proxy.py -q`; confirm new assertions fail.
- [ ] Implement persisted-scope enforcement across request, retry, lease claim, and permit paths. Retain IP bans, connection pinning, request budgets, deadlines, cancellation, and network isolation. Support intentional RFC1918 scope only after excluding every forbidden category. Return explicit skipped/unavailable coverage for collectors that cannot preserve the exact target; never fall back to scanning the host root.
- [ ] Repeat focused tests plus `python -m pytest backend/tests/test_transport_deadline.py backend/tests/test_tool_budget_lifecycle.py backend/tests/test_decision_retry.py -q`; require passing containment and lifecycle assertions.

### Task 4: Advertise requirements and update submission form

**Files:** Modify capability schema/response in `backend/schemas.py`, `backend/routers/scan.py`, `frontend/lib/api.ts`, `frontend/components/new-scan.tsx`; create `frontend/tests/operator-confirmation-browser.test.mjs`; extend API boundary tests.

**Interfaces:** Extend the existing scan-module capability response with `authorization_policy`, `requires_operator_confirmation`, `requires_developer_approval`, `requires_domain_verification`, and `allows_lan_targets`. The frontend renders requirements from this response; capability failure disables submission. Managed Full retains the existing ownership requirements.

- [ ] Add fixture-driven browser tests: local mode renders no developer-approval selector or registration prerequisite, requires the checkbox, preserves URL/port/path in Quick and Full requests, and handles 401/403. Managed mode retains approval controls. Delayed/failed capabilities and server policy changes must not lead to automatic authorization or retries under a different policy.
- [ ] Run `node --test frontend/tests/operator-confirmation-browser.test.mjs`; verify failures identify missing behavior.
- [ ] Implement capability-driven rendering and submission, including the target-verification resume path. Keep coverage and unavailable-module messaging accurate. Preserve the current frontend visual changes.
- [ ] Run the new browser test, `node --test frontend/tests/scan-target.test.mjs`, and `npm --prefix frontend run typecheck`; require all to pass.

### Task 5: Verify the complete workflow and deploy locally

**Files:** Modify `.env.example`, `README.md`, private local compose overlays; create `docs/operator-confirmed-scanning-verification.md` containing commands, results, fingerprints, and remaining coverage limits without credentials.

**Interfaces:** Public defaults remain managed. Only the owner's local deployment selects `SCAN_AUTHORIZATION_POLICY=operator_confirmation`; API and workers use the same updated schema and source.

- [ ] Document both policies, exact scope semantics, LAN limits, migration steps, and module availability. Inspect existing local deployment configuration and use its established service names and private overlays without exposing secrets.
- [ ] Run `python -m pytest backend/tests -q`, `python -m pytest scripts/tests -q`, `node --test frontend/tests/*.test.mjs`, `npm --prefix frontend run typecheck`, and `npm --prefix frontend run build`. Run established Compose, PostgreSQL, and contained-runtime checks after inspecting each script's prerequisites; record actual commands and outcomes.
- [ ] Demonstrate authenticated synthetic Quick/Full submissions and rejection cases against disposable fixtures. Record actual module statuses and target observations; authorization success alone does not prove eight working scanner integrations.
- [ ] Back up the local database using its existing private credentials and protect the artifact. Apply the additive migration, rebuild affected images, and recreate affected services with existing volumes. Never run volume deletion commands or initiate external scans.
- [ ] Verify API/worker source fingerprints, policy capability response, verified login, unchanged scan/report history, and synthetic submission after deployment. If deployment prerequisites are unavailable, record that limitation explicitly; do not claim deployment or runtime readiness.

## Self-review

The tasks cover every approved scope and verification requirement. Shared target and authorization interfaces are defined before consumers; five review risks map to explicit tests. Scanner integration expansion is outside this change; runtime coverage is measured separately. Design approval is recorded in the spec; no implementation, test pass, or deployment is claimed by this plan.
