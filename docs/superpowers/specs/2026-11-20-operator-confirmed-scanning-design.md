# Operator-confirmed scanning

Status: design and verification plan approved by the owner on 2026-11-24 (Australia/Perth). Implemented, verified, and deployed to the owner's existing local installation on 2026-11-24. See `docs/operator-confirmed-scanning-verification.md` for execution limits and evidence.

## Requested behavior

On the owner's local ONUS deployment, a signed-in verified operator enters a domain or URL, selects Quick or Full, confirms authorization, and starts an assessment. No developer-approval dropdown, separate application registration, or domain ownership challenge is required in this local operator-confirmation mode.

## Approach

Use an explicit deployment authorization policy with two modes: the existing managed approval policy and a local operator-confirmation policy. Select the latter for this owner's installation. The operator confirmation becomes a durable, scan-specific record of the operator, exact target, selected modules, and confirmation time. It does not claim independently verified developer approval.

Simply hiding the dropdown leaves API and worker checks rejecting submissions. Globally deleting authorization checks also removes protections from deployments that need managed approvals. An explicit policy shared by admission and execution supports the requested local workflow while retaining coherent authorization records.

## Scope and execution

- Keep operator login and email verification.
- Require explicit authorization on every submission; reject unchecked requests at the API.
- Remove developer-approval selection in operator-confirmation mode and show the actual requirements returned by the server.
- Recheck the same persisted authorization policy and exact target in workers and tool leases. Never turn a failed scan into an authorized job by changing only frontend state.
- Handle URL scheme, host, explicit port, and path consistently. The existing host normalizer discards port and path; this must not silently convert the user's URL into a different target.
- Support intentional LAN targets in the local policy through exact target scoping. Continue blocking loopback, link-local/metadata, multicast, unspecified destinations, and redirects or discovered hosts outside scope. Do not bypass target defenses or IP bans.
- Retain request limits, timeouts, cancellation, containment, and accurate module coverage. Unsupported execution must be reported explicitly rather than marked successful.
- Existing scans, account data, PDFs, and managed approvals remain intact. Existing jobs retain their original authorization semantics.

## Files and areas

Frontend: `frontend/components/new-scan.tsx`, capability/request types in `frontend/lib/api.ts`, target parsing, and browser tests.

Backend: `backend/config.py`, `backend/schemas.py`, `backend/models.py` and an additive migration if needed, `backend/routers/scan.py`, `backend/engagements.py`, `backend/target_policy.py`, capability responses, worker scope validation in `backend/tasks/dispatch.py`, and downstream transport/tool lease scope consumers.

Deployment: environment examples, documentation, and the private local compose overrides. Rebuild affected images and verify the running source fingerprint.

## Verification

Test confirmed versus unchecked submissions, verified versus unauthenticated operators, Quick versus Full, explicit ports and URL paths, intentional LAN addresses, forbidden destinations, scope-changing redirects, and queued-worker authorization consistency. Confirm managed-policy rejection, expiry, and revocation tests still pass. Check no developer-approval control is rendered in the local mode, and demonstrate submission using synthetic fixtures before a live scan. Run meaningful backend, frontend, type, build, and containment checks, then deploy without deleting database volumes or automatically scanning an external target.

## Limit

Changing authorization alone does not complete the eight scanner integrations. Runtime readiness and module coverage must be demonstrated separately and reported accurately.
