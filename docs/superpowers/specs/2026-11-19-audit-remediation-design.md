# ONUS audit remediation design

The user authorized implementation of the ten prioritized audit fix packages and related usability fixes. The preceding audit and ranked implementation order are the requirements. Continue within the current main workspace as requested; preserve the uncommitted audit. Do not publish or alter existing operational services/data as part of source implementation.

## Approach

Keep FastAPI, SQLAlchemy/PostgreSQL, Redis/Celery and Next.js. Correct verified-credential establishment and transport authentication first. Make coverage/evidence contracts truthful before widening execution. Persist original approvals for queued/running revalidation. Implement contained tools as separate capability-bound jobs, never subprocesses with database/broker access. Keep unaccepted tools disabled. Build and test exact current source with disposable fixtures; historical/runtime results are not acceptance of source changes.

A wholesale rewrite would lose existing scope controls and test coverage. Merely enabling scanner flags would expose an unverified outbound execution boundary. Incremental verified fixes preserve existing controls and make each result reviewable.

## Constraints and decisions

- Regression tests precede behavior fixes. Use existing external dependencies when available; update locks deliberately and recheck advisories.
- No third-party/production vulnerability scanning. Safe fixtures only. No Docker socket exposed to tool processes.
- Approval must bind owner, exact target/mode, expiry, revocation and durable scan identity; unsupported admission must refuse before enqueue.
- Scanning completeness means declared, tested capabilities. Do not claim comprehensive OWASP or protocol enumeration from indicator/session observations.
- Tool execution needs kernel egress isolation, per-request budgets, cancellation, output bounds and provenance. Local fixture parser success alone is insufficient.
- Long evidence must remain available without silent clipping. Unknown coverage means not assessed, never a clean bill of health.
- Do not change operational records to repair historical accounts automatically. Document any later maintenance procedure.
- No commits/pushes or service rollout in this implementation unless separately instructed. Source and runtime verification are reported separately.

## Acceptance

Security regressions, full safe backend suite, frontend unit/browser tests, typecheck and production build; migration/Compose validation; disposable native and per-tool positive/denied-egress tests where available. Any unexecuted integration gate remains explicitly incomplete. Preserve security gates when infrastructure or capacity prevents runtime proof.
