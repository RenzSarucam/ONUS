# ONUS scan performance implementation plan

Execute inline using executing-plans. User requested faster scans; existing
requirements preserve original scanner coverage, current design and history.

Goal: reduce measured elapsed work, and display actual completed duration.
Architecture: measure identical owned-fixture workloads before/after; preserve
all payloads, URLs, scores, auth and cancellation gates. Consider bounded two-way
concurrency for independent unauthenticated OWASP test families only; keep
authenticated scans sequential. Measure AI CPU thread choices before changing.
Tech stack: Python/pytest, React/Playwright, existing Docker images and fixtures.

- [x] Establish OWASP benchmark and failing coverage/cancellation regression tests.
- [x] Implement only measured acceleration without dropping probes or retries.
- [x] Add completed_at to status API/UTC serialization; fix timer and regression.
- [x] Evaluate local AI thread settings; experiment invalidated by concurrent
  owner analysis, stopped without useful measurements. Keep accepted AI settings.
- [x] Run suites, source-matched build, real authenticated Full/browser/AI/PDF
  acceptance, independent review and backed-up owner cutover. No implicit owner
  target rescan; all historical records remain unchanged.
- [x] Verify actual running images/startup/health/data and update continuation.
