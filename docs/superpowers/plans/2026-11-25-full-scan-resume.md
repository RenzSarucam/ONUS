# Full scan acceptance continuation

Goal: finish the interrupted operator-confirmed Full scan verification, then enable only the runtime supported by reproducible evidence.

Spec: `docs/TOOL_RUNTIME.md` and `docs/operator-confirmed-scanning-verification.md`.

Constraints: preserve existing accounts, reports, volumes and ports; use synthetic targets for acceptance; retain exact URL authorization and cancellation checks; report bounded coverage accurately. HTTP targets legitimately skip TLS.

- [x] Recover yesterday's source and unfinished native test. Nine native tests passed; backup/restore verified nine tables and three reports on 25 November.
- [x] Add a reproducible disposable acceptance harness using the real API, PostgreSQL, Redis, Celery worker and host broker, with existing immutable tool images.
- [x] Verify authenticated Full submission, all selected module outcomes, persisted findings and downloadable PDF; investigate and regression-test any failures.
- [x] Verify cancellation/revocation and current backend/frontend regressions.
- [x] Record evidence, runtime limits and deployment status. Activate the local runtime only after the required checks pass.

Outcome: bounded local runtime activated and healthy; existing data fingerprints unchanged. See `docs/FULL_RUNTIME_2026-11-25.md` for exact-image evidence, coverage limits and the unproven earlier Nikto refusal.

Implementation files: `scripts/test_operator_full_runtime.py` owns disposable integration setup and evidence; `backend/tests/test_candidate_postgres.py` owns durable lease regressions. Application changes require a reproduced failure and focused regression.

Review focus: stale shared-technology results, cancellation during tool work, exact port/path preservation, lease budgets, report coverage. No publication or unrelated cleanup.
