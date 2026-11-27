# Original functionality restoration implementation plan

> Use subagent-driven-development for independent implementation tasks; continue
> through integration and acceptance without reopening the approved direction.

**Goal:** Restore original ONUS scanner functionality in the owner's local app.

**Architecture:** Original pure scanner package, supervised self-hosted worker
execution, profile-bound admission, original tool assets and candidate acceptance.

**Spec:** `docs/superpowers/specs/2026-11-26-original-functionality-restoration-design.md`.

## Tasks

- [ ] 1. Restore pinned pure scanner functions and session-aware HTTP adapter;
  preserve full finding families and original timeout semantics. Unit fixtures
  must demonstrate SQLi/XSS/path/redirect testing, richer Nuclei/FFUF parsing,
  TLS/tool parsing and exact-target session restrictions.
- [ ] 2. Bind profile to new scans/authorization; restore dispatch, independent
  technology, target credentials and verification pipeline. Legacy jobs stay
  bounded; migration preserves reports/accounts. Test profile tampering/retry.
- [ ] 3. Restore tool-enabled image/assets and deterministic inventory verification.
  Pin template/wordlist assets; verify actual binaries and required ZAP add-ons.
- [ ] 4. Implement supervised process execution and source/runtime manifest checks,
  authorization/cancellation, result size limits, sanitized child environment.
- [ ] 5. Build candidates and run complete source/native/browser/tool acceptance.
  Fix reproduced defects and document actual module coverage, including genuine
  target-dependent limits; obtain a fresh review.
- [ ] 6. Back up/cut over local runtime with preserved data; verify actual image,
  login, capabilities, worker readiness, synthetic scan and PDF; update handoff.

## Progress and rulings

- The owner explicitly chose original functionality with current design; the
  prior single Git HEAD increment is preserved but does not define this task.
- Use the original local execution model with supervision rather than trying to
  express port scans/active templates through the earlier four-request CSP lease.
- Existing dirty workspace is intentional continuation state; do not discard it.
