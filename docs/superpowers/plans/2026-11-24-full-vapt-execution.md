# Full VAPT Execution Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run every supported collector within a confirmed Full VAPT target scope while Quick remains low impact.

**Architecture:** A signed scan binds mode and URL. Full consent explicitly covers the confirmed origin; Quick stays on its exact URL. External tools obtain per-request permits from the contained broker and run only in an accepted isolated runtime. Reports show actual module coverage.

**Tech Stack:** FastAPI, Celery, SQLAlchemy, pytest, Docker Compose, Next.js, Playwright.

**Spec:** `docs/superpowers/specs/2026-11-24-full-vapt-execution-design.md`

## Global Constraints

- No unguarded worker network requests or subprocess tool fallback.
- Recheck authorization, cancellation and target scope at each network boundary.
- Keep Quick and Full module sets distinct and report partial results honestly.

## Review Focus

- Explicit port and nested path: tests must reject a different port; Quick rejects another path, while Full can inspect sibling paths.
- Redirects: tests must reject another origin in either mode.
- DNS rebinding: tests must pin and validate every connected peer.
- Revocation: tests must refuse a lease after cancellation or changed authorization.
- Missing tool image: tests must show skipped, not silently run on worker.

---

### Task 1: Scoped consent and capability contract

**Files:** `backend/scan_target.py`, `backend/routers/scan.py`, `backend/engagements.py`, `frontend/components/new-scan.tsx`, relevant backend and browser tests.

**Interfaces:** Preserve `ScanTarget`; add a mode-aware URL scope check that accepts only the original URL for Quick and the approved same-origin host and port for Full. Bind scope to `confirmation_digest`.

- [ ] Write failing explicit-port, nested-path, redirect and changed-scope tests.
- [ ] Run targeted tests and confirm expected failures.
- [ ] Implement mode-aware consent and transport checks; display Full path-prefix scope in the UI.
- [ ] Run targeted tests and full offline suites.
- [ ] Commit the scoped-consent change.

### Task 2: Quick passive collectors

**Files:** `backend/tasks/dispatch.py`, `backend/tasks/shared_technology.py`, `backend/tasks/tls_collector.py`, `backend/tasks/base_task.py`, tests.

**Interfaces:** Technology derives only from a successful Headers observation; its pure parser accepts confirmed DNS and IP targets without a managed registry lookup. TLS uses the confirmed HTTPS host and port and reports HTTP as not applicable.

- [ ] Write failing Quick and Full tests for technology derivation and HTTPS/TLS port checks.
- [ ] Run targeted tests and confirm expected failures.
- [ ] Implement the two guarded collectors without extra technology requests.
- [ ] Run targeted tests and full offline suites.
- [ ] Commit the passive collectors.

### Task 3: Bounded Full HTTP collectors

**Files:** `backend/tasks/bounded_web.py`, `backend/tasks/dispatch.py`, `backend/net_guard.py`, tests.

**Interfaces:** Recon and OWASP fetch only URLs on the signed origin, within existing request/time/body budgets.

- [ ] Write failing root-path, nested-path, redirect and budget tests.
- [ ] Run targeted tests and confirm expected failures.
- [ ] Implement bounded Full collector routing and preserve partial coverage labels.
- [ ] Run targeted tests and full offline suites.
- [ ] Commit bounded collectors.

### Task 4: Isolated tool runtime

**Files:** `backend/contained_leases.py`, `backend/tasks/contained_tool.py`, `backend/tool_runtime/`, runtime and integration tests.

**Interfaces:** Lease carries signed scan origin, accepted image identity, method/path budget and cancellation state; every proxy request obtains a permit before egress.

- [ ] Write failing lease/proxy tests for same-origin path scope, port mismatch, revocation and request budget.
- [ ] Run targeted tests and confirm expected failures.
- [ ] Implement scoped leases and three collectors separately: Enumeration, Nuclei, Web Scan.
- [ ] Verify accepted images and full disposable service integration; keep a missing image visibly skipped.
- [ ] Commit each independently accepted tool collector.

### Task 5: End-to-end coverage and deployment

**Files:** `backend/tasks/scan_orchestrator.py`, report and browser tests, deployment documentation.

**Interfaces:** Quick runs only three modules; Full selects eight and records real success, partial, skipped, failed and not-applicable states.

- [ ] Run synthetic Quick and Full jobs with exact URL/port/path fixtures.
- [ ] Verify report/PDF coverage and no invented assessment claims.
- [ ] Run CI-equivalent backend, frontend, Compose and disposable integration suites.
- [ ] Build reviewed images, deploy without deleting volumes, verify health, and commit documentation.
