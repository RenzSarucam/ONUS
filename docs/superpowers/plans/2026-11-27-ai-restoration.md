# ONUS AI Restoration Implementation Plan

> Execute inline using executing-plans; request an independent code review before deployment.

**Goal:** Restore working original local AI report analysis in the owner app.
**Architecture:** Original provider adapter, deterministic score/template lanes,
private CPU Ollama service with persistent Qwen 2.5 models. The owner selected
Qwen 2.5 3B and an AI summary plus the three highest-priority AI-routed findings
for this PC. The original 7B model is retained; all scanner findings stay in reports.
**Tech Stack:** Python requests/pytest, Docker Compose, Ollama.
**Spec:** `docs/superpowers/specs/2026-11-27-ai-restoration-design.md`.

## Constraints and review focus

Preserve design, numeric scoring, accounts and historical report bytes. Never
expose AI ports or secrets. Validate wrong IDs/types, malformed JSON and missing
fields; cap prompt and output text; outages must preserve useful report output.
Actual local inference and source-matched deployment are required for success.

## Tasks

- [x] Add failing provider/pipeline regression tests in `backend/tests/test_ai_restoration.py`.
- [x] Restore adapter/routing in `backend/analysis/ollama_client.py`; add configurable model in `backend/config.py`; verify tests and full offline suite (846 passed,25 skipped,32 subtests).
- [x] Provision official Ollama with persistent Qwen model; verify actual synthetic AI response and record runtime/model identities.
- [x] Build/inventory source-matched AI candidate; test actual report/PDF path and obtain independent review. Actual400-finding replay and authenticated Full/browser/cancel/PDF passed.
- [x] Back up private runtime/database, deploy candidate/private model network, verify hashes/health/startup and update handoff. All8 data-table hashes preserved; actual deployed worker AI/PDF probe passed.
