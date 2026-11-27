# Git HEAD coverage implementation plan

> Use executing-plans for inline implementation. Track results below.

**Goal:** Extend the fixed Nuclei profile with independently corroborated Git
metadata exposure detection.

**Architecture:** The existing proxy records a bounded content predicate; the
parser corroborates a fixed template ID and path. Scoring and descriptions use
a dedicated finding type. Existing manifest gates still govern activation.

**Tech stack:** Python, pytest, Nuclei YAML, existing Docker runtime.

**Spec:** `docs/superpowers/specs/2026-11-26-git-head-coverage-design.md`.

## Constraints and review focus

No external target scans, credentials, raw response persistence, budget increase,
redirect relaxation, or changes to existing accounts/reports. Check SPA catch-all
responses, forged tool matches, malformed content predicates, conflicting repeated
responses, exact port preservation, and backward compatibility with CSP-only images.

## Task 1: Exposure detection and reporting

- [x] Write/run failing proxy, parser, template/command and scoring tests.
- [x] Implement fixed template, trusted predicate and corroborated parser result.
- [x] Add dedicated scoring, category and accurate remediation.
- [x] Run focused tests and the safe backend suite; record actual results.
- [x] Extend the disposable fixture for future exact-image acceptance.
- [x] Update current status, runtime limits and remaining gates.

## Verification ledger

Initial frontend regression: 25 passed; TypeScript passed. The default Docker
pipe was unavailable inside the sandbox; the existing local desktop-linux
engine was reachable outside it. No installation/startup change was required.

The new tests first failed (14 failed, 14 passed) before implementation. The
focused proxy/parser/scoring suite then passed 248 cases. A fresh read-only
review found the alternate-path CSP issue; its regression failed before the
homepage-only fix and passed after it. A second failing assertion pinned raw
HTTP output omission. The final Git coverage file passes all 29 cases.

Final network-disabled Linux suite: 725 passed, 25 skipped, 32 subtests passed.
Command: `docker run --rm --pull never --network none --read-only --tmpfs
/tmp:size=192m,mode=1777 --user 1000:1000 --workdir /review --mount
type=bind,source=D:/ONUS-publication,target=/review,readonly --env
PYTHONPATH=/review/backend --env "PYTEST_ADDOPTS=-p no:cacheprovider"
onus-remediation-qa:20261120-verified python
/review/scripts/test_backend_offline.py --without-node-fixture`.

Final review: the Important CSP-path issue was fixed and tested RED-to-GREEN.
The minor stale-plan observation is addressed by this ledger. Runtime/image,
browser/PDF and activation were explicitly left to fresh integration evidence;
no activation claim is made from source review.

Final positive and negative exact-image HTTPS/browser fixtures passed. The
positive emitted one Git finding without raw content; the negative emitted none
and retained CSP detection. Each exercised all five tool binaries, persisted
findings, matching browser/API PDF digests and error-free cleanup. Evidence
identities and remaining rollout/coverage gates are in `docs/CURRENT_STATUS.md`.
Existing backend/worker remain healthy on their original image. No deployment,
manifest activation, commit or publication was performed.
