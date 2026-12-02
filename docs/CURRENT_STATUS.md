# ONUS current status — 2 December 2026

**Owner clarification:** restore original open-source ONUS functionality while
retaining the current visual design. The Git HEAD increment below is not the
restoration goal. See [continuation memory](CONTINUE_ONUS.md) for the current
stopping point and original-source restoration matrix.

## Active original runtime

The original scanner runtime is now active at `http://127.0.0.1:23000`.
API, worker, frontend and local AI are healthy; the API exposes the original execution
profile and all eight modules. The current visual design is retained.

The report accuracy release is deployed. HSTS applicability, CSRF/unknown-cookie
purpose, SameSite parsing, CSP script-policy interpretation, crawler coverage
claims and endpoint/service inventory descriptions are corrected. Header findings
retain their actual response URL/status and full bounded header context. Inventory
observations receive no CVSS/OWASP vulnerability rating. The primary summary is
built from recorded evidence and coverage; AI still explains the three highest
priority AI-routed findings. Unknown/partial coverage is labelled explicitly,
and the score describes observed findings rather than overall application safety.

Validation:870backend/helper tests and32subtests passed,25skipped;32frontend
tests and TypeScript passed. Genuine authenticated HTTPS Full execution completed
all8modules/native tools, JSON login, cancellation cleanup, realAI, browser login
and matching browser/API PDF download. Its original execution summary remains
failed solely on a stale public-cookie fixture expectation. Saved execution
evidence was accepted after correcting that fixture contract, preserving the
original failed summary separately;12focusedharness tests pass. Evidence:
`.tmp/onus-accuracy-reviewed-full-20261202/summary.json`.

AI writing also passed an actual probe inside the deployed worker, including
PDF text verification and unchanged deterministic numeric fields. Qwen2.5:3B,
three-finding cutoff,4GiB/4CPUs/private CPU service/read-only weights/no hostport
and automatic unloading remain. Original7B retained. CPU inference varies with
host load; candidate probe126.6s, deployed probe234.65s.

Cutover used a private database/config backup with actual isolated restore proof.
Migration head remains `c35bd8902e61`. All8historical table/PDF hashes were
preserved:1account,12scans,6reports. Uploaded ROP PDF unchanged. No owner target
was scanned or retried. Startup/source/broker/HTTP/timer checks pass.

Backend/worker image:
`sha256:e4203538ac92b9517d0940070edd86759271dcb9e0cac4aec572b5a834072de9`.
Frontend image:
`sha256:a05b8b6143c3a94fc7d0d6c5322416961dc9f78ff40b4ced4f143a5f93b4521e`.
Final live proof: `.tmp/onus-accuracy-final-verification.json`.
Existing historical reports retain their original content; new scans use the fixes.

Controlled fixtures demonstrate these execution paths; they do not establish
public DNS/WHOIS/subdomain coverage or real CVE exploitation. See the current
[handoff](CONTINUE_ONUS.md) for exact evidence, private backup pointer and limits.

Anonymous OWASP checks now overlap two independent families while retaining
the original payloads and coverage. Authenticated checks stay ordered. The final
controlled latency benchmark was1.58x faster with the same21requests; real-target
overall speedup has not been measured. Completed elapsed time now uses the stored
finish timestamp. Constrained local AI output avoids the observed malformed
response retry on the saved workload. Final live verification passed:
`.tmp/onus-accuracy-final-verification.json`.

## Historical bounded-profile work

The remainder records earlier work and is superseded by the active checkpoint.

**Screenshot outage repaired:** the three tool modules timed out because the
Windows host broker was absent after login. A verified deployed-source broker
is running again; the tested current-user `ONUS contained broker at login` task
restores it after Docker starts. Startup now uses frozen, hash-checked deployed
dependencies rather than unbuilt repository parsers. The existing paused HTTP
scan was not retried or rewritten; its TLS skip is applicable. OWASP partial
coverage is still an implementation limitation requiring functional restoration.

The owner prioritizes expanding actual scanner coverage. The installation's
accepted 25 November profile has all eight bounded modules available; this is
not broad upstream scanner parity or production acceptance. See the
[runtime record](FULL_RUNTIME_2026-11-25.md) and the
[source coverage comparison](UPSTREAM_PARITY_RESEARCH_2026-11-25.md).

## This continuation

Added a second fixed Nuclei template for `/.git/HEAD`. The trusted proxy checks
the complete body independently and retains a boolean plus fingerprint. HTML
catch-alls, error statuses, truncated/oversized content, forged template paths
and conflicting repeated responses cannot produce this finding. The existing
CSP template is now explicitly bound to the homepage path. The dedicated
metadata finding has a confidentiality-only CVSS 5.3 vector and remediation
that does not claim repository reconstruction or credential compromise.

The four-request/60-second Nuclei lease, signed confirmed origin, request-time
authorization, cancellation and accepted-image gates remain in place. A new
`--git-head-fixture` option tests the disposable Full pipeline with synthetic
metadata, including persistence and browser/PDF delivery. The runtime Dockerfile
packages the new template; candidate verification uses separate local images.

Also excluded `.tmp`, pytest scratch and local agent/cloud configuration
directories from the backend Docker context. Existing accounts, stored reports,
runtime manifests and running services have not been changed by this work.

## Verification

- Frontend regressions: 25 passed. TypeScript check: passed.
- Final Linux safe suite: 725 passed, 25 skipped, 32 subtests passed; no network,
  read-only source mount. Two deprecation warnings remain.
- Focused proxy/parser/scoring suite: 248 passed before the final CSP-path fix.
- Review reproduced the CSP alternate-path flaw; its regression failed before
  the fix and passed afterward. All 29 dedicated Git coverage tests pass.
- Docker is reachable through the local `desktop-linux` context outside the
  sandbox. The initial host suite had one missing-OpenSSL failure; the Linux
  suite exercises that TLS test successfully.
- First synthetic candidate run failed because its overlay image omitted the
  shared HTTP-limit dependency. That import failure was reproduced separately
  and the overlay repaired. An intermediate diagnostic run succeeded but retained
  the synthetic Git body in Nuclei JSONL. The final command adds `-omit-raw`,
  verified by a failing-then-passing command regression and actual tool output.
- Final positive HTTPS/browser Full fixture passed: five successful subtools,
  eight recorded module outcomes, one Git metadata finding, 15 total findings,
  21 charged contained-tool requests, no persisted raw Git content, and matching
  browser/API PDF digests. OWASP and Web Scan remain partial. The raw Nuclei
  JSONL also omits HTTP request/response pairs. Cleanup/evidence error lists
  are empty.
- Final negative HTTPS/browser Full fixture also passed with zero Git findings,
  the existing CSP finding, 12 total findings, 21 contained-tool requests and
  matching browser/API PDF digests. All five subtools succeeded. Both final
  fixtures cleaned up without errors; no labelled acceptance/tool containers
  remain. The owner's backend and worker are healthy on their original
  `sha256:3e668660183f810d1aa2609b121d509aacdc64bac3ed3c9c57d56914e18eb84c`
  image.

These are separate overlapping runs, not additive test totals. No dependency
downloads, external target scans or publication were performed.

## Remaining work, in priority order

1. Prepare a data-preserving local cutover for the verified Git HEAD candidate.
   Current accepted scanner images
   still implement the earlier CSP-only Nuclei profile.
2. Expand reviewed Nuclei templates and evidence adapters beyond these two
   checks. General CVE/category coverage is still absent.
3. Expand Web Scan alert normalization and crawl coverage, and OWASP tests and
   endpoint coverage. Both modules still report partial coverage.
4. Add the missing recon port/service/subdomain tools, TLS protocol/cipher
   assessment, technology/WAF tool families, and broader enumeration coverage
   with appropriate transport and evidence contracts.
5. Implement target-authenticated scanning and general replay verification.
   Signing in to ONUS does not establish authenticated testing of a target.
6. Complete production-specific image/SBOM, deployment and operational acceptance.

Each coverage increment needs positive and negative synthetic fixtures,
confirmed-scope enforcement and accurate API/dashboard/PDF results. Existing
bounded-profile acceptance is not evidence for newly added capabilities.

## Candidate evidence

Final positive evidence: `.tmp/git-head-20261126-final-positive/summary.json`,
SHA-256 `d2170138ad95e078dfe9688443a7d32783a39c32cfe21860a3721617226de578`.
Final negative evidence: `.tmp/git-head-20261126-final-negative/summary.json`,
SHA-256 `a2e7268633630c5c8a470ffba4a53ec42657f7f9ab2e506b1ac1bf82cc908417`.
These artifacts contain synthetic identities and stay outside Git and Docker
build contexts. Candidate source is an uncommitted snapshot of `013a8be`.

Pre-fixture immutable image identities (the harness additionally builds temporary
certificate-trusting API/proxy derivatives and records those separately):

- API/proxy: `sha256:de1f8721040af1326fd84edfd3199bbe901c97fb73fb1bdbee6ab6f3933ec044`.
- Tools: `sha256:ddba4ba16eefaa4eacd716aec167b3ad224fd74dc4ca21d28f171867c7de6f82`.
- Existing ZAP: `sha256:516bd2a160e1e6a71194d6ca6dc587ec46d179c5e6eac3c099f17c6a28db0a4f`.

Reproduce against locally prepared images with:

```powershell
python scripts/test_operator_full_runtime.py `
  --app-image onus-git-head-api:20261126 `
  --proxy-image onus-git-head-api:20261126 `
  --tool-image onus-git-head-tools:20261126 `
  --https --browser --dynamic-login-fixture --git-head-fixture `
  --output .tmp/git-head-positive-new-run
```

Omit `--dynamic-login-fixture --git-head-fixture` for the nonexposed Git fixture
with the existing CSP-positive homepage check. Use a fresh output directory.
This harness creates only disposable synthetic resources; it does not replace
the running installation or update its manifests. The candidate overlay recipe
is retained at `.tmp/git-head-candidate.Dockerfile`; production tool packaging is
in `backend/tool_runtime/Dockerfile` and must use a source-matched app image.
