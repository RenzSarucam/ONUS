# Local Full scan continuation — 25 November 2026

This continues the interrupted work at `2dbc299`, including the previously
unverified native operator-confirmation lease test. The supported profile is
bounded observation, not comprehensive vulnerability or exploitability coverage.

## Fixes

- The host broker admits at most three concurrent jobs. A long Web Scan no
  longer keeps a newly queued Nuclei/FFUF job waiting until its worker timeout.
  Each job retains its separate process, namespace, capability and deadline;
  PostgreSQL row locks still serialize shared HTTP-budget changes.
- Broker completion logs use the actual `finished` response, including refusal.
- Local capabilities reflect accepted contained-tool manifests. Without a valid
  manifest, the three contained modules remain unavailable.
- The disposable harness checks the local Docker endpoint before mutation,
  separates evidence collection from cleanup, verifies every subtool outcome,
  compares immutable image provenance and confirms persisted fixture findings.

## Verification

| Check | Observed result |
| --- | --- |
| Linux offline backend suite | 679 passed, 25 skipped, 32 subtests passed |
| Native PostgreSQL/Redis/Celery suite | 13 passed; restore compared 9 tables and 3 stored reports |
| Frontend Node/browser regressions | 25 passed |
| Frontend TypeScript | Passed |
| Three public Compose templates | Validated with synthetic configuration |
| Broker scheduling, transport, cleanup and remote-engine refusal | 7 focused tests passed, overlapping the offline suite |

The offline skips include the 13 separately executed native cases and 12
host/Compose-dependent cases. The Linux QA image omits the Node fixture store
test selection. Deprecation and read-only pytest-cache warnings remain.

Native lease cases revalidate cancellation, a changed origin/port/path,
signature tampering, modified module consent and a revoked operator through a
second PostgreSQL session. Refused late results retain no findings, and the
already spent request remains charged.

`scripts/test_operator_full_runtime.py --https --browser` uses an isolated
database, real authenticated API, Redis, Celery, trusted host broker and the
actual Nuclei, FFUF, ZAP, Nikto and Katana binaries. The browser signs in,
selects Full, checks fresh authorization, submits the exact HTTPS IP/port/path,
opens the persisted report and downloads its PDF. The generated certificate
is trusted only by disposable fixture images; its private key stays inside the
target container. Existing accounts and running application services are not
used by acceptance.

The first HTTP run reproduced the broker queue timeout. After correction, the
HTTP fixture completed and explicitly skipped TLS. The HTTPS browser fixture
then exercised all eight modules and stored 12 findings with 20 charged
contained-tool requests. All five subtools reported success. Web Scan and OWASP
retained `partial` coverage, and browser/API PDF digests matched. The final local
image is checked separately before activation, with its immutable API/proxy base
identities recorded in the evidence.

## Deployment record

The bounded profile is activated in `onus-acceptance-current-1ae7e67` at
`http://127.0.0.1:23000`. All eight capabilities report available. Backend and
worker are healthy; dashboard and readiness return HTTP 200. The separate host
broker is running and bound to the exact current worker ID. Only backend and
worker were replaced; existing accounts, scans and report bytes have identical
table fingerprints before and after cutover. There were no active scans.

The first activation used API/proxy image
`sha256:7fef7aefcb8af14dd00c7f08ac1415e23d0aa5f48790d9f5885cda47dca6d1c7`,
source fingerprint
`be91e591dc1c13ec58a45a223becbdfb46ce089eda97676d6b5da0575e2bae41`.
The source is a dirty snapshot of `2dbc299`, not an exact clean-commit build.
Final exact-image evidence is
`.tmp/operator-full-20261125-release-diagnostic/summary.json`, SHA-256
`f75cdada058fb7fdd1dc5f5266ab7cdfa1672e9fbefa73bc667e86025d133779`.
It records all five successful subtools, eight module outcomes, stored findings,
matching browser/API PDF digests, base image identities and successful cleanup.

One earlier exact-image attempt refused a Nikto result. That attempt did not
capture its raw output, so the cause remains unproven. The diagnostic rerun
saved bounded raw outputs and succeeded with the same application/tool images.
This is not represented as a fixed Nikto defect or guaranteed repeatability;
unexpected tool output remains refused and per-tool failures remain visible.

Private runtime inputs and the restricted database backup remain under
`D:/ONUS-current-local`, including `backup-full-20261125/database.dump`.
The updated `start.ps1` verifies the built source, starts the selected local
stack and launches/reuses the broker only for its recorded worker and source.
It must be run after a Windows login if the host broker is no longer running;
Docker Desktop alone does not launch the separate Windows process. No scheduled
task or system service was installed. Production acceptance and comprehensive
scanner coverage are not established by this local activation.

## Login-page repair, 25 November 2026

The owner's Full scan `71e05aab-5840-4277-90ce-de9c12b66d57` paused with failed
OWASP and Nuclei modules. Signed-scope, metadata-only diagnostic GETs found that
the origin root returned HTTP 302, whereas the exact confirmed login path
returned HTTP 200 with an 82,492-byte HTML response. The collectors incorrectly
used the origin root for their homepage checks, and their 64 KiB response bound
also excluded the actual login page.

The homepage now maps to the original signed URL, including its query. Bounded
homepage query probes retain the original path/query; fixed robots/identity/path
checks remain origin-relative. Redirect following, automatic login and external
destinations remain refused. A shared 256 KiB response bound supports the page
while preserving finite request, output, memory and deadline limits. Root
findings report the confirmed upstream path without its query values.

The updated offline suite passed **684 tests, 25 skips and 32 subtests**.
The exact-image HTTPS/browser fixture used a redirecting root and an HTML login
page exceeding 80 KiB: all five subtools succeeded, OWASP retained partial
coverage, Nuclei completed, 14 requests reached the login page and none reached
the redirecting root. Stored findings and browser/API PDF hashes matched.
Evidence: `.tmp/login-path-20261125-release/summary.json`, SHA-256
`859773b228aef8553555a867a10827de2b932f9b16045ad871d47dd850478f7e`.

The corrected local API/proxy image is
`sha256:847cd1240a2f85c9ff3b169c252ed24bbadb3d61fcfad0c5b0cde9d6bec8db0b`,
source fingerprint
`b8f95e7f10d0de50ab396006ed752b4c58ed092e34f531ae616bd3e9cc377012`.
Backend/worker and the current-worker broker passed health checks after cutover;
all existing database table fingerprints remained identical. A fresh restricted
backup is retained at `D:/ONUS-current-local/backup-login-path-20261125`.
The real scan remains `awaiting_user_decision` with its original outcomes and
unused retry counts. No retry, new scan, credential submission or result rewrite
was performed on the owner's target. The owner can now choose Retry Failed
Modules in the existing UI; fixture success is not a claim that the real retry
has already completed.

## Dynamic login response repair, 25 November 2026

The subsequent real scan `8d56ea88-2e72-410c-bf8d-cd982cd28223` completed with
ZAP and Nikto refused, while Katana/Nuclei/FFUF succeeded. Two bounded anonymous
diagnostic GETs under its original signed scope returned HTTP 200, matching
82,492-byte lengths and CSP presence but different body digests. No page bodies
or cookies were retained. Repeated dynamic login responses reached the parser's
strict duplicate-observation check, which rejected changed body fingerprints
even for checks that only use response headers or requested paths.

Header/path collectors now allow body variation only when status, header
metadata and completeness agree. Variant observations retain a length range
and no selected body digest. CSP claims still require agreeing header absence;
conflicting CSP/status evidence remains refused. FFUF continues to require
strict, stable body fingerprints. Crawler evidence discloses variable content.
The report summary distinguishes actual tool/module failures, limited coverage,
unavailable checks and SSL/TLS not applicable to an HTTP target.

The safe backend suite passed **696 tests, 25 skips and 32 subtests**. The
exact-image HTTPS/browser dynamic login fixture passed all five tool binaries;
ZAP observed two different homepage bodies and Nikto five, without parser
failure. A CSP-present page correctly produced zero Nuclei CSP findings.
Stored results and browser/API PDF hashes matched, and cleanup passed.
Evidence: `.tmp/dynamic-page-20261125-release/summary.json`, SHA-256
`1da20244145c5f3b423e5ad7694002004bc67d22aefee8a714c8edd7fbca6033`.

Current local API/proxy image:
`sha256:3e668660183f810d1aa2609b121d509aacdc64bac3ed3c9c57d56914e18eb84c`,
source fingerprint
`fc9ebac1b5cca128d3d298568ce030cee5321f244a00ca1f43494b7d848d3f1f`.
The guarded local cutover preserved all table fingerprints, accounts and
historical report bytes. Backup: `D:/ONUS-current-local/backup-dynamic-page-20261125`.
Existing report/PDF outcomes remain historical; a newly authorized scan is
needed to produce results with the repaired parsers and coverage summary.
The real target has not been automatically rescanned or relabelled as passed.

All eight tasks are available. Full OWASP Top 10, general CVE coverage and other
unsupported checks listed below are still outside the implemented bounded
profile. HTTP provides no TLS session to assess. Neither partial coverage nor a
correct HTTP TLS skip is represented as an execution failure in new summaries.

## Coverage limits

Recon observes approved DNS and robots.txt, without port/subdomain enumeration.
TLS performs one certificate-verified handshake on the confirmed HTTPS port;
HTTP targets correctly skip TLS. Headers checks the authorized response, and
Technology derives evidence from that response. OWASP performs five bounded
indicator checks. Nuclei executes the repository-owned CSP check; FFUF observes
six fixed candidate paths against a baseline. Web Scan uses its fixed passive
ZAP/Nikto/Katana profile. Arbitrary templates, credentials, exploitation and
unrestricted crawling remain outside this accepted profile.

No third-party target was scanned, and no repository publication was performed.
