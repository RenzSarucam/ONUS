# ONUS continuation memory

Updated 10 December 2026, Australia/Perth. This is the active handoff.

## README and frontend preview (10 December 2026)

User requested a README cleanup and clarified they want a screenshot/preview
while Docker is unavailable, not a Docker repair. Replaced the contradictory
historical README with an overview, real UI screenshots, frontend-only startup,
accurate Compose purposes and dated release evidence. Preserved the previous
README in `docs/README_HISTORY.md`.

Captured `docs/images/onus-preview.png` and `onus-sign-in.png` from the existing
frontend using local Edge, without mocked APIs/accounts or a running backend.
The scan page correctly displays authentication unavailability and disables
assessment. Existing design/source, accounts, runtime and historical reports
were unchanged. No target requests, Docker operations or deployment performed.

Local preview uses Node24, installed dependencies and Webpack on
`http://127.0.0.1:3002`. Turbopack could not resolve the existing local Next
package layout; `--webpack` worked without config changes. In-app browser tools
were unavailable, so screenshots used the existing fixture Playwright package
and Edge. Both pages rendered without browser page errors; images visually
inspected. Current scanner parity evidence remains the December2 release below,
not these UI screenshots. Docker availability was reported by the user and was
not diagnosed or repaired in this task.

Documentation verification: `git diff --check` passed; all9local README links,
balanced code fences, original README archive equivalence and both1440x1080PNG
signatures/dimensions passed. Preview was left running on loopback port3002;
restart with the README command if its session has ended. No application code
changed, so the full scanner/test suites were not rerun for this docs task.

## User's intent

The user wants the original open-source ONUS scanner functionality working in
their own installation. Their intended customization is visual design only.
They object to reduced collector coverage and failing/skipped modules. Restore
functional parity while preserving the current design and existing data. Their
instruction is to keep this memory ready so typing `continue` resumes the work.

## Current task and stopping point

### Frontend CI timing fix (2 December; local, not pushed)

Owner supplied failed GitHub push check for commit1e5b21a. Read authenticated
GitHub metadata/logs using existing Git credentials without printing credentials
or changing remote state. Push run46799094591 failed only the browser test
`changing the confirmed target requires another confirmation`, immediate
isChecked() returnedtrue before React's domain-change effect cleared consent.
Same revision's PR run46799188653 passed. User pasted identical failure log.
Added a condition-based wait for the original checkbox to become unchecked;
both existing unchecked and disabled-submit assertions remain mandatory.
Also fixed the already observed severity-summary race: delayed fixture findings
response300ms reproduces original Loading-state failure, then wait for the
actual recorded-finding count before asserting contents. No production changes.

Verification:32frontend tests and3offline browser tests passed; TypeScript
passed. All3focused timing regression repeat runs passed; results
`.tmp/onus-ci-race-repeat-*.log`. Exact GitHub log retained locally in
`.tmp/onus-ci-frontend-failed.log`; summary red/green reproduction logs retained.
No commit/push/remote rerun/deployment performed. GitHub remains unchanged until
the patch is published. Running accuracy-release images/data are unchanged.
Working frontend test hashes now differ from accepted build provenance; a later
accepted-source/frontend cutover should incorporate these tests rather than
altering the old accepted manifest to conceal the difference.

### Report accuracy release COMPLETE (2 December 2026; authoritative)

User asked "can you fix it?" after the ROP report review. Corrections are now
DEPLOYED at http://127.0.0.1:23000, preserving the current design, original8
scanner modules, target-authentication flow and every historical record/PDF.
No owner target was rescanned. Original uploaded PDF SHA256 remains
96e81d87a9d912df917c1b7420514ea2ffc84b7fdf22a4aa6bd606fd327c21ce.

- Backend/worker `onus-original-accuracy:20261202`:
  `sha256:e4203538ac92b9517d0940070edd86759271dcb9e0cac4aec572b5a834072de9`.
- Frontend `onus-original-frontend-accuracy:20261202`:
  `sha256:a05b8b6143c3a94fc7d0d6c5322416961dc9f78ff40b4ced4f143a5f93b4521e`.
- AI image/model/resources unchanged from accepted speed build: Qwen2.5:3B,
  max3AIexplanations,4GiB/4CPUs/repack1/private network/no hostport/read-only
  weights/unload after generation. Original7B retained. Numeric scoring stays
  deterministic; inventory observations intentionally carry noCVSS/vector/OWASP.
- HSTS requires final HTTPS DNS hostname; HTTP/IP not-applicable remains Info.
  Cookie purpose hints distinguish JS-readable CSRF/unknown cookies from session
  candidates; SameSite values preserved. CSP parses effective script directives,
  nonce/hash overrides and multiple policies rather than flagging style-inline.
- Removed Katana-vs-ZAP-alert JS-only vulnerability inference. Real tools retained.
 404/unknown endpoint candidates and IP/root HTTP services have accurate context.
  Nikto missing-header suggestions without retained responses are attributed,
  unscored observations. Actual response URL/method/status and allowlisted header
  values retained; different responses do not deduplicate into one claim.
- AI prompt context sanitized/whitelisted/bounded. Primary executive summary is
  factual evidence/coverage text; model summary retained internally for audit,
  AI finding explanations remain. PDF/dashboard label observed score and limited
  coverage, including successful subsets and historical unknown coverage.

Validation:870backend/helper tests passed,25skipped,32subtests;32frontend tests
passed, TypeScript and source-proven offline builds passed. First concurrent
browser run had an existing loading-state assertion race; isolated/fullrepeat
passed. Source proof171backend/migration files and65frontend+2buildinputs.
Two independent reviewers found no remaining blockers after corrections.
Six-page offline ROP-derived PDF rendered and all pages visually inspected:
`.tmp/onus-accuracy-pdf`, SHAad90c2767801406feada42e4bd83da773c15cd77f72924b8658278692ba7eec7.

Genuine controlled Full execution `.tmp/onus-accuracy-full-20261202`:
scan788cafeb-1c04-4a0f-9de2-bed58237b9c1 all8modules/native tools succeeded,
authJSON/cancellation/actualAI/browser/PDF succeeded;726912bytePDF SHA
2a79f76ceff55579d1b1d259abdcbe49d8f17965149c3ad7d93c977fd1f8b31a.
Original execution summary stays FAILED due solely to an obsolete test expecting
cookie_missing_httponly for harmless fixture_observation=public. Corrected the
fixture contract to require exact unknown-purpose cookie Info/CVSS0 instead;
12focusedharness tests pass, including rejection of a wrongly scored observation.
No native/tool/coverage gates weakened. Saved genuine evidence was accepted after
correcting the fixture contract in a SEPARATE reviewed validation directory:
`.tmp/onus-accuracy-reviewed-full-20261202/summary.json`. It preserves original
failed summary and records correction/hash/no-rerun provenance. Do not describe
the original execution summary as passed. Nuclei took longer than baseline but
continued requests and completed without timeout/coverage reduction.

Candidate realAI/PDF probe passed126.6s; deployed-worker probe passed234.65s,
noDBwrites: `.tmp/onus-accuracy-live-probe` / `onus-accuracy-deployed-probe`.
PDF text and deterministic numeric fields checked; actual descriptions differ
from fallback. Livecheck `.tmp/onus-accuracy-final-verification.json` PASSED:
all4services healthy,8historical table hashes unchanged,1user/12scans/6reports,
source/broker/HTTP/persistedUTCtimer/unloadedmodel verified. Owner backup and
actual isolated restore proof:
`D:/ONUS-current-local/backup-accuracy-20261202-084356/`.
Migration head remainsc35bd8902e61. Startup command and refreshed idle broker pass.
Private deployment-status/source manifest/runtime manifest updated. Rollback
restores prior exact4images/configuration includingAI; no destructive DB restore.
Plan `docs/superpowers/plans/2026-12-02-report-accuracy.md` complete.
No remaining work for this accuracy request. Future scans use the fixes;
historical PDF content is intentionally unchanged. Local CPU inference still
varies with host load; do not promise specific real-target runtime or blanket
security correctness/parity from controlled fixtures alone.

### Active deployment checkpoint (1 December 2026)

### Historical report-quality review (1 December; fixed by release above)

User supplied D:/RenzProject/ROP ONUS report.pdf and another developer's criticism.
Read all18pages locally/network-none, no target requests. SHA256
96e81d87a9d912df917c1b7420514ea2ffc84b7fdf22a4aa6bd606fd327c21ce.
Extraction `.tmp/rop-report-review/extracted.json`/extracted.txt. It is original
27Nov scan a3858333-f82f-4eea-9a38-5b9944926314, not a new Dec1 scan. PDF states
36findings:0confirmed/36probable;5Medium/11Low/20Info,11/100lowrisk, INCOMPLETE.
Defects identified at review time (corrected by December2 release above;
historical PDF remains unchanged):
- pp2,5-7 missingCSP/Permissions/XContent/Referrer claims conflict with pp14-15
  header-present evidence. URLs /rop/login vs/rop/login/ and HTTP403vs200 differ;
  require per-response context, cannot assume same response or global absence.
- p3 XSRF-TOKEN missingHttpOnly5.4 and adviceaddHttpOnly is potentiallywrong for
  Laravel/Axios-style JS-readable CSRF cookies (framework not proven from PDF).
  Official Laravel12 CSRF docs explain JS reads XSRF-TOKEN for X-XSRF-TOKEN.
  Header scanner currently flags all cookies uniformly without purpose context.
- p4 HSTS Medium4.2 plusp7duplicateLow on HTTP IP target is misapplied. RFC6797
  8.1/8.1.1 ignoresHSTSoverHTTP and excludesIP-literalhosts. HTTPS/domain transport
  posture still needs review; simply addingHSTS on this HTTP IP is not valid fix.
- p5 24JS-only endpointsLow3.1 is a scanner coverage comparison, not demonstrated
  appvulnerability. Currentwebscan comparesKatana URLs to ZAP ALERT URLs (not
  fullspiderinventory) and runs comparison even whenZAPfailed. Critical semantics
  bug: noZAPalerts does not mean spider neverdiscovered URLs.
- p14 endpoint descriptions claim existence despite404/blankstatus; p13IPURL
  labelledsubdomain. These are inventory/classification problems.
- pp13/16 show403, but PDF does not prove firewall/WAFcause. p17NoWAFdetected is
  nondetection, not proofabsence. pp18ZAPfailed/TLSHTTPskip/IDORnotassessed.
- Securecookie/sessionHTTP,CSPunsafe-inline/eval and openRPC/SMB/MySQL/VNC ports
  can merit deployment/hardening review; report alone does not prove exploit,
  publicexposure, SQLi, IDOR, or justifyblanketapplicationcodechanges.
No target scans, owner data/report edits or deployment changes for this review.
If user asks to fix report accuracy next: preserve history/design, add failing
regressions for applicability/cookiepurpose/crawlcoverage/responsecontext first.

### Previous performance release COMPLETE (1 December; superseded images)

Live app http://127.0.0.1:23000 is healthy. The owner requested faster scans;
new performance/timer/AI reliability changes are deployed and verified.

- Backend/worker `onus-original-speed:20261127`:
  `sha256:31401c6948abe4be21ea3999bba8adf56d8bc27f54cc4f77900771f1fcb29c90`.
- Frontend `onus-original-frontend-speed:20261127`:
  `sha256:83796c7c6c8f7115645be01dffcafe742a54cda180e8748e6f0744dd6d5ce547`.
  Build verifies all65source files plus2build inputs; carried provenance matches
  current frontend hashes. Current visual design remains unchanged.
- AI remains contained Ollama4da5867/modelQwen2.5:3B,4GiB/4CPUs/repack1,
  private internal network/read-only weights/no host port/unload after response.
  Owner-selected AI_MAX_FINDINGS3 and scanner multiplier3 retained. Original7B
  model retained; rejected native Windows runtime stays off.
- Anonymous OWASP families overlap at most2, separate sessions/copied confirmed
  scope. Authenticated families remain ordered on their original shared session.
  Same payloads/URLs/retries/timeouts; soft deadlines stop queued/new requests
  promptly and retain finished family findings. No coverage was removed.
- Terminal timer now uses persisted completed_at, explicitlyUTC. Active timer
  retains ticker. Historical scans/PDFs are not rewritten.
- Ollama output is schema-constrained with short batch-local wireIDs mapped
  back to unchanged original findingIDs. Numeric scores stay deterministic.
  Actual failed91finding workload replay passed with ONE provider request,
  all3explanations/numeric invariance/PDF text verified (577.28s). Earlier loose
  response retry/fallback run is retained as failed, not relabelled successful.

Final evidence:

- Suite855passed/25skipped/32subtests,23browser tests and TypeScript passed.
  `.tmp/onus-speed-structured-suite.log`, `.tmp/onus-speed-browser-suite.log`,
  `.tmp/onus-speed-typecheck.log`. Independent reviews have no remaining blockers.
- Final controlled latency benchmark: same21original requests/results,
  sequential0.851s vsparallel0.539s (1.58x). Actual guarded HTTP fixture confirms
  same requests and peak2. `.tmp/onus-owasp-speed-benchmark.json` includes final
  sourceSHA. This is NOT a measured real-owner-target overall speedup.
- Exact-release authenticated HTTPS Full/native/all8modules, JSON login,
  cancellation cleanup, actualAI, browser and matching browser/API PDF passed:
  `.tmp/onus-speed-structured-full-20261201/summary.json`, scan
  dfde8a9b-eecc-45d5-bbad-b6e036a859e8. PDF229490bytes SHA256
  1bb0a5175dd15823b1513e6e2a92b379e1d5b646e2dafeca96d266330e9d4eff.
  All owned test resources cleaned. Sourceproof169backend/migration files:
  `.tmp/onus-speed-source-proof-20261201.json`.
- Backed-up cutover passed, private backup
  D:/ONUS-current-local/backup-speed-20261201-083007/. Actual pg_dump restored
  and compared in isolated PostgreSQL. All8complete non-version table hashes,
  including scan execution_profile and storedPDF bytes, preserved:1user,
  11scans,6reports;3cancelled/6complete/2failed. Revisionc35bd8902e61 unchanged.
  `.tmp/onus-speed-cutover-20261201.log`. No owner target scanned/retried.
- Actual deployed worker AI/scoring/PDF-text probe passed without DB writes:
  `.tmp/onus-speed-deployed-probe/summary.json`. Saved start.ps1 exits0; source,
  broker/currentworker, livehomepage/sign-in/readiness200 and original8modules
  pass. `.tmp/onus-speed-postdeploy-http.json`,
  `.tmp/onus-speed-startup-verification.log`.
- Final post-startup verification:
  `.tmp/onus-speed-final-verification.json`: all8table hashes unchanged,
  4app/AIserviceshealthy, actualstoredendUTC/elapsed verified, source/broker/
  liveHTTP/actualAI/PDF verified and model unloaded. Private deployment-status
  records current images and performance evidence.

1December recovery: Docker Desktop engine was stopped, so it was started from
LOCALAPPDATA/Programs/DockerDesktop/Docker Desktop.exe. PostgreSQL recovered
normally and became healthy. Broker recovered. No global startup settings were
changed. Old interruptedNov27Full had no summary and is NOT accepted;
16owned resources cleaned with evidence retained. Check Docker first for a
future availability report; do not replace/delete databases or historical PDFs.

Next continuation: work is complete; inspect current health/user's next request.
Do not redo deployment or auto-launch owner target scans. CPU AI still takes
minutes; no fixed real-target duration is promised. Known old target ZAP startup
failure below has not been proved fixed on that target; diagnostics were deleted
by the old runner. Controlled fixtures do not prove public DNS/WHOIS/subdomain
behavior, real CVE exploitation or comprehensive real-target parity. Keep backups,
models/design/accounts/reports and all intentional uncommitted changes.
Spec/plan: docs/superpowers/{specs,plans}/2026-11-27-scan-performance*.md.

### Latest owner scan diagnosis (27 November; follow-up)

Latest timing question: screenshot Complete/31:40 overstates actual job duration.
For scan a3858333, DB start06:37:55.821610UTC/end07:01:47.762886UTC =1431.94s
(23m52s). Collector timestamp06:53:09.481260UTC means collection15m14s, subsequent
verification/AI/PDF8m38s. OWASP911.26s (15m11s) is the collection bottleneck;
Web305.44s (5m05s), Recon116.2s/Nuclei114.96s overlap, do not add all durations.
ai_unavailable=false. UI bug identified read-only: scan-status.tsx computes elapsed
as browser `now - started_at` and terminal polling/ticker stop without using
completed_at; opening/returning after completion can overstate duration. Not
fixed/deployed in this explanation-only turn. Preserve existing design and data.

User asked why screenshot shows TLS skipped/Web Scan partial. Read-only DB
inspection matched new original-profile scan
`a3858333-f82f-4eea-9a38-5b9944926314`, target
`http://10.10.99.81:99/rop/login`. At inspection status=analysing; do not restart,
cancel or overwrite it. Module results:6 success, TLS skipped, Web Scan partial.
TLS exact reason: `TLS not applicable to an HTTP target` (correct applicability).
Web Scan: Katana and Nikto success, ZAP failed/incomplete,31 findings preserved,
305.44s duration. Saved error mentions startup/scan budget/connection failure;
it does NOT distinguish the exact ZAP cause. No missing tools/assets recorded.
Follow-up inspection at user's request: local ZAP tool record lacks `ready`,
whereas process facade sets it immediately after successful local API readiness.
Worker RestartCount0, memory.events max/oom/oom_kill all0, no retained Docker OOM
events. Original per-scan ZAP home and runner stderr are deleted by supervisor's
TemporaryDirectory/TemporaryFile cleanup; launcher stdout/stderr go to DEVNULL.
Thus original detailed Java/bind/readiness error cannot be recovered now.
Network-none disposable startup probe on exact deployed image/resources passed:
ZAP2.17.0 ready8.13s, no target requests, probe container cleaned. Evidence
`.tmp/onus-zap-startup-probe.json` (logs retained), script
`.tmp/probe_zap_startup.py`. This does NOT establish that original scan's ZAP
problem is fixed or identify the exact underlying cause; only startup/readiness
stage is implicated. To diagnose recurrence, preserve bounded, sanitized startup
diagnostics before cleanup and reproduce in an owned fixture; no owner target
rescan, source change or deployment was performed. Scan now complete at
2026-11-27 07:01:47 UTC; historical partial/skipped results preserved.
Fixture acceptance does not establish success on this real target. If user asks
to fix ZAP, inspect retained diagnostics/reproduce safely; do not merely relabel
partial as complete. No target requests, rescan, DB writes or deployment changes
were made for this explanation. AI is a separate stage from these collector results.

### Historical AI restoration (27 November; superseded by performance release above)

The owner requested restoring the original AI, then explicitly chose faster
reports: an AI summary plus the three highest-priority AI-routed findings.
The accepted build is now active at http://127.0.0.1:23000. All scanner findings
remain in the report, numeric scores stay deterministic, existing templates and
remediation remain for other findings. Original visual design is unchanged.

- Project: `onus-acceptance-current-1ae7e67`.
- Backend/worker `onus-original-ai:20261127`:
  `sha256:74c7508c1c89be90fc1301bc4d80804e9637b6e190896b942d1e92d9caafdfc4`.
- Frontend unchanged:
  `sha256:ab494cad93f68ad04ca1b23341d2046e48176d0bc59e4e5008db22a961085445`.
- Contained CPU Ollama `onus-ai-cpu:20261127`:
  `sha256:4da586776d3aa0f83f9746727936523097e5bb93612fbb494a06aa8b13050542`.
  Official Linux Ollama0.40.18 archive SHA verified; see
  `.tmp/ollama-linux-verified.json` and `scripts/ollama-cpu.Dockerfile`.
- Active model `qwen2.5:3b`, digest
  `357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b`.
  Original7B model is retained, not selected for this 16GiB PC. Native Windows
  inference caused full-stack memory pressure and was rejected; native AI login
  task removed. Do not restart it alongside the accepted contained service.
- Accepted AI profile:4GiB/4CPU/repack1, private internal network, no host port,
  read-only weights/root, keep_alive0/unload after response. App settings:
  OLLAMA_URL=http://ai:11434, AI_MAX_FINDINGS=3, SCAN_TIMEOUT_MULTIPLIER=3.
  Original default model7B and maximum50 remain configurable in source.
- Root cause fixed: analyse() previously unconditionally returned fallback.
  Actual provider calls restored, selected findings batched in groups3 to fit
  context/output, all submitted IDs/prose validated, truncation rejected,
  elapsed retry deadline enforced, outages truthfully produce fallback.

Verification and preservation:

- Final safe suite846 passed,25 skipped,32 subtests (backend810 + scripts36).
  `.tmp/onus-ai-fast-profile-suite.log`, `...-script-tests.log`. New batch/profile
  regression tests failed before correction and passed after. Independent AI
  and cutover reviews found no remaining blockers.
- Source-matched168 backend/migration files: `.tmp/onus-ai-source-proof.json`.
- Real400-finding replay passed230.82s, exactly3 AI descriptions, all numeric
  fields unchanged, PDF730107bytes: `.tmp/onus-ai-bulk-fast3/summary.json`.
  Benchmark-only; separate actual Full acceptance also passed below.
- Exact-release authenticated HTTPS Full with real native tools/all8 modules,
  cancellation cleanup, actualAI, browser login and matching browser/API PDF:
  `.tmp/onus-ai-fast3-full-20261127/summary.json`, scan
  `0793dc6c-5f61-4fe1-bd7a-7ac23bbb0789`. PDF726580bytes SHA256
  `776a19dc14d1211a4d950ae24498e0ef5f7a27fb7141aec06c08c33cce0beca6`.
  All owned fixture/probe containers/networks cleaned; evidence retained.
- Backed-up local cutover passed,8 complete non-version table hashes preserved
  INCLUDING scan execution_profile and stored PDF bytes. Actual pg_dump restored
  into isolated PostgreSQL and compared. Private backup:
  `D:/ONUS-current-local/backup-ai-20261127-142304/`.
  `.tmp/onus-ai-fast3-cutover.log`; private restore-verification/cutover-result.
- Preserved1 user,9 scans,4 reports; states3 cancelled/4 complete/2 failed.
  Revision c35bd8902e61 already applied. No owner target scanned/retried.
- Actual DEPLOYED worker AI/scoring/PDF-text probe passed261.28s without DB
  writes: `.tmp/onus-ai-deployed-probe/summary.json`. All4 app/AI services healthy;
  model unloaded after generation, private deployment-status.json updated.
- Built source checker, actual private start.ps1 exit0, refreshed current-worker
  broker and CheckOnly all passed. Startup log `.tmp/onus-ai-startup-verification.log`.
  Homepage/sign-in/readiness200, original profile/all8 available, credentials
  supported: `.tmp/onus-ai-postdeploy-http.json`.
- Final post-startup verification passed: `.tmp/onus-ai-final-verification.json`;
  all8 table hashes still match backup,4 services healthy, real deployedAI/PDF,
  source/broker/liveHTTP verified and model unloaded.

Next continuation: restoration is complete; inspect health and the user's next
request. Do not redo deployment, restart rejected native AI, or launch target
scans automatically. CPU AI takes minutes and varies with host load. Controlled
fixtures do not prove public DNS/WHOIS/subdomain behavior, real CVE exploitation,
or comprehensive real-target parity. Existing historical reports are not rewritten.
Keep backups, models, current design, accounts and intentional uncommitted work.
Spec/plan: docs/superpowers/{specs,plans}/2026-11-27-ai-restoration*.md.

### Original scanner cutover history (superseded by AI release above)

**The original scanner runtime is now deployed locally.** This supersedes all
older statements below saying that the owner is on bounded images or cutover is
pending. Current design, account and historical data were preserved.

- Backend/worker: `onus-original-release:20261126`, immutable image
  `sha256:f5e5ee93b86622c287a18f2d7c207209ebc76dd25e67fc41b1ad3226c1c025fd`.
  Frontend: `sha256:ab494cad93f68ad04ca1b23341d2046e48176d0bc59e4e5008db22a961085445`.
  All three services healthy; worker uses Docker init, 4 GiB and 2 CPUs.
- Owner API advertises `original` + `operator_confirmation`, all eight modules
  available. Login page responds 200. Accepted built source check passes.
- Exact-release authenticated HTTPS Full JSON-login fixture **f passed**:
  `.tmp/original-full-auth-20261127-f/summary.json`; scan
  `ef76fac6-85b1-4142-a054-729f4465f551`. All eight applicable modules and native
  tools succeeded; cancellation left zero runners/group members and no report;
  browser login/report/download passed. Browser/API PDF matched, 241838 bytes,
  SHA256 `76892ed6fd9ad7ef41987f6cfd9048e8b19ccde121e83d1d2b6a3c85eed0f5d5`.
  Prior form-auth d and HTTP Quick also passed. Interrupted e was NOT accepted;
  stopped owned resources were removed, logs and interruption.json retained.
- Fresh safe Linux suite: **826 passed, 25 skipped, 32 subtests**, 82.89 seconds;
  `.tmp/original-resume-backend-tests-20261127.log`. Read-only cache warning and
  existing deprecation warnings; no test failures.
- Backup: private `D:/ONUS-current-local/backup-original-20261127-082706/`.
  Actual pg_dump was restored into isolated PostgreSQL and compared successfully.
  Migration `c35bd8902e61` is APPLIED. All eight non-version public table hashes
  match before/after, including stored PDFs: 1 user, 9 scans, 4 reports; scan states
  3 cancelled, 4 complete, 2 failed, zero active/waiting. Historical profiles stay
  nullable/bounded. No owner scan was submitted or retried.
- Final cutover log `.tmp/original-cutover-20261127-final.log` exits 0. Earlier
  attempt hit a retained unmanaged frontend name conflict; old frontend is kept
  stopped as `onus-acceptance-current-1ae7e67-frontend-before-original-20261127`.
  A second attempt caught a backup-test PostgreSQL temporary-server readiness
  race. TCP readiness fixed it; recovery retained old images until final success.
  Cutover helper also fixed enum query, exact frontend/migration source binding
  and exact-image rollback; independent review found no remaining blockers.
- Private start.ps1 includes original override. `start.ps1 -BrokerOnly`, broker
  CheckOnly and source verifier pass; scheduled login task is Ready. One broker
  uses frozen accepted source and current worker. Old recorded broker PID was
  reused by Widgets.exe; it was deliberately left untouched. New broker started
  after confirming no actual broker process existed. Private deployment-status
  updated. Application remains `http://127.0.0.1:23000`.
- Limits: synthetic fixtures do not prove public DNS/WHOIS/subdomain behavior,
  real CVE exploitation or comprehensive upstream parity on real targets. Owner
  password login was not repeated; same-image fixture browser login passed and
  owner user row hash stayed unchanged. No external target scans were performed.
- **Next continuation:** inspect current health and any user-reported results;
  do not rebuild or reapply completed restoration by default. Any next real
  target scan needs the operator's explicit submitted scope/confirmation. Preserve
  backups, historical records/design and all intentional uncommitted changes.

### Historical resume checkpoint (26 November 2026; superseded)

This checkpoint supersedes the initial implementation counts below. The owner
runtime is STILL the bounded deployment; no original-profile cutover yet.

- Original source/profile integration, supervised runtime, profile-bound consent,
  cancellation/revocation guards, original task budgets and reaper are implemented.
  Additive migration `c35bd8902e61` is not applied to the owner's DB.
- Actual safe Linux backend suite: 815 passed, 25 skipped, 32 subtests
  (`.tmp/original-full-backend-release.log`), before latest native CLI fixes.
  Native PostgreSQL checks: 13 passed, restored 9 tables/3 reports. Frontend:
  29 browser tests, TypeScript and host/Linux builds passed.
- Candidate `onus-original-candidate:20261126` last baked image is
  `sha256:a77ce38209933f64a9b1173ebdbaa0fdcc62cfbd388c65d1897019baba3b1a61`.
  All 16 tools/assets and 8 module imports pass inventory; acceptance false.
  Latest source changes require a cached rebuild and fresh inventory.
- Final frontend `onus-original-frontend:20261126`:
  `sha256:ab494cad93f68ad04ca1b23341d2046e48176d0bc59e4e5008db22a961085445`.
- Actual authenticated HTTPS Full scan ran in an isolated fixture, using baked
  source, real API/Postgres/Redis/Celery and browser/PDF checks. Evidence:
  `.tmp/original-full-auth-20261126-b/`. Recon, Headers, authenticated OWASP,
  Technology and FFUF succeeded; local ZAP succeeded. Browser/API PDF matched.
  Genuine native defects prevented acceptance: Nuclei invalid flag, Katana
  invalid JSON flag, testssl invalid timeout flag, Nikto missing HTTPS support.
- Source fixes landed for Nuclei `-no-interactsh`, Katana `-jsonl` plus nested
  output parsing, testssl `--connect-timeout`. Need actual native probes and
  full rerun. Nikto still needs actual Perl SSL dependency diagnosis/fix.
  Evidence/probes are in `.tmp/original-runtime-evidence/`.
- Harness now has strict applicable-module/native-tool success checks and an
  optional `--cancel-trial`; verify these changes before executing it.
- Next: finish native fixes, rebuild/inventory, run authenticated HTTPS Full
  with browser and cancellation, rerun safe suite, then backed-up additive
  local cutover preserving data/design. Do not retry the owner's real target.
- Agent turns hit a usage limit; continue independently with tools rather than
  waiting or restarting already completed implementation.

Latest native-fix progress on this resume:

- Nikto root cause confirmed: missing Net::SSLeay and IO::Socket::SSL. Matching
  Bookworm packages and perl-openssl-defaults are now SHA256-pinned and installed
  offline in `Dockerfile.original`; inventory requires actual Perl SSL imports.
- Native Katana probe found `-omit-body` prevents JS parsing in this retained
  version. Removing only that flag restored the fixture JS-only endpoint.
  Real Nuclei command also produced its synthetic finding. Evidence:
  `.tmp/original-native-command-body-only.log` (valid true).
- Native-fix backend suite: 823 passed, 25 skipped, 32 subtests in 72.94s,
  `.tmp/original-native-fixes-tests.log`. Latest focused tests: 52 passed,
  including stronger fixture acceptance and cancellation group-cleanup tests.
- Candidate now `sha256:9d105cd38dd1e9227026aa63b00133849cf874f172cdc1af382e56b6f826d033`.
  Inventory `.tmp/original-full-auth-20261126-c/inventory.json` all available.
- Trial c correctly failed cancellation acceptance because Celery PID 1 did not
  reap orphaned native zombies. Add Docker init (`--init`/Compose `init: true`)
  to the original worker. Trial d with init passed: cancelled, no report,
  no remaining runner/native/group members, including zombies.
- Authenticated HTTPS Full d is RUNNING, scan
  `1dbd7e88-1d64-4490-ab06-2d5cd797ce60`, evidence
  `.tmp/original-full-auth-20261126-d/`, CLI log `.tmp/original-full-auth-d.log`.
  Tool session `87601`. Inspect final summary and actual tool status, not just
  complete UI state. Disposable project is `onus-original-test-*` (see live
  Docker labels `io.onus.original-test`); harness cleans up owned resources.
- A separate final tag `onus-original-release:20261126` is being built from
  identical runtime code plus final test/provenance updates, log
  `.tmp/original-release-build.log`, tool session `32176` may differ (inspect
  log/image rather than relying on session). Needs exact-image inventory/JSON
  auth Full after d. No owner deployment change yet.

Checkpoint after Full form success:

- Full d PASSED: all 8 applicable modules and actual native tools successful,
  real authenticated form login, cancellation complete cleanup, browser/API PDF
  matched (250502 bytes), all fixture resources cleaned. This replaces the
  prior running status above. See d/summary.json and actual_tool_execution.
- Final release `onus-original-release:20261126` built successfully, image
  `sha256:f5e5ee93b86622c287a18f2d7c207209ebc76dd25e67fc41b1ad3226c1c025fd`.
  Identical runtime source plus final tests/provenance. Full JSON-auth e is
  RUNNING, `.tmp/original-full-auth-20261126-e/`, session 72876; cancellation
  already passed, OWASP auth succeeded. Its exact-image inventory is in e/.
- HTTP Quick staging is running using release + e inventory, evidence
  `.tmp/original-http-quick-20261126/`; this checks legitimate TLS N/A.
- Final safe suite PASSED: 826 tests, 25 skips, 32 subtests, 68.46s;
  `.tmp/original-final-backend-tests.log`. Focused 52 also passed.
- Fresh owner read-only preflight: 1 user, 9 scans, 4 reports; states 3 cancelled,
  4 complete, 2 failed; ZERO active or waiting scans. Existing screenshot scan
  state in older paragraphs is historical, not current. DB revision bc284e910a72.
  Owner app remains healthy on old images; no cutover yet.
- Prepared `.tmp/original_cutover.py` (not applied). Requires exact-image Full
  summary/native/tool/cancel/browser success and source hashes; no active scans.
  It backs up private config + owner pg_dump, proves backup restore in isolated
  PostgreSQL, additive migration, original override/init/resources, preserves
  historical row/PDF hashes, switches only API/worker/frontend. Startup and
  manifest/broker bindings updated; application recovery registered on failure.
  NEXT after e success: run `python .tmp/original_cutover.py --evidence
  .tmp/original-full-auth-20261126-e` (read-only preflight), inspect; then same
  command with `--apply` under escalated execution. After apply stop only the
  known idle legacy host broker and run `scripts/start_local_broker.ps1`; verify
  startup/login/profile/capabilities/historical PDFs and source match. Update
  private deployment-status and this handoff with actual results. No real-target
  retry is authorized implicitly by deployment.

**Restoration implementation is now active (user explicitly approved doing all
original functionality).** Plan/spec:
`docs/superpowers/plans/2026-11-26-original-functionality-restoration.md` and
`docs/superpowers/specs/2026-11-26-original-functionality-restoration-design.md`.
Work was interrupted by subagent usage/network limits, then resumed. Preserve all
current uncommitted changes; do not repeat completed implementation.

- Original pure functions, transport/session adapter, local ZAP, auth helper and
  verifier are in `backend/restored_scanners/` (provenance included), initially
  18 focused source tests passed. Remaining agent work: finalize native-runtime
  compatibility and full Nuclei command/output/daemon telemetry tests.
- Profile-bound API/model/dispatch/auth/verification integration is implemented,
  92 focused tests passed. Additive migration head `c35bd8902e61`; not yet applied
  to owner's DB. Profile switch requires explicit fresh client confirmation;
  old signed jobs remain bounded. All wrappers mark running before long work.
- `backend/tasks/restored_runtime.py` and package runner implement sanitized
  supervised child processes, accepted source/image manifest validation,
  revocation/cancel checks and process-group cleanup. Eight initial tests passed;
  aggregator metadata preservation and tool status propagation added on resume.
- Frontend retains design, now submits execution_profile and discloses original
  active scope, resets consent on profile changes, blocks missing original tools.
  Seven scan-form browser tests passed, including two new original-profile cases.
- Tool-enabled diagnostic image `onus-original-candidate:20261126` exists,
  initial ID prefix `aa0df4d907c2`, 3.62GB. It is diagnostic and NOT accepted or
  deployed. `backend/Dockerfile.original` reuses retained original/current/ZAP
  images and pinned template archive. Toolchain agent is fixing actual inventory
  issues (Java user.home, Nuclei helper assets) before rebuilding.
- New original full integration harness is still being implemented as
  `scripts/test_original_full_runtime.py` and `scripts/fixtures/original_full_target.py`.
  Need full safe suite, native additive migration/storage preservation, actual
  tool/auth/cancellation and browser/PDF checks, review and backed-up cutover.
- Owner's running image/services are still the older bounded deployment.

The historical broker repair checkpoint follows; it remains relevant for old jobs.

Completed the screenshot timeout diagnosis and host-broker recovery. The next
implementation task is restoring original scanner behavior, starting from the
downloaded pinned source and the restoration matrix below. Full parity remains
unfinished; the owner's running app still has the older bounded collectors.

The screenshot scan is `19a017d3-44f8-497a-bc11-bee67d77accd`, still
`awaiting_user_decision`. Its target scheme is HTTP, so TLS skip is applicable.
Nuclei/Web Scan/Enumeration timed out because there were no broker processes
after Windows login. A previous scan of the same installation completed all
three tool envelopes. No scan was retried or newly submitted during recovery.

Recovery is now installed and verified:

- `scripts/start_local_broker.ps1` starts/reuses one broker, checks current
  worker/image binding, waits through stopped-worker startup and uses a named
  mutex. It freezes backend dependencies from the deployed worker image and
  the separately hash-accepted host entrypoint under the private runtime
  `broker-sources/<image-digest>/`. All backend source hashes are checked against
  the deployed manifest; unbuilt repository parser edits do not affect it.
- `scripts/install_local_broker_startup.ps1` installed current-user interactive
  task `ONUS contained broker at login`, delayed 30 seconds, waiting up to
  600 seconds for Docker/current worker. Manual task execution returned 0 and
  reused one broker. Uninstall with its `-Uninstall` switch if requested.
- Check with `powershell -NoProfile -File scripts/start_local_broker.ps1 -CheckOnly`.
- `scripts/tests/test_broker_startup.ps1` uses mocked Docker/processes; both
  stopped-worker waiting and frozen-dependency refusal failed before fixes and
  pass afterward. Source hash refusal and repeated startup were also checked.
- Review caught both issues; they were corrected. There were zero active scans
  before replacing only the known idle broker process. App containers and
  historical scan/report records were retained.

## Existing work and evidence

- Repository: `D:/ONUS-publication`; current HEAD `013a8be`; uncommitted changes
  from the prior turn are intentional. Preserve them.
- Original project/revision and detailed differences:
  `docs/UPSTREAM_PARITY_RESEARCH_2026-11-25.md`. Local collectors are materially
  narrower than upstream. Do not treat eight module IDs as restored functionality.
- Pinned original source is downloaded at
  `.tmp/upstream-onus/pinned/backend/tasks/` and adjacent analysis/config/transport
  files. Full original archive: `.tmp/upstream-onus/upstream.zip`, revision
  `4fd65e68d7e346c13ad46d27548b500af937c046`, SHA-256
  `53b8eb0009bee7ae5ccc52572c823259890fe32a22f13c2169c15c204669d99e`.
  The archive can recover other needed upstream files without downloading again.
- Offline inventory of retained `onus-worker:latest` image
  `sha256:f64cc29361746c3a00a9a274a58e065984ae9e1d05bbd814e9b0dc248c82a7e2`
  found nmap/subfinder/Amass/httpx/Naabu/WHOIS/testssl/sslscan/WhatWeb/WAFW00F/
  Nuclei/FFUF/Nikto/Katana executables. This is **not** proof they all run, that
  template assets are present, or that this old image is compatible with new app
  dependencies. Common template directories inspected were absent. ZAP is a
  separate retained image. Inspect actual asset paths before reuse.
- Current deployment history: `docs/FULL_RUNTIME_2026-11-25.md`.
- Latest candidate/status: `docs/CURRENT_STATUS.md`.
- Previous turn added only a bounded Nuclei `/.git/HEAD` check alongside CSP,
  with independent proxy evidence, dedicated scoring, raw HTTP omission, tests,
  Docker context exclusions and documentation. This does **not** fulfill parity.
- That candidate passed 725 Linux backend tests, 25 skips, 32 subtests; 25
  frontend tests and TypeScript; real positive/negative HTTPS/browser Full
  fixtures including all five tool binaries, stored findings and matching
  browser/API PDF hashes. See current status for evidence hashes.
- New candidate images `onus-git-head-api:20261126` and
  `onus-git-head-tools:20261126` have NOT been activated in the owner's app.
- Running backend/worker image is
  `sha256:3e668660183f810d1aa2609b121d509aacdc64bac3ed3c9c57d56914e18eb84c`.

## Runtime and environment

- Current project: `onus-acceptance-current-1ae7e67`, dashboard
  `http://127.0.0.1:23000`.
- Local Docker context: `desktop-linux`. Sandbox Docker access is denied;
  read-only `docker version/ps` succeeded with tool sandbox escalation.
- Private runtime helpers/config/backups: `D:/ONUS-current-local`; access needs
  sandbox escalation. Keep credentials and target URLs out of public docs/output.
- Use the new `scripts/start_local_broker.ps1` for recovery. The older private
  `start.ps1 -BrokerOnly` still compares the entire development app source with
  the built manifest and imports parsers from the working tree; it is superseded
  for broker-only recovery. Do not restart app services just to start the broker.
- Existing source-only tests use Python 3.12 with
  `PYTHONPATH=D:/onus-acceptance-host-r2;D:/ONUS-publication/backend`, and TMP/TEMP
  inside the workspace `.tmp`. PDF DLL directory `D:/onus-r2-host-tools/v70.0`.
- Preferred safe full regression: existing QA Docker image, network none,
  read-only source bind, running `scripts/test_backend_offline.py
  --without-node-fixture`. Current QA tag `onus-remediation-qa:20261120-verified`.

## Historical initial backlog (completed by the accepted original profile)

1. Recheck broker/task health if the user reports timeouts again; initial
   recovery is complete. Keep the paused scan unchanged unless the user asks to
   retry; current readiness does not rewrite its historical timeout statuses.
2. Use the downloaded upstream pinned scanner code to recover original tool families,
   profiles, templates, wordlists, crawling, parsers and applicable timeouts.
   Preserve current design. Use an explicit capability matrix to track each
   restored module and gaps. Existing `Partial` labels describe real current
   limitations; change implementations before changing claims.
3. Work module by module with genuine tool fixtures and report integration.
   Recon lacks port/service/subdomain/WHOIS tooling; TLS lacks protocol/cipher
   suites; technology lacks WhatWeb/WAFW00F; OWASP is five indicators; Nuclei
   lacks general categories/CVEs; FFUF has six paths; Web Scan has narrow passive
   commands and parsers. Target-authenticated scanning and replay are missing.
4. Prepare source-matched candidate images, preserve/backup user data before
   local cutover, and verify actual browser/API/PDF. Retain accurate skipped,
   failed, timeout and partial outcomes when genuinely applicable. HTTP has no
   TLS session; the screenshot alone does not establish the target scheme.
5. Update this handoff with completed work, exact remaining step, verification
   results and blockers before stopping. Do not promise automatic resume when
   token limits reset; the repo pointer enables the next `continue` session.

## Historical restoration matrix (implementation completed; see current evidence above)

The upstream files already contain the full pure scanner functions. Start by
comparing these functions and their imports against current dispatch/base-task
contracts; restore the actual implementations rather than adding another isolated
one-off check or changing labels. Preserve exact submitted URL/port/path and
operator ownership checks while adapting transport and execution contracts.

| Module | Original source/functionality to restore |
| --- | --- |
| Nuclei | `tasks/nuclei_scan.py`: curated cves/vulnerabilities/misconfiguration/exposed-panels/technologies/exposures; streamed JSONL, severity/CVE/template normalization, scaled 600-second tool budget. Check assets and partial-output preservation. |
| OWASP | `tasks/owasp.py`: capped same-origin crawl, SQLi/XSS/traversal/redirect/error tests and authenticated IDOR. It needs `net_guard.guarded_request` with sessions, which current transport rejects; address that seam before dispatch. |
| Web Scan | `tasks/webscan.py`: ZAP spider+active scans, Katana depth/JS work, broader Nikto findings and optional auth; complete alert normalization. |
| Enumeration | `tasks/enumeration.py`: original wordlists, baseline suppression, sensitive-file/admin/backup checks with evidence. |
| Recon | `tasks/recon.py`: nmap/service scans, subfinder/Amass/httpx/Naabu/WHOIS/DNS. Current HTTP-only lease is not a port-scan transport. |
| TLS | `tasks/ssl_tls.py`: testssl and sslscan result parsing, protocols/ciphers/certificates, salvage on tool timeout. HTTP remains not applicable. |
| Technology | `tasks/tech_fingerprint.py`: WhatWeb, Full-only WAFW00F and supported version/EOL analysis; independent task must no longer be suppressed by the shared-header shortcut. |
| Headers | Original header/cookie families are substantially retained; compare completeness while preserving verified fixes. |

Cross-cutting differences: dispatcher currently passes auth only to Web Scan and
rejects credentialed execution; orchestrator suppresses Technology as a companion
and disables general replay verification. Merely copying original task files
would not fix those differences or supply the tool-enabled worker image. Prepare
and test a coherent original-feature execution path before any user-data cutover.
