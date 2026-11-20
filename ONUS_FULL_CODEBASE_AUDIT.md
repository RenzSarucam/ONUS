# ONUS full codebase audit

Assessment date: **19 November 2026, Australia/Perth**  
Repository: **RenzSarucam/ONUS — private**  
Audited branch: **main**  
Audited commit: **bd0b3b6d080bf8f416cecf87af751b5f707e5c36**  
Mode: **AUDIT ONLY**

## 1. Executive summary

**ONUS is a partially implemented, guarded assessment platform. It is not ready for the requested complete eight-scanner assessment of fellow developers' applications or for production deployment.** Its authentication, owner-scoped API, target registry, job state machine, deterministic analysis, evidence supplements, and PDF pipeline have substantial implementation and useful tests. That does not establish complete scanner execution or secure production operation.

Fresh checks against this source produced **487 pytest passes, 8 skips, and 32 passing subtests**, **2 frontend target-validation test passes**, **3 offline browser fixture passes**, a passing TypeScript check, and a passing production frontend build using Webpack. Python AST parsing, offline Alembic SQL generation, and all three Compose configurations passed. These results overlap in coverage and must not be added as independent feature-completion evidence. Seven native PostgreSQL/service tests and one Linux deadline test remain skipped on this Windows audit host.

The most serious newly confirmed problems are:

- OAuth can verify an account while retaining a password planted before the owner proved email ownership. A mock-based reproduction verified that the earlier password still authenticates.
- SMTP STARTTLS uses Python's default context without certificate or hostname validation. This leaves SMTP credentials and OTPs exposed to an active attacker on that network path.
- Google userinfo's `email_verified` claim is ignored, and OAuth state is not bound to the browser that initiated login.
- Security Headers falsely reports correctly configured `SameSite=Strict` and `SameSite=Lax` cookies.
- The browser findings report omits module coverage and can claim Recon resolved a host when Recon did not run. A zero-finding PDF can claim the target is well configured despite skipped assessment modules.
- PDF evidence is visibly clipped. A synthetic 25-line evidence sample displayed only approximately nine lines, with no continuation marker.
- Current dependency metadata flags affected production packages. The frontend audit reports six production dependency entries, including a critical-severity Next.js entry; exploitability depends on the affected feature and hosting environment.

**Scanner reality:** Headers has the general guarded worker path. TLS is restricted to a synthetic HTTPS fixture; Technology uses an approved Juice Shop Headers response; Recon and OWASP have narrow, opt-in Full-lab profiles. **Nuclei, FFUF, and Web Scan cannot execute through the current worker.** Their missing execution and isolation must be implemented before enabling them. A registered module, successful parser, refused job, or imported capture is not a successful live scanner run.

No source fixes, installs, commits, pushes, branch changes, Docker service changes, operational database writes, or live vulnerability scans were performed. Only this requested report was added to the working tree. Tests used mocks, in-process storage, and test-owned ephemeral loopback listeners. Read-only Docker metadata and binary-presence checks were performed. Dependency registries and repository metadata were queried; private source and real secrets were not sent in those queries.

## 2. Current Git and branch assessment

| Check | Fresh observation |
| --- | --- |
| Current branch / HEAD | `main`, `bd0b3b6d080bf8f416cecf87af751b5f707e5c36` |
| Initial working tree | Clean; no uncommitted tracked or untracked files |
| Fetch/push remote | `publish`, `https://github.com/RenzSarucam/ONUS.git` for both |
| Tracking branch | `publish/main`, same locally recorded commit |
| GitHub repository identity | Authenticated read-only API returned `full_name=RenzSarucam/ONUS`, `private=true`, `visibility=private`, `archived=false` |
| GitHub default branch | API and `git ls-remote --symref publish HEAD` both returned `main` at the audited SHA |
| Hardening branch | `hardening/authorization-lifecycle` points to exactly the same commit; `git diff --stat main hardening/authorization-lifecycle` is empty |
| Earlier review branch | `review/local-hardening` at `dddae272988a5934c173667e3613aa7adb7cb2d6` is an ancestor; no locally available branch has commits outside `main` |
| Local remote HEAD reference | `publish/HEAD` still points to `publish/review/local-hardening`; this stale local convenience reference does not change GitHub's actual default |

**The latest available hardening source is present on main.** History includes the bounded HTTP task lifetime, Full-lab Recon/OWASP, shared-response correlation, and dormant request-capability/lifecycle changes (`5080b3d`, `9072c75`, `36ff792`, `a65bc71`). Presence was checked against the actual implementations, not inferred from commit titles alone. Historical test statements in README and acceptance notes were not counted as fresh passes.

**Source and running software differ.** Read-only image metadata shows the running acceptance API/worker image labelled `36ff792d4e397dce6df1dc58bfae96bb51f9edb4`, older than audited `main`. Its image ID starts `63402691d00a`. The acceptance frontend image is also an earlier candidate. Thus the newest capability helpers are in Git but are not proven deployed by this audit. No rollout occurred.

Ignored material includes Python/pytest caches and locally present fixture Node dependencies. `frontend/node_modules` exists but is empty. No tracked `.env`, active `backend/approved_targets.json`, production Compose file, or complete production environment template exists. The empty tracked registry is intentional fail-closed behavior. A restricted credential-pattern screen found no private-key blocks, GitHub classic tokens, or AWS access-key patterns in tracked files; this is not comprehensive historical secret scanning.

## 3. Actual source-code inventory and review scope

There are **196 tracked files** before this report: **88 under backend, 60 frontend, 23 scripts, 14 migrations**, and 11 root/workflow/documentation files. **107 Python files** parsed successfully. The final appendix lists the actual tracked paths.

| Area | Actual source reviewed |
| --- | --- |
| API / identity | `backend/main.py`, `config.py`, `security.py`, `oauth.py`, `email_service.py`, `schemas.py`; routers `auth`, `scan`, `verify`, `report`, `evidence`, and dormant `contained` |
| Persistence | `database.py`, `models.py`, Alembic environment, ten migration revisions, PostgreSQL integration tests |
| Authorization / transport | `target_policy.py`, `net_guard.py`, `contained_leases.py`, worker dispatch/auth store, TLS/HTTP deadline code |
| Tasks | All 19 `backend/tasks/*.py` files, including orchestrator, queue scheduler, registry, collector handlers, wrappers, and lifecycle helpers |
| Analysis | Aggregator, CVSS formula/catalogue, bounded web checks, tool parsers, offline capture, rule-based description path |
| Reports | Generator, sanitizer, evidence supplement renderer, HTML/CSS template, download and findings API contracts |
| Frontend | All app routes, layout/global styles, components/HUD, API/format/analytics/target libraries, configs, Dockerfile, scripts and tests |
| Infrastructure / QA | All tracked Compose files, both Dockerfiles, dependency manifests/locks, workflow, acceptance ingress/preflight/runtime/staging scripts and fixture runners |

This was a comprehensive static and available-test audit, not a formal proof of every security property. Long static remediation prose was sampled across category blocks; every recommendation in that catalogue was not independently validated against every possible target. Decorative image assets were inventoried. A full responsive-device and assistive-technology audit was not performed. No production services or third-party applications were tested.

## 4. Critical bugs and security findings

Priority represents implementation/release order; technical severity and deployment conditions are stated separately. A release-blocking P0 item is not a claim that every deployment is currently being exploited.

### AUTH-01 — P0: OAuth account pre-hijacking through retained unverified password

- **Evidence / locations:** `backend/routers/auth.py:100-122` creates or overwrites an unverified user's password before mailbox proof. `backend/oauth.py:221-228` links a verified provider email and marks the existing user verified without invalidating that password. Password login at `backend/routers/auth.py:175-188` then accepts it.
- **Confirmed reproduction:** An in-memory User with an earlier synthetic password was passed through `upsert_oauth_user` using a mocked verified Google identity. The user became verified and `verify_password` still accepted the original password. No provider, database, or real user was contacted.
- **Root cause:** Unverified password enrollment and verified provider linking share an account without distinguishing which credentials have been established by the verified owner.
- **Impact / conditions:** High-severity account takeover if OAuth is configured and the rightful allowlisted operator completes OAuth onboarding after an attacker pre-registers that email. The attacker need not possess the operator's mailbox. Owner-scoped scans, reports and claims then become reachable through the compromised identity. Runtime OAuth enablement was not inspected.
- **Recommended implementation:** Invalidate unverified password credentials and pending enrollment when OAuth first proves that identity; bind password establishment to a verified enrollment transaction. Require explicit authenticated linking for established accounts.
- **Verification:** Pre-register an unverified account, perform verified mocked OAuth, and prove its planted password cannot log in. Add enrollment replacement/race and existing-account linking cases.
- **Dependencies / blockers:** No new scanner capability is required. Review the password-only signup replacement race as part of the same enrollment design; this audit did not demonstrate an independent live password-only takeover.

### AUTH-02 — P0: SMTP STARTTLS does not verify the relay certificate

- **Evidence:** `backend/email_service.py:58-62` calls `s.starttls()` without `context`. Local Python 3.12 source inspection confirmed that this selects `ssl._create_stdlib_context()`. The resulting context had `check_hostname=False`, `verify_mode=CERT_NONE`.
- **Root cause:** Encryption is enabled without server authentication.
- **Impact / conditions:** High-severity interception of SMTP credentials and OTP messages by an active attacker on the API-to-SMTP path when STARTTLS is used. The local acceptance Mailpit profile deliberately disables STARTTLS on its internal synthetic network; that is a separate lab configuration, not evidence of a remote relay exploit.
- **Recommended implementation:** Pass `ssl.create_default_context()` to `starttls`, require trusted relay identity for remote SMTP, and explicitly configure any private CA.
- **Verification:** Mock/context assertion plus disposable TLS relay tests rejecting an untrusted CA and wrong hostname, and accepting the intended trusted relay.
- **Dependencies:** A disposable mail fixture for certificate integration tests; no operational mail changes are needed to write the fix.

### AUTH-03 — P1: Google email-verification claim is ignored

- **Evidence:** `backend/oauth.py:150-168` sets `verified=True` unconditionally. A mocked userinfo response with `email_verified=False` produced an identity with `email_verified=True`.
- **Root cause:** Provider identity authentication is incorrectly treated as verification of every returned email address.
- **Impact:** An unverified returned address can satisfy email-based linking and operator membership. Whether a live attacker can obtain a relevant unverified provider address was not demonstrated; do not report this as a proven provider exploit.
- **Fix / verification:** Require `info.get('email_verified') is True` for email-based creation/linking; test false and missing claims, immutable provider subject handling, and known-provider login policy. Fix alongside AUTH-01; provider configuration determines exposure.

### AUTH-04 — P1: OAuth state is not bound to the initiating browser

- **Evidence:** `backend/oauth.py:74-97` stores state/provider/redirect/PKCE only in Redis. `backend/routers/auth.py:228-261` sets no initiating-browser state cookie and accepts callback state without comparing a browser binding. Mutation Origin middleware does not cover this GET callback.
- **Root cause / impact:** A valid authorization callback can be completed from a different browser, enabling login CSRF/account confusion. An attacker must have an identity accepted by the operator allowlist and an enabled provider. Server-held PKCE does not bind the user's browser.
- **Fix:** Bind state to a short-lived HttpOnly browser cookie/session and require a match; consume Redis state atomically. `_pop_state` currently uses separate GET/DELETE (`oauth.py:100-104`); the provider's single-use code reduces but does not replace local atomicity.
- **Verification:** Two independent clients: the wrong browser must reject the callback; the initiating browser succeeds once. Include replay and concurrent-consumption tests. No external OAuth traffic is necessary for these regressions.

### DEP-01 — P1: Known dependency advisories require a release review

- **Evidence:** `frontend/package.json:16` pins Next.js `16.2.6`; the lock and fresh registry audit agree. `npm audit --package-lock-only --ignore-scripts --json` returned **25 affected dependency entries: 2 critical, 15 high, 8 moderate**. With `--omit=dev`, it returned **6: 1 critical, 4 high, 1 moderate**. These are dependency entries, not 25 independently exploitable ONUS vulnerabilities.
- **Production entries:** `next`, `nanoid`, `postcss`, `sharp`, `source-map-js`, `baseline-browser-mapping`. PostCSS is also pulled transitively into production despite its direct devDependency declaration. Development-only entries include `shadcn` and its tooling dependencies, including `proxy-addr`; the second critical entry must not be presented as an exposed ONUS endpoint.
- **Confirmed affected version, conditional reachability:** The upstream [Next.js Windows-hosted RCE advisory](https://github.com/vercel/next.js/security/advisories/GHSA-p293-qw3h-jr36) includes `16.2.6`. Native Windows hosting is affected under the advisory's conditions. The reviewed Docker frontend uses Linux, so this specific Windows advisory does not establish RCE in that container. Other reported Next.js advisories depend on Image Optimization, Server Actions, caching or other features; `images.unoptimized=true` and absent feature usage matter.
- **Python metadata:** Exact-version PyPI vulnerability metadata flags `urllib3==2.7.0` and `dnspython==2.6.1` in `backend/requirements.txt:11-12`. urllib3 has [proxy TLS configuration](https://github.com/urllib3/urllib3/security/advisories/GHSA-8988-9cw3-xx77), [chunked deflate streaming](https://github.com/urllib3/urllib3/security/advisories/GHSA-gh4c-6fx4-qh6g), and [unbounded chunk-size line](https://github.com/urllib3/urllib3/security/advisories/GHSA-vxq7-64xx-v4gw) advisories fixed in `2.8.0`. Proxy use is explicitly disabled in the guarded scanner, and bounded collectors reject compressed content, but application-level byte budgets do not by themselves prove protection against lower-level HTTP parsing allocations. No malicious response was sent.
- **Reachability limitation:** dnspython's [wire decompression](https://github.com/rthalley/dnspython/security/advisories/GHSA-45c3-73f7-pv4m) and [zone text/WKS](https://github.com/rthalley/dnspython/security/advisories/GHSA-vvf4-9x63-8xvv) advisories are package matches; no current production `dns.*` parser use was found. The latter is fixed in `2.9.2`. Do not equate installed unused parser code with a demonstrated attack path.
- **Fix:** Triage the complete advisory output by actual runtime use, update to reviewed supported patched releases, regenerate both lock sets and hashes, and rebuild candidates. Do not apply a blind force upgrade or assume one earlier Next.js fix resolves all newer advisories.
- **Verification / blockers:** Repeat production/development audits separately; regression-test proxy, auth, transport, rendering and frontend build. A complete transitive Python audit, container OS/SBOM audit, and built-image rescan were **not run**. Registry lookups alone do not prove the rest of the dependency tree safe.

## 5. Missing features and the end-to-end workflow

| Requested workflow step | Actual implementation / gap |
| --- | --- |
| 1. Operator signs in | Password/OTP/session paths exist and offline tests pass. OAuth/SMTP defects above must be fixed. Real mailbox flow was not rerun. |
| 2. Register an authorized application | Scan accepts a normalized domain and consent; operator maintains a JSON registry. No durable application record containing application name, owner, contact, business purpose and engagement exists in `backend/models.py:70-107`. |
| 3. Developer/owner approval | Consent, registry permission and technical domain control exist. No first-class approval artifact with approving person, authority, signed scope, dates, allowed actions and revocation history. A registry assertion is not documented legal-owner approval. |
| 4. Verify hostname/scope | Exact registry, public destination checks and HTTPS domain-control challenge exist. No general URL/port/path scope model; IP targets, nondefault ports, most private targets and credentialed jobs are refused. |
| 5. Select Quick / Full | Present; server enforces selected module IDs. Full requires user domain ownership. A separate claim-verification setting causes the worker refusal described in SCAN-03. |
| 6. Run approved modules | Only bounded available profiles can run; three subprocess modules are disconnected, and four others are narrower than their names imply. No new live execution was attempted. |
| 7. Accurate progress | Polling, module states, partial/timeout/decision/retry/cancel paths exist. This is status polling, not verified streaming progress. Native current-source queue/worker behavior was not rerun. |
| 8. Store/classify findings | JSONB scan records, deterministic scorer and atomic PDF creation exist; native PostgreSQL tests are skipped in this audit. SameSite and presentation defects reduce accuracy. |
| 9. Accurate risk | Deterministic CVSS arithmetic has tests. Mapping generic observations to vectors still embodies assumptions; risk must be presented with actual coverage, not as application-wide security assurance. |
| 10–11. Generate/download PDF | Real rendering tests and synthetic layout reproduction passed. Owner-scoped downloads exist. Coverage wording and clipping need correction before professional delivery. |
| 12. Developer receives findings | Operator can manually download/share a PDF. No reviewed authenticated developer delivery workflow, recipient management, ticket/export integration or delivery audit exists. OTP email is not report delivery. |
| 13. History and re-assessment | Owner-scoped historical scan list exists. A new scan can reassess a domain; there is no linked retest/baseline comparison or per-finding remediation state, assignment and resolution verification. |

### PROD-01 — P1: Engagement/application authorization is not a durable workflow

**Evidence:** `backend/models.py:70-107` records domain, consent, owner and scan state, not an application/engagement or owner approval; `backend/target_policy.py` reads operator-managed exact-host permissions; `backend/routers/verify.py:224-310` proves domain control. **Impact:** assessment scope cannot be tied to a durable developer-approved engagement with attribution and revocation. **Fix:** add application, engagement and approval records with explicit permitted modules/methods/paths/ports, validity and revocation, then bind jobs to a versioned approval. **Test:** expired/revoked approval must refuse both queued and running work; cross-owner application/report access must fail. **Dependencies:** schema/migrations, UI approval workflow, and a defined operator/developer trust model.

### PROD-02 — P2: Developer delivery and remediation tracking are absent

**Evidence:** report router only serves PDFs; reviewed models/API/frontend contain no finding workflow, recipient/delivery, retest linkage or issue assignment. **Impact:** manual PDF sharing is possible, but the requested complete developer-remediation lifecycle is not. **Fix:** authenticated controlled delivery or an explicit manual-delivery process, stable finding identities, statuses, assignment and retest linkage. **Test:** authorization on recipients, deliveries and retests, plus deterministic finding comparison. **Dependencies:** PROD-01 and a stable finding schema.

## 6. Eight-scanner functionality matrix

All eight IDs are registered in `backend/tasks/base_task.py:27-48` and included in the orchestrator. Registry descriptions are broader than current implementations. `module_execution_available` at `base_task.py:61-67` and dispatch at `backend/tasks/dispatch.py:81-139` determine actual execution.

| Module | Implementation and worker connection | Enabled scope / what it really does | Fresh evidence and completion requirement | Status |
| --- | --- | --- | --- | --- |
| **Security Headers** | Actual Python collector, Celery task, findings envelope | General approved local-backend jobs; HTTPS, or exact flagged Juice Shop HTTP exception. Analyzes a successful response, headers and cookies. | Logic/transport tests pass; SameSite false positive reproduced. No new live job or native persistence run. Fix SameSite and accept a current image against an explicitly approved disposable target. | **PARTIAL** |
| **SSL/TLS** | Celery wrapper plus bounded `tls_collector.py`; offline supplied-capture analyzer | Worker only admits `tls-fixture.test`, Quick mode, with `ONUS_TLS_FIXTURE`. One pinned trusted handshake; not protocol/cipher enumeration or general TLS assessment. | Positive synthetic TLS/trust/name tests pass. General approved HTTPS targets remain unavailable. Implement safe general target integration and explicit enumeration scope; current-source native acceptance required. | **PARTIAL** |
| **Technology Fingerprint** | Shared-response extractor; separate direct collector candidate | Independent dispatch is refused. With `ONUS_SHARED_TECH`, exact Juice Shop jobs derive product observations from Headers with no extra request. No WhatWeb/WAFW00F execution or CVE/version proof. | Shared-evidence/product tests pass. General target/standalone execution blocked; no new live acceptance. Keep observations distinct from vulnerabilities and implement reviewed wider scope. | **PARTIAL** |
| **Recon** | Celery task and `bounded_web.py` / contained web analysis | Exact Full Juice Shop opt-in with `ONUS_CONTAINED_WEB` and `ONUS_LAB_FULL`. Approved DNS observation plus one `/robots.txt` GET; discovered paths are not traversed. | Bounded checks/budgets/negative tests pass; Linux trickle deadline test skipped. No port, subdomain or WHOIS implementation in this profile. Implement/accept intended scope separately. | **PARTIAL** |
| **OWASP Top 10** | Celery task with same bounded transport | Exact Full Juice Shop opt-in. Five fixed GET indicator checks, always explicit partial coverage. Does not prove comprehensive SQLi, XSS, IDOR, auth bypass or Top 10 coverage. | Indicator/negative/budget tests pass. No authenticated application assessment or full category acceptance. Define safe category-specific checks and report unassessed categories. | **PARTIAL** |
| **Nuclei** | Worker wrapper exists; execution gate refuses it. Strict reviewed CSP-output parser and dormant lease helpers exist. | No executable worker path, pinned binary/template or isolated proxy/broker integration. | Parser/lease tests pass, not live Nuclei. Need fixed tools/templates, actual job adapter, kernel egress constraints, output corroboration and positive persisted/PDF acceptance. | **BLOCKED** |
| **FFUF / Enumeration** | Wrapper refused; parser validates exact origin/path, trusted response corroboration and baseline suppression | No FFUF process/wordlist/runner through worker | Parser/lease tests pass, not enumeration execution. Need bounded reviewed wordlist, baseline controls, contained runner/proxy, cancellation and positive persistence/report acceptance. | **BLOCKED** |
| **Web Scan — ZAP, Nikto, Katana** | Wrapper refused; no executable combination in current `webscan.py:7-11` | No current integrated daemon/process runner, authenticated ZAP flow, Nikto or Katana adapter | Common gate/lease tests do not establish tool execution. A locally installed/exited ZAP container is not a successful scan. Need isolated fixed tools, API protection, bounded crawl and parsers, actual positive acceptance. | **BLOCKED** |

### Common transport, resource, cancellation and reporting properties

- `backend/target_policy.py:9-86` fails closed for missing/invalid registry, duplicates, revocation, expiry and disallowed modes. The shipped registry is empty. Real approval contents were not read or attested.
- `backend/tasks/dispatch.py:36-108` rechecks consent, exact domain/mode, job status, credential intent, current registry permission, verified operator and Full ownership. Credentialed and unknown-legacy-intent execution is refused.
- `backend/net_guard.py:224-305,361-392` enforces exact scope, approved public-address pinning, original Host/SNI, TLS verification, disabled environment proxies, and original-origin redirect restrictions. Same-origin redirects are not arbitrary off-scope access; bounded lab checks disable redirects entirely. Tests use both denied and positive fixtures.
- Bounded Recon/OWASP limits are 1 and 5 requests respectively, 64 KiB body evidence and a 25-second whole-operation Linux deadline, with task soft/hard limits. Cancellation/authorization is rechecked during transport. This does not prove kernel isolation for an arbitrary subprocess.
- TLS pins a checked numeric peer, verifies configured CA and original hostname, checks authorization around connect/handshake, and bounds one handshake. It is not a general certificate-trust bypass.
- Dormant tool leases use scan-row locks, hashed expiring capabilities, per-request permission charging, per-attempt limits of FFUF 8/60 seconds, Nuclei 4/60 and Web Scan 20/180, with 50 shared tool requests across retries (`backend/contained_leases.py:23-28,110-143,180-229`). The 50 cap does not cover all non-tool collectors. Finish rejects revoked/cancelled/expired findings. In-memory lock tests do not establish native PostgreSQL contention behavior.
- Orchestration persists aggregate/raw/analysis JSONB and Report PDF bytes on successful finalization (`backend/tasks/scan_orchestrator.py:412-457`). Owner-scoped APIs and PDF downloads exist. Current-source native persistence is not freshly verified because those tests were skipped.
- Retry is limited per failed module and budget history is preserved. Incomplete selected modules can coexist with a scan status of `complete`. The PDF has an execution appendix; browser reports omit it. Therefore `complete` does not mean all eight scanners ran successfully.
- Deduplication has real shared Headers/OWASP corroboration and deterministic grouping tests; it is not a universal false-positive verifier. Imported evidence remains separately labelled and unverified.

### SCAN-01 — P1: Three tool scanners are disconnected and binaries are unavailable

**Evidence:** wrapper-only `backend/tasks/nuclei_scan.py:7-11`, `enumeration.py:7-11`, `webscan.py:7-11`; `base_task.py:61-67`; `dispatch.py:103-104`. No production caller of `contained_leases.enqueue` was found under backend/scripts; its CLI exposes only pending/claim/finish (`contained_leases.py:294-316`), and the contained router is not registered in `main.py`. A read-only `shutil.which` check inside the acceptance worker found OpenSSL, but no Nuclei, FFUF, Nikto, Katana, ZAP launcher, Nmap, Naabu, Subfinder, WhatWeb or WAFW00F. **Root cause:** protective gates precede an unfinished execution architecture. **Impact:** the advertised eight-module objective is not implemented. **Fix:** finish the contained broker/runner/worker adapter and parsers, rather than remove gates. **Verification:** positive tool execution plus enforced denied connections to metadata, host, API, PostgreSQL, Redis and other off-scope destinations; test deadlines, resource bounds, cancellation, findings persistence and PDF. **Dependencies:** capacity, pinned tools/images/templates/wordlists, isolated networks and synthetic authorized targets.

### SCAN-02 — P1: General assessment coverage is narrower than registered descriptions

**Evidence:** `base_task.py:27-48` advertises broader Recon, OWASP, TLS and Technology coverage than `dispatch.py:93-104`, `shared_technology.py:8-35`, `bounded_web.py:12-81`, and `tls_collector.py:13-65` implement. **Impact:** selecting Full does not supply the described general developer-application assessment. **Fix:** expose capability profiles and unassessed categories truthfully now; implement each additional collector only with its own authorization/transport acceptance. **Test:** module metadata and UI must match actual target-specific gates, with explicit partial/blocked labels. **Dependencies:** intended scope definition, safe transports and lab acceptance.

### SCAN-03 — P1: Claim-verification-enabled Full jobs are accepted but always refused by workers

**Evidence:** API claim-key validation at `backend/routers/scan.py:243-252` accepts a valid Full request, but `backend/tasks/dispatch.py:51-53` unconditionally refuses Full work whenever `REQUIRE_DOMAIN_VERIFICATION` is true because Scan stores no durable original claim identifier. **Impact:** a documented security setting creates queued/failed work that cannot execute. This is fail-closed behavior, not an authorization bypass. **Fix:** persist and revalidate the original claim/approval version, or reject unsupported admission before dispatch until that exists. **Test:** admitted verified Full job survives queue delay while valid, then refuses revocation/expiry before and during execution. **Dependencies:** durable schema and ownership/engagement design.

### SCAN-04 — P1: Correct SameSite cookies generate false positives

**Evidence:** `backend/tasks/headers.py:56` discards directive values; `:291-297` then attempts to recover the discarded SameSite value. Mocked Strict and Lax cookies both emitted `cookie_missing_samesite`. **Impact:** inaccurate findings, risk and remediation PDFs. **Fix:** retain parsed attribute values separately from boolean flags and apply contextual SameSite policy. **Test:** full analyzer regressions for Strict/Lax, None, missing and malformed values. The existing `backend/tests/test_headers.py:146-160` “all flags” case only checks parsed flag names and misses this defect. **Dependencies:** none beyond scanner/report regression updates.

## 7. Backend and frontend findings

### REPORT-01 — P1: Browser report omits coverage and invents a Recon conclusion

**Evidence:** `backend/routers/scan.py:597-606`, `backend/schemas.py:349-359`, and `frontend/components/report-dashboard.tsx:123-133` omit selected-module execution, scan type and incomplete warning. Topology always renders (`report-dashboard.tsx:286`); `frontend/components/recon-topology.tsx:109` seeds the apex even with no Recon finding and `:329` claims Recon resolved a single host. **Impact:** a skipped or narrow Recon run looks like actual discovery, and a partial report appears more complete than the evidence. **Fix:** extend the API contract with mode, coverage, provenance and execution states; render “not assessed” unless supporting observations exist. **Test:** skipped Recon, bounded DNS-only Recon, imported-only evidence and fully failed modules must not render discovery claims. **Dependencies:** shared report contract, status/coverage semantics.

### UI-01 — P2: Auth-service errors are silently treated as no-auth deployment mode

**Evidence:** `frontend/lib/api.ts:369-375` catches every providers failure and returns `require_auth:false`; `frontend/components/auth-gate.tsx:52-55` then exposes application chrome rather than its intended unavailable state. **Impact:** misleading navigation and errors during outages; **no backend access-control bypass was established**. **Fix:** distinguish capability response from transport/HTTP failure and show retry/unavailable UI. **Test:** 401/403/500, timeout, invalid JSON and offline cases must not select no-auth mode. **Dependencies:** none.

### UI-02 — P2: Scan Status navigation uses a fake scan ID

**Evidence:** `frontend/components/app-shell.tsx:32` links to `/scan/demo/status`; backend IDs are UUIDs. Its matcher at `:35` also marks Status active on `/scan/new`. **Impact:** navigation opens an invalid assessment and can highlight two destinations. **Fix:** use selected/current scan context or direct users to history when no scan is selected. **Test:** navigation with no scan, real scan, and new-scan route. **Dependencies:** route/context decision only.

### UI-03 — P2: Modal keyboard management is incomplete

**Evidence:** `frontend/components/target-clearance.tsx:105` onward has no dialog semantics, focus entry/containment/restoration or Escape handling. `frontend/components/command-palette.tsx:94-126` declares a modal but lacks Tab containment and restoration; its combobox lacks an accessible label. **Impact:** keyboard and screen-reader users can lose context or navigate background controls. **Fix:** use an accessible dialog/combobox implementation with named controls and focus management. **Test:** keyboard-only open/close/Tab/Shift+Tab/Escape and assistive-technology naming. **Dependencies:** frontend interaction tests.

### UI-04 — P2: Small text fails contrast targets

**Evidence:** `frontend/app/globals.css:58` defines the cyan alias as `#4f6e12`. In `frontend/components/report-dashboard.tsx:604` it is used on `#07080a` at 11.5px: calculated contrast **3.41:1**. The enabled scan button in `frontend/components/new-scan.tsx:380` uses `#03141a` on that accent at 12px: **3.19:1**. **Impact:** both fall below the 4.5:1 normal-text target. **Fix:** adjust foreground/background tokens while keeping focus and status distinctions. **Test:** calculated contrast plus actual browser states. **Dependencies:** visual QA; these are static color calculations, not a complete WCAG certification.

### UI-05 — P3: Sidebar labels depend on hover

**Evidence:** `frontend/components/app-shell.tsx:86,128` expands/reveals labels on hover without equivalent focus-within or touch disclosure. **Impact:** keyboard users cannot visually reveal labels; touch behavior needs device verification. Invisible text still supplies some accessible naming, so this is not a claim that every icon is unnamed. **Fix:** focus-within expansion and explicit touch affordance. **Test:** keyboard and mobile/touch navigation. **Dependencies:** responsive verification.

### UI-06 — P3: Login loses destination and remediation steps are poorly separated

**Evidence:** `frontend/components/auth-gate.tsx:62` preserves `next`, but `operator-login.tsx:32` always sends the user to `/scans`. `frontend/lib/format.ts:55-64` only splits remediation on newlines, while rule templates emit inline `1) ... 2) ...`; `report-dashboard.tsx:611` numbers that entire string again. **Impact:** deep report links lose context and developer instructions become one dense numbered entry. **Fix:** safely consume same-origin `next` and exchange structured remediation arrays or consistently parse generated numbering. **Test:** deep-link login, unsafe external next rejection and multiple inline/newline steps. **Dependencies:** shared description contract.

### MAINT-01 — P3: Dormant capabilities and old comments contradict current behavior

**Evidence:** `backend/config.py:61-81` describes Modal dispatch and removed full Docker targets; `base_task.py:50-57` mentions scanner binaries no longer executed; `backend/analysis/ollama_client.py:1529-1531` always returns deterministic fallback despite provider configuration and substantial legacy catalogue code. `frontend/scripts/public-trim.mjs:17-32` would remove sign-in routes for a no-auth mode that startup now refuses (`config.py:307-308`). The trim script was inspected, not executed. **Impact:** operators can follow obsolete deployment assumptions or run an incompatible build helper. **Fix:** explicitly deprecate unsupported modes/scripts, update comments/docs to current profiles, and keep dormant broker code clearly separated from enabled execution. **Test:** supported startup/build modes and capability contract. **Dependencies:** decide which optional features will actually be supported.

## 8. Docker and infrastructure findings

### INFRA-01 — P1: No production deployment profile; runtime is behind source

**Evidence:** default `compose.yaml:1-21` defines only `offline-tests`. `backend/Dockerfile:25` defaults to pytest. `compose.acceptance.yaml` is a loopback/internal synthetic environment with SMTP Mailpit and an empty registry, not a production deployment. `git ls-files` contains no production Compose file. Actual acceptance image revision is older than `main` (section 2). **Impact:** having latest code on main does not provide a deployable, current eight-scanner service. **Fix:** create reviewed API/worker/frontend runtime targets and a separate production profile with TLS ingress, secret management, authorization registry, backups and monitored service dependencies; build from a committed exact source snapshot. **Test:** disposable current-image migration/auth/queue/report acceptance, image provenance and rollback/restore drill. **Dependencies:** P0 fixes, dependency upgrades, storage review and explicit later service-change scope. No rollout or restart was performed.

### INFRA-02 — P2: Application readiness and frontend container hardening are incomplete

**Evidence:** `backend/routers/scan.py:610-612` returns constant health without DB/broker checks. Acceptance config has PostgreSQL/Redis healthchecks but no equivalent API, worker or frontend readiness. `frontend/Dockerfile:28-37` has no USER; `compose.acceptance.yaml:112-119` overrides user but lacks the read-only/cap-drop/no-new-privileges controls used by API/worker. **Impact:** readiness can be reported while dependencies are unavailable; running the frontend image outside the guarded profile uses the base-image default user. **Fix:** separate liveness/readiness, implement bounded dependency/worker checks, set non-root image user and explicit runtime filesystem/capability controls. **Test:** dependency-unavailable readiness and effective container user/mount/capability assertions. **Dependencies:** production profile and writable Next.js cache/runtime needs.

### INFRA-03 — P2: Default builds are not fully reproducible runtime builds

**Evidence:** `backend/Dockerfile:1,12,18` uses a floating base, live apt packages and dev requirements on its default path; `backend/requirements.txt:15` leaves WeasyPrint lower-bounded only. Frontend default base is floating (`frontend/Dockerfile:6`). Hash-locked Python/npm acceptance paths and immutable preflight checks exist but require explicit build inputs; they are not the default CI path. **Impact:** later rebuilds can differ, include test tooling and have different advisory exposure. **Fix:** separate runtime/QA images, use reviewed digest/base/package snapshots and complete lock/hash management. **Test:** clean controlled rebuild, SBOM, hashes and runtime dependency smoke checks. **Dependencies:** registry archives and capacity. No images were built or acquired.

### CI-01 — P2: CI does not automatically enforce main/PR quality or frontend checks

**Evidence:** `.github/workflows/offline-review.yml:2` is `workflow_dispatch` only. Its single job builds/runs default backend tests (`:12-18`); it does not run the frontend unit/browser/type/build checks, current full host runner, dependency audit or native-service integration suite. Checkout is pinned to a mutable major tag (`:9`). **Impact:** a new commit can reach main without these checks being triggered by repository workflow configuration. Branch/ruleset protections were not inspected, so their existence is not inferred. **Fix:** PR/push checks with explicit safe offline and disposable integration stages, frontend gates, dependency review and immutable action references. **Test:** a deliberately failing PR check must fail and required checks must be enforced by configured repository policy. **Dependencies:** CI resource budget and separate permission for later repository configuration changes.

**Positive infrastructure controls:** API/worker/migration/ingress use UID 1000, read-only root filesystems, dropped capabilities, no-new-privileges, CPU/memory/PID bounds. Lab, database, broker, dashboard and mail networks are internal; only ingress joins the separate edge. Host ports are loopback-only; no Docker socket is mounted to scanners. Default offline-tests is network-none. PostgreSQL app role is non-superuser. The acceptance worker's effective container metadata matched these basic restrictions. Those networks do not independently isolate an arbitrary scanner process from worker control services.

Read-only runtime inventory also found the existing operational ZAP container exited with code 255 and `OOMKilled=false`. The cause is **not established** and it was not restarted. No operational container environment, database rows, report bytes or live target results were used as new audit acceptance evidence. Disk free space was approximately **C: 4.57 GiB, D: 14.59 GiB** when checked; these are transient observations, not a request to delete anything. New images/services require a separate capacity review.

## 9. Database, authentication and security-control assessment

The ten migrations form one chain from `6e16041d5a12` to `da5613ca8ef4`. AST graph validation found no unresolved parents. `alembic upgrade head --sql` generated **4,925 bytes** successfully without opening a database. This proves static migration rendering, not a successful online upgrade, downgrade, data-preserving migration or restore.

Current tables/model areas include users, provider links, scans, reports, domain verifications and evidence supplements, plus Alembic's version table at runtime. Findings are held in JSONB, not first-class remediation-tracking rows. The app has parameterized SQLAlchemy queries, fixed list sorting, owner-scoped reads and row/advisory locking for key mutation paths. Native concurrency/restore tests exist but were not rerun. Report one-to-one semantics are ORM-level (`backend/models.py:107,110-118`) without a unique `scan_id` constraint; no current duplicate-report race was demonstrated, so this is a schema invariant to add when strengthening persistence, not a confirmed data-corruption incident.

| Security area | Actual assessment |
| --- | --- |
| Access control / cross-user exposure | Shared owner checks protect scan status/findings/decisions/report/evidence. Wrong owner and missing scan use 404. No direct cross-user bypass found; AUTH-01 can compromise the identity itself. |
| Password / OTP / sessions | Argon2, HMAC-protected OTP values, TTLs, per-code attempts, Redis atomic consumption, opaque server sessions, HttpOnly cookies, revocation and operator rechecks exist. Enrollment/OAuth/SMTP findings remain. |
| Brute force | IP/user/action rate limits and OTP attempt bounds are present and exercised offline; no live distributed/proxy trust test performed. |
| CSRF / CORS / redirects | Exact origins and hosts; mutation Origin refusal and SameSite sessions. OAuth callback lacks browser binding. No arbitrary redirect via user next was established in current code. |
| SSRF / DNS rebinding | Strong enabled-transport pinning and registry checks; no demonstrated bypass. Dormant CLI tools have no proven containment and remain refused. |
| SQL injection | No dynamic user SQL found in reviewed queries; parameter binding/fixed sort mappings present. |
| XSS / PDF resource injection | React/Jinja escaping and PDF escaping tests present. No unsafe current evidence-to-executable-HTML path demonstrated. This is not a browser penetration-test claim. |
| Uploads | Imported JSON capture is content-type/size/time bounded, schema checked, owner/approval checked and immutable per scan. It is a separate imported supplement, not a live result. |
| Report access | Owner checks on stored report and supplement downloads. No public unauthenticated PDF sharing feature exists. |
| Secrets / logging | No real secrets printed. SMTP logs sanitized exception class, but intentional dev-console OTP logging remains an explicit opt-in. Broad exception logging merits environment-specific review; no captured operational secret leak was demonstrated. |
| Credentialed scanning | Explicitly unavailable at API and worker; credentials in Redis helper code do not establish an authenticated scanning implementation. |
| Dependency security | Registry checks found affected packages; full transitive Python, OS image and runtime reachability audits remain incomplete. |

### DATA-01 — P2: No defined retention/deletion and auditable remediation lifecycle

**Evidence:** scan/report/evidence JSONB and PDF storage in `backend/models.py:70-118,152-157` is durable, but reviewed routes have no scan/report deletion, retention policy enforcement, finding status or audit-event model. **Impact:** sensitive assessment evidence and PDFs can accumulate indefinitely, and lifecycle/accountability needs are unmet. **Fix:** explicit retention/access policy, auditable deletion/export and operational backup lifecycle, aligned with engagement scope. **Test:** expiry/deletion cascades, authorization and restore behavior. **Dependencies:** PROD-01 and an operational data policy; no existing data should be deleted as part of an implementation without separate scope.

## 10. Professional PDF reporting review

| Requirement | Current evidence / limitation |
| --- | --- |
| Report ID | Scan UUID included (`backend/reports/generator.py:105-110`) |
| Application name / target | Target domain present; no durable human application name/engagement record |
| Date / mode / scope | Date rendered UTC; Quick label and passive-scope disclaimer present. Full lacks an equally explicit exact engagement scope statement. Execution appendix helps but is not a scope contract. |
| Executive summary / overall risk | Deterministic summary/risk available; zero-finding wording bug and inconsistent UI/PDF labels remain |
| Severity / confidence / CVSS | Deterministic arithmetic and confidence display present; template vectors are assumptions about a finding type, not proof of target-specific exploitability |
| Evidence / affected components | Finding evidence and some target/path details available; clipping/truncation can hide material. Browser schema loses details/provenance. |
| Remediation | Rule catalogue produces actionable prose for many types, but not every target/context-specific recommendation was independently validated |
| Skipped / incomplete | PDF execution appendix includes statuses, errors, requests and not-assessed metadata; browser report omits coverage |
| Imported vs live | Separate imported supplement has supplied-capture provenance and unverified findings; it is not silently promoted into live assessment results |
| Redaction | Recognized headers/credentials/emails are redacted from copied report content; arbitrary secrets/PII are not comprehensively detected |
| Reliability / layout | PDF rendering and parse tests pass; synthetic rendered evidence clipping confirmed. No full professional multi-device/browser/print visual acceptance performed. |

### REPORT-02 — P1: Zero findings incorrectly implies a well-configured target

**Evidence:** `backend/reports/templates/report.html:650` prints “No vulnerabilities found. The target appears to be well-configured.” regardless of coverage. A synthetic zero-finding PDF with a skipped Recon envelope and explicit incomplete warning still contained this assertion. **Impact:** false assurance to developers despite unassessed modules. **Fix:** say no findings were recorded within completed checks, show coverage first, and distinguish insufficient assessment from clean completed checks. **Test:** zero findings with skipped, failed, partial and complete coverage; do not let a numerical zero mean verified safety. **Dependencies:** common report/coverage semantics.

### REPORT-03 — P2: PDF evidence and full-path appendix hide overflow

**Evidence:** `backend/reports/templates/report.html:362-363` limits evidence to 120px with hidden overflow; `:436-437` limits the path appendix to 200px despite promising full lists at `:658`. A newly rendered synthetic 25-line evidence item showed roughly nine lines, then remediation; the remaining lines were not visible. **Impact:** remediation-critical evidence is lost from the visible deliverable. PDF text extraction can still see clipped text, so text-presence tests alone cannot validate presentation. **Fix:** paginate/wrap full evidence and path lists, or include an explicit truncation marker plus controlled complete-evidence attachment. **Test:** render/image inspection for multiline evidence, long paths and multiple pages, plus parse checks. **Dependencies:** approved report layout and controlled attachment policy.

### REPORT-04 — P2: Evidence handling loses context and can overstate deduplication

**Evidence:** `backend/analysis/aggregator.py:245-248` truncates evidence at 500 characters without marker; `:91,128-138` groups legacy response observations by approximate 100-byte length/status and calls them identical. Distinct bodies can share those attributes. Current contained FFUF does not populate that legacy grouping path, so widespread live suppression is not demonstrated. `backend/reports/sanitization.py:13-19` lacks dictionary-key context; a synthetic `{'api_key': 'marker'}` value survives unchanged. Current PDF renders selected textual fields, so that pure-helper result is not a demonstrated real-secret PDF leak. **Impact:** incomplete evidence, unsupported grouping claims, and incomplete protection if secret-bearing structured details are later exposed. **Fix:** preserve original evidence with a controlled reference/truncation marker, use exact body hashes where collection is authorized or label approximate grouping honestly, and add key-aware structured redaction. **Test:** same-length distinct responses, evidence beyond the cap, nested credential fields, plus actual serialized/PDF outputs. **Dependencies:** stable evidence schema and privacy policy.

### REPORT-05 — P3: Risk terminology and CVSS input validation are inconsistent

**Evidence:** PDF threshold at `backend/reports/templates/report.html:511` calls >=70 Critical Risk, while `frontend/components/ui.tsx:597-600` RiskScoreRing calls it High Risk. `backend/analysis/cvss_scorer.py:38` prefix-matches bare vectors, accepts trailing garbage and rejects canonical `CVSS:3.1/` prefixes. Current internal catalogue supplies the accepted bare format, so this is a latent input-contract defect. Legacy `nuclei_*` fallback at `cvss_scorer.py:308` yields zero when its CVSS is absent; current contained Nuclei uses `missing_csp`, so this is not a demonstrated active Nuclei result failure. **Fix:** centralize risk labels; validate full canonical vectors and explicit unknown/missing score states. **Test:** threshold equivalence and prefixed/malformed/trailing/missing vectors. **Dependencies:** report schema and future external-tool adapters.

## 11. Test results and coverage gaps

### Freshly executed checks

| Check | Actual result | Important limits |
| --- | --- | --- |
| First isolated host pytest run | **480 PASS, 1 FAIL, 14 SKIPPED; 32 subtests PASS** | OpenSSL executable absent from the chosen PATH, not a demonstrated TLS code failure. Six additional certificate cases skipped. Failure retained here rather than concealed. |
| Corrected isolated host pytest run | **487 PASS, 0 FAIL, 8 SKIPPED; 32 subtests PASS**, 60 warnings, 21.88 seconds | Existing Git OpenSSL added to process PATH; no installation or source change. Seven disposable native-service tests and one Linux deadline test skipped. |
| Frontend target tests | **2 PASS** | Normalization/private literal rejection only; does not prove browser or backend SSRF security. |
| Offline browser fixtures | **3 PASS**, Edge headless | Signup/OTP correction, password login retry and explicit imported-supplement upload/download link. Responses mocked and off-fixture network aborted; not real backend login, scanner execution or PDF download. |
| TypeScript | **PASS**, exit 0 | `tsc --noEmit --incremental false` on an isolated copy of tracked frontend source with existing dependencies |
| Production frontend build | **PASS**, exit 0 | `next build --webpack`; compiled/static/dynamic routes generated. Default Docker build/Turbopack command was not run. |
| Python syntax | **107 PASS**, 0 parse failures | AST parse, no bytecode writes or app execution |
| Migration graph | **PASS** | Ten revisions, one root/head, no unresolved parent |
| Alembic offline SQL | **PASS**, exit 0, 4,925 bytes | No online migration or operational DB connection |
| Compose default / acceptance / TLS overlay | **PASS**, exit 0 each | Schema rendering only, synthetic process-local credentials; no build/pull/up/start |
| Acceptance topology / runtime inventory unit cases | **PASS** within pytest | Rendered config and synthetic inventory fixtures; not a fresh live network-denial acceptance |
| Npm all-dependency security audit | **FAIL / advisories found**, tool exit 1 | 25 dependency entries; advisory presence is not proven exploitability |
| Npm production-only audit | **FAIL / advisories found**, tool exit 1 | Six production dependency entries; feature/hosting reachability review required |
| Python exact-version registry security metadata | **PARTIAL; affected packages found** | Direct pinned versions plus installed WeasyPrint 70.0 checked; full transitive pip-audit not installed/run |
| Targeted audit probes | **Defects reproduced** | Mocked OAuth retained password/false verification, Strict/Lax false positives, SMTP stdlib context, structured-redaction gap and synthetic incomplete-report wording/layout |
| Restricted tracked credential-pattern screen | **No matches in selected patterns** | Not a full historical secret audit or a claim that arbitrary secrets cannot exist |

### Reproduction environment

Host: Windows, Python 3.12, Node **24.15.0**, Docker client **29.9.3**. Existing Python packages came from `D:/onus-acceptance-host-r2`; existing PDF DLLs/font configuration from `D:/onus-r2-host-tools`. Existing Git OpenSSL was found under the user's local Git installation. Fixture Node dependencies were already in `scripts/fixtures/node_modules`. No dependency installation occurred.

The safe backend command was `python scripts/test_backend_offline.py`, with `PYTHONDONTWRITEBYTECODE=1`, `PYTEST_ADDOPTS='-p no:cacheprovider -ra'`, process-local dependency/PDF paths and OpenSSL PATH. That runner forces synthetic credentials, a non-operational database/broker address and a Python socket audit guard limiting connects to suite-owned ephemeral loopback listeners.

Frontend commands were `node --test frontend/tests/scan-target.test.mjs`, `node --test scripts/fixtures/browser-offline.test.mjs`, TypeScript as above and `next build --webpack`. Build/typecheck ran in **`D:/onus-audit-frontend-114b564911b64e74b89ee191cc7b3f3c`**, a copy of tracked frontend files, with a junction to existing `D:/onus-acceptance-npm-r2/node_modules`. The installed lock inventory had **390 package entries and zero version mismatches among common entries** against the repository lock; package contents were not independently rehashed and this was not a clean dependency installation. Synthetic PDF/render samples and an npm audit JSON were saved only in that scratch directory, not operational data or the source tree.

### Skipped / not run

- **SKIPPED:** seven `backend/tests/test_candidate_postgres.py` tests requiring fresh disposable PostgreSQL, and in some cases Redis/Celery; `ONUS_DISPOSABLE_DB_TEST=0` was enforced. Existing operational services were not substituted.
- **SKIPPED:** `backend/tests/test_transport_deadline.py` Linux `setitimer` integration test. Windows unit success does not establish Linux signal behavior.
- **NOT RUN:** `scripts/test_postgres.py`, because it starts Docker containers, runs online migrations and writes synthetic database rows. Those requirements were identified and the script was not invoked.
- **NOT RUN:** live signup/Mailpit/session acceptance, live Quick/Full/TLS/tool scans, actual target cancellation/retry or download from running services. They create sessions/rows or target traffic. Historical docs claiming success are labelled historical only.
- **NOT RUN:** image acquisition/build, production startup, online migration/downgrade, backup/restore, container OS/SBOM scans, complete transitive Python advisory tooling, dynamic XSS/SQLi/SSRF penetration tests or third-party scans.
- **NOT RUN:** full responsive/assistive-technology acceptance, load/stress tests, production failover/restart recovery or email delivery/certificate integration.

### Test-quality gaps

Passing refusal tests demonstrate gates, not scanner capability. Many tests patch `_authorized_mode`, DB sessions, DNS or HTTP; those are legitimate unit tests but not end-to-end containment. `authorized_module_job` in `backend/tests/conftest.py:26-34` explicitly bypasses admission for module behavior tests. The SameSite parser test illustrates how a passing test name can fail to assert the intended finding behavior. Lease concurrency tests simulate locking rather than exercise PostgreSQL row contention. PDF text-presence checks miss visual clipping. Offline browser tests mock the API and cover three focused paths, not the full report/progress/dashboard or responsive experience. OAuth enrollment/browser-binding/provider-claim and SMTP certificate regressions are missing.

## 12. Prioritized remediation roadmap

| Order / priority | Findings / concrete deliverable | Verification gate / dependencies |
| --- | --- | --- |
| **1 — P0** | AUTH-01, AUTH-02: correct verified credential establishment and SMTP server authentication | Mock regressions first, then separately approved disposable OAuth/mail certificate integration; no scanner work needed |
| **2 — P1** | AUTH-03, AUTH-04 and DEP-01: provider claim/state binding; patched supported dependency sets | Two-browser callbacks, replay/enrollment tests, separate production/dev audits and full regression/build; rebuild only after capacity review |
| **3 — P1** | SCAN-04, REPORT-01, REPORT-02: remove proven false positives and false assurance | Correct cookies produce no false findings; skipped/partial coverage visible in API/browser/PDF; no invented Recon claim |
| **4 — P2** | REPORT-03/04/05 and UI-01/02: complete evidence, redaction/score contracts and usable failure/navigation states | Rendered long-evidence/path samples, structured redaction tests, consistent score/coverage labels and frontend interaction tests |
| **5 — P1** | PROD-01 and SCAN-03: durable application/approval/claim binding | Current/expired/revoked approval behavior in queued and running jobs, owner isolation; migrations required |
| **6 — P1** | SCAN-01/02: finish contained tool architecture, then one scanner at a time | Kernel-level denied-egress proof before enabling a binary; positive execution, budgets/cancel/timeout, native storage and PDF assertions per module |
| **7 — P1/P2** | INFRA-01/02/03, CI-01: current reproducible deployment candidate, readiness, hardening and automated gates | Current-source disposable DB/Redis/Celery/auth/report/restore acceptance; exact image provenance, rollback and required PR checks |
| **8 — P2/P3** | PROD-02, DATA-01, UI-03/04/05/06, MAINT-01: delivery/retest/retention, accessibility and obsolete paths | Authorized recipient/retest/retention tests, keyboard/contrast/touch acceptance and updated operator docs |

Do not solve the missing scanners by changing their available flags alone. Safe execution, scope controls and truthful reporting are prerequisites. A narrower explicitly approved internal pilot could eventually use a smaller declared assessment profile after its security/report defects and current-image acceptance are resolved; it must not be marketed as complete eight-scanner VAPT.

## 13. Exact files that need modification

Locations below map to the findings above. New files are implementation proposals, not files created by this audit.

| Finding | Existing files / locations | Likely additional tests or files |
| --- | --- | --- |
| AUTH-01/03/04 | `backend/routers/auth.py:100-146,228-261`; `backend/oauth.py:74-108,150-168,195-229`; potentially `security.py`/enrollment schemas | OAuth/enrollment/browser-binding regression tests; durable enrollment design as needed |
| AUTH-02 | `backend/email_service.py:58-62` | SMTP certificate/context tests and synthetic relay fixture |
| DEP-01 | `frontend/package.json`, `frontend/package-lock.json`; `backend/requirements.txt`, `requirements-acceptance.lock`, `requirements-sqlalchemy.txt` as affected | Reviewed dependency constraints/locks, image audit CI |
| SCAN-01/02 | `backend/tasks/base_task.py:27-67`, `dispatch.py:81-139`, `nuclei_scan.py`, `enumeration.py`, `webscan.py`, `contained_leases.py`, dormant `routers/contained.py`; `backend/analysis/contained_tool_parsers.py` | Contained broker/proxy/runner images and adapters; templates/wordlist manifests; denied-egress integration tests |
| SCAN-03 / PROD-01 | `backend/models.py:70-107`, `schemas.py`, `routers/scan.py:243-252`, `routers/verify.py`, `tasks/dispatch.py:51-53`, `target_policy.py`; frontend target-clearance/new-scan/API | Approval/application/claim migrations, lifecycle tests and scope UI |
| SCAN-04 | `backend/tasks/headers.py:54-57,291-297`; `backend/tests/test_headers.py:146-160` | Full-analyzer SameSite regression cases |
| REPORT-01 | `backend/schemas.py:312-359`, `routers/scan.py:597-606`; `frontend/lib/api.ts`, `components/report-dashboard.tsx:123-133,286`, `recon-topology.tsx:109,329` | Coverage/provenance API and browser report tests |
| REPORT-02/03 | `backend/reports/templates/report.html:362-363,436-437,650`; `reports/generator.py:105-145`; report tests | Zero-coverage wording and rendered evidence/path regression samples |
| REPORT-04/05 | `backend/analysis/aggregator.py:91,128-138,245-248`; `reports/sanitization.py:13-19`; `analysis/cvss_scorer.py:38,308`; `frontend/components/ui.tsx`; PDF risk labels | Structured redaction/grouping/vector/threshold tests |
| UI-01/02/06 | `frontend/lib/api.ts:369-375`, `lib/format.ts:55-64`; `components/auth-gate.tsx:52-62`, `operator-login.tsx:32`, `app-shell.tsx:32-35`, `report-dashboard.tsx:611` | Outage/deep-link/remediation/navigation tests |
| UI-03/04/05 | `frontend/components/target-clearance.tsx:105`, `command-palette.tsx:94-126`, `app-shell.tsx:86,128`, `new-scan.tsx:380`, `report-dashboard.tsx:604`, `app/globals.css:58` | Keyboard/focus/contrast/mobile acceptance |
| INFRA-01/02/03 | `backend/Dockerfile`, `frontend/Dockerfile`, `compose.acceptance.yaml`, `backend/routers/scan.py:610-612`, `.env.example`, README/deployment docs | Runtime Docker targets, production Compose/deployment profile, readiness checks and secret/backup documentation |
| CI-01 | `.github/workflows/offline-review.yml:2-18`; `frontend/package.json` test scripts | Separate PR/unit/frontend/security/disposable-integration workflows; repository policy configured later |
| PROD-02 / DATA-01 | Models, migrations, scan/report routers, frontend history/report API and components | Finding/recipient/retest/retention models and routes with authorization tests |
| MAINT-01 | `backend/config.py`, `tasks/base_task.py`, `analysis/ollama_client.py`, `frontend/scripts/public-trim.mjs`, README and acceptance docs | Supported-profile checks and deprecation documentation |

## 14. Recommended implementation acceptance order

1. Reproduce and fix credential-establishment, SMTP, provider claim and OAuth browser-binding bugs using isolated regression tests. Decide how to handle previously unverified accounts; do not silently modify operational accounts during coding.
2. Resolve dependency advisories with feature/reachability review and reviewed version/lock changes. Keep Linux container and native Windows exposure distinct.
3. Correct SameSite analysis and browser/PDF coverage claims, then evidence rendering/redaction and risk consistency. Establish a professional report contract before adding more findings.
4. Introduce durable authorized application/engagement scope and bind Full jobs to a revalidatable claim/approval. Ensure admission accurately reflects execution support.
5. Finish the contained proxy/broker and isolated process boundary. Prove denial of off-scope/control-plane traffic. Then integrate Nuclei, FFUF and the ZAP/Nikto/Katana workflow individually, with explicit supported profiles. Broaden TLS/Technology/Recon/OWASP only when safe and tested.
6. Build a current candidate only after storage and image provenance gates. Run fresh disposable PostgreSQL/Redis/Celery migrations, concurrency, queue recovery, cancel/retry, evidence, PDF, restore and real browser acceptance. No operational services should be reused as test fixtures.
7. Establish developer delivery, retest/remediation lifecycle, retention, monitored deployment and enforced CI. Conduct accessibility/responsive and representative long-report review.
8. Obtain and record developer-specific authorization and use only the approved scope/profile in a controlled pilot. Production release follows successful current-image acceptance and resolved release blockers, not the mere existence of `main` or a passing unit suite.

## 15. Final ONUS readiness verdict

| Area | Classification | Evidence-based reason |
| --- | --- | --- |
| Frontend | **PARTIAL** | TypeScript, Webpack build and focused fixtures pass; coverage/navigation/accessibility/report-state defects remain |
| Backend | **PARTIAL** | Broad implemented API/state pipeline, but missing engagement/tool integration and current-service acceptance |
| Authentication | **PARTIAL** | Strong OTP/session/operator controls plus confirmed OAuth/SMTP defects |
| Database | **PARTIAL** | Coherent models/migrations and offline SQL; native current-source upgrade/concurrency/restore not rerun |
| Scanner orchestration | **PARTIAL** | Tasks/state/retry/cancel/partial reporting implemented; missing tool adapter and claim-setting refusal |
| Security Headers | **PARTIAL** | Actual collector and tests; proven SameSite false positives and no fresh live acceptance |
| SSL/TLS | **PARTIAL** | Synthetic fixture handshake only, no general TLS assessment |
| Technology Fingerprint | **PARTIAL** | Shared lab product observations, no general standalone fingerprint execution |
| Recon | **PARTIAL** | Narrow Full-lab DNS/robots profile, no advertised full discovery |
| OWASP Top 10 | **PARTIAL** | Five bounded lab indicators with explicit partial coverage |
| Nuclei | **BLOCKED** | No enabled contained tool execution |
| FFUF | **BLOCKED** | No enabled contained tool execution |
| Web Scan | **BLOCKED** | No enabled integrated ZAP/Nikto/Katana execution |
| PDF reporting | **PARTIAL** | Real render/parse pipeline works; false assurance, clipping and evidence/privacy limits remain |
| Docker environment | **PARTIAL** | Guarded acceptance profile and existing older containers; no complete current production profile |
| Security hardening | **PARTIAL** | Substantial scope/ownership/transport controls, but identity/mail/dependency findings and tool-isolation work remain |
| Automated testing | **PARTIAL** | Fresh substantial safe tests pass; manual-only limited CI and important integration/security gaps |
| Current-image local end-to-end acceptance | **NOT VERIFIED** | Older candidates are running; no fresh current-source live workflow was performed |
| Internal developer-application assessments | **BLOCKED** for the requested complete platform | Release blockers, missing approval workflow and incomplete eight-scanner coverage |
| Production deployment | **BLOCKED** | Security/dependency findings, incomplete execution, no accepted production profile/operational gates |

**Already working:** implemented authenticated owner-scoped APIs; exact registry and pinned transport; bounded collector logic; scan state/history; deterministic analysis; separate imported evidence; real PDF generation; useful safe regression coverage; a compiling/building frontend.

**Broken:** verified-account credential establishment with OAuth, SMTP relay authentication, Google verification-claim handling, SameSite analysis, browser assessment coverage/Recon claim, zero-finding assurance and visible long evidence; several frontend interaction states.

**Missing:** general/full execution for the stated scanner objectives, three actual tool runners, documented owner approval/engagement records, developer delivery/remediation/retest workflow, production runtime profile and full current-source acceptance.

**Fix first:** the P0 identity/mail bugs, then provider/state/dependency release blockers, then finding/report truthfulness. Finish contained scanner execution and durable authorization before developer assessments. Run separately approved disposable native/live acceptance only after those implementations and capacity review.

**Final conclusion:** latest available code is on the private repository's default `main`, but ONUS is not a complete or production-ready VAPT platform. This audit authorizes no implementation or operational change. Await the user's choice of fixes.

## Appendix A. Tracked file inventory at the audited commit

The following inventory is generated from `git ls-tree -r --name-only` for the exact audited commit. It excludes this new uncommitted report and all ignored local dependencies/caches.

```text
.dockerignore
.env.example
.github/workflows/offline-review.yml
.gitignore
LICENSE
README.md
alembic.ini
backend/Dockerfile
backend/acceptance.sources
backend/analysis/__init__.py
backend/analysis/aggregator.py
backend/analysis/contained_tool_parsers.py
backend/analysis/contained_web_checks.py
backend/analysis/cvss_scorer.py
backend/analysis/offline_capture.py
backend/analysis/ollama_client.py
backend/approved_targets.example.json
backend/config.py
backend/contained_leases.py
backend/database.py
backend/email_service.py
backend/main.py
backend/models.py
backend/net_guard.py
backend/oauth.py
backend/reports/__init__.py
backend/reports/evidence.py
backend/reports/generator.py
backend/reports/sanitization.py
backend/reports/templates/report.html
backend/requirements-acceptance.lock
backend/requirements-dev.txt
backend/requirements-sqlalchemy.txt
backend/requirements.txt
backend/routers/__init__.py
backend/routers/auth.py
backend/routers/contained.py
backend/routers/evidence.py
backend/routers/report.py
backend/routers/scan.py
backend/routers/verify.py
backend/schemas.py
backend/security.py
backend/target_policy.py
backend/tasks/__init__.py
backend/tasks/auth_store.py
backend/tasks/base_task.py
backend/tasks/bounded_web.py
backend/tasks/celery_app.py
backend/tasks/dispatch.py
backend/tasks/enumeration.py
backend/tasks/headers.py
backend/tasks/nuclei_scan.py
backend/tasks/owasp.py
backend/tasks/queue_scheduler.py
backend/tasks/recon.py
backend/tasks/scan_orchestrator.py
backend/tasks/shared_technology.py
backend/tasks/ssl_tls.py
backend/tasks/tech_fingerprint.py
backend/tasks/tls_collector.py
backend/tasks/transport_deadline.py
backend/tasks/webscan.py
backend/tests/__init__.py
backend/tests/conftest.py
backend/tests/test_aggregation_evidence.py
backend/tests/test_api_boundary.py
backend/tests/test_bounded_web_transport.py
backend/tests/test_candidate_postgres.py
backend/tests/test_candidate_transport.py
backend/tests/test_contained_leases.py
backend/tests/test_contained_tool_parsers.py
backend/tests/test_contained_web_checks.py
backend/tests/test_cvss_scorer.py
backend/tests/test_decision_retry.py
backend/tests/test_evidence_api_offline.py
backend/tests/test_evidence_attachment.py
backend/tests/test_evidence_timeout.py
backend/tests/test_headers.py
backend/tests/test_memory_tls.py
backend/tests/test_offline_capture.py
backend/tests/test_otp_mailbox_fixture.py
backend/tests/test_queue.py
backend/tests/test_report.py
backend/tests/test_report_sanitization.py
backend/tests/test_scan_list.py
backend/tests/test_scan_orchestrator_scoring.py
backend/tests/test_scan_ownership.py
backend/tests/test_shared_technology.py
backend/tests/test_stuck_scan_reaper.py
backend/tests/test_tech_collector.py
backend/tests/test_tls_collector.py
backend/tests/test_tool_budget_lifecycle.py
backend/tests/test_transport_deadline.py
backend/tests/test_worker_scope.py
compose.acceptance.yaml
compose.tls-fixture.yaml
compose.yaml
docs/CONTROLLED_LOCAL_ACCEPTANCE.md
frontend/.dockerignore
frontend/.gitignore
frontend/Dockerfile
frontend/app/globals.css
frontend/app/icon.svg
frontend/app/layout.tsx
frontend/app/page.tsx
frontend/app/robots.ts
frontend/app/scan/[id]/report/page.tsx
frontend/app/scan/[id]/status/page.tsx
frontend/app/scan/new/page.tsx
frontend/app/scans/page.tsx
frontend/app/sign-in/page.tsx
frontend/app/sign-up/page.tsx
frontend/components/ambient-background.tsx
frontend/components/app-shell.tsx
frontend/components/auth-gate.tsx
frontend/components/auth-ui.tsx
frontend/components/command-palette.tsx
frontend/components/decision-modal.tsx
frontend/components/decor.tsx
frontend/components/evidence-supplement.tsx
frontend/components/hosting-notice.tsx
frontend/components/hud/emblem.ts
frontend/components/hud/hud-input.tsx
frontend/components/hud/oauth-buttons.tsx
frontend/components/hud/terminal-shell.tsx
frontend/components/new-scan.tsx
frontend/components/operator-login.tsx
frontend/components/recon-topology.tsx
frontend/components/report-dashboard.tsx
frontend/components/scan-status.tsx
frontend/components/scans-list.tsx
frontend/components/target-clearance.tsx
frontend/components/ui.tsx
frontend/lib/analytics.ts
frontend/lib/api.ts
frontend/lib/format.ts
frontend/lib/scan-target.ts
frontend/next.config.mjs
frontend/package-lock.json
frontend/package.json
frontend/postcss.config.mjs
frontend/public/.gitkeep
frontend/public/decor/card-catalogue.png
frontend/public/decor/compass-dividers.png
frontend/public/decor/filing-cabinet.png
frontend/public/decor/hourglass.png
frontend/public/decor/index-card.png
frontend/public/decor/magnifier-blueprint.png
frontend/public/decor/old-key.png
frontend/public/decor/pressure-gauge.png
frontend/public/decor/rotary-phone.png
frontend/public/decor/stacked-ledgers.png
frontend/public/decor/telegraph-key.png
frontend/public/decor/theodolite.png
frontend/scripts/install-locked.mjs
frontend/scripts/public-trim.mjs
frontend/tests/scan-target.test.mjs
frontend/tsconfig.json
migrations/__init__.py
migrations/env.py
migrations/script.py.mako
migrations/versions/.gitkeep
migrations/versions/5c200e4261e5_add_updated_at_to_scans.py
migrations/versions/61592c51b880_add_decision_scan_statuses.py
migrations/versions/6e16041d5a12_initial_schema.py
migrations/versions/a1c3f7b920de_add_domain_verifications.py
migrations/versions/b7d4e2a15c8f_add_users_and_user_domain_link.py
migrations/versions/c9f1a3e8b204_add_scan_type_and_user.py
migrations/versions/d4a8f1c6e390_add_oauth_providers.py
migrations/versions/da5613ca8ef4_evidence_supplement.py
migrations/versions/e3b9d7a2f651_add_dispatched_at_to_scans.py
migrations/versions/f4c781bf063a_add_scan_credential_intent.py
scripts/acceptance_ingress.py
scripts/check_acceptance.py
scripts/check_apt_snapshot.py
scripts/fixtures/browser-login.mjs
scripts/fixtures/browser-offline.test.mjs
scripts/fixtures/evidence-store.mjs
scripts/fixtures/package-lock.json
scripts/fixtures/package.json
scripts/fixtures/report-download.mjs
scripts/fixtures/test_evidence_store.py
scripts/init_acceptance_role.sql
scripts/setup_acceptance.ps1
scripts/stage_acceptance_dependencies.py
scripts/test_acceptance_offline.py
scripts/test_backend_offline.py
scripts/test_postgres.py
scripts/tests/test_acceptance_ingress.py
scripts/tests/test_acceptance_topology.py
scripts/tests/test_apt_snapshot.py
scripts/tests/test_candidate_image.py
scripts/tests/test_runtime_inventory.py
scripts/tls_https_fixture.py
scripts/verify_acceptance_runtime.py
```
