# Controlled local acceptance

## Current collector acceptance, 19 November 2026

This section supersedes the earlier acceptance snapshots below. Source is on `hardening/authorization-lifecycle`, through `a65bc719f62b8699f72552668fd9c32efaf91888`. Nothing was pushed. The running API/worker candidate contains source `36ff792d4e397dce6df1dc58bfae96bb51f9edb4`. The later capability helpers and lifecycle preservation are source-only and are not installed in running containers.

### Eight-module verification matrix

| Module | Implemented execution and containment | Offline verification | Authorized disposable execution, persistence and PDF | Remaining limit |
| --- | --- | --- | --- | --- |
| Security Headers | Existing authorized pinned HTTP transport, redirect/TLS checks, cancellation and soft/hard task limits 18/20 seconds | PASS in full suite | PASS Quick and Full, native PostgreSQL findings and browser PDF | Exact approved lab scope only |
| Technology Fingerprint | Derives product observations from the same authorized Headers response. No additional request. Rechecks scan/owner/domain and capture time. Independent direct dispatch stays denied | PASS positive banner fixture, wrong-domain/revocation/error cases and native product persistence | PASS Quick and Full completion. Lab emits no recognized product banner, so zero product findings. Native synthetic Caddy evidence reaches API/PDF | Product hints only, no vulnerability/version inference. Flag `ONUS_SHARED_TECH` |
| SSL/TLS | Fixture-only numeric destination connection with peer pin, trusted CA, hostname validation, reauthorization before ClientHello, one bounded handshake, cancellation and task limits 20/25 seconds | PASS positive verified handshake and denied trust/name/scope cases | PASS dedicated HTTPS fixture, persisted Info session, PDF and Windows download. Actual paused-fixture timeout, cancellation, recovery and retry passed | One negotiated protocol/cipher, no protocol enumeration. HTTP Juice Shop cannot supply TLS. HTTP Headers fails on HTTPS-only fixture, requiring explicit partial-report continuation. Flag `ONUS_TLS_FIXTURE` |
| Recon | Full-lab guarded Python transport, approved DNS observation and one robots.txt request, no discovered-path traversal. 64 KiB evidence, no redirects, 4 requests/second maximum, 25-second whole transport deadline and task limits 35/40 seconds | PASS positive responses, budget/errors, wrong scope and deadline fixtures | PASS Full lab, two Info observations, native database/API/PDF and Windows report | Bounded DNS/robots profile only. Port/subdomain/WHOIS checks remain unassessed. Flags `ONUS_CONTAINED_WEB` and `ONUS_LAB_FULL` |
| OWASP Top 10 | Same scoped transport and time/resource boundary, five GETs for CSP and benign error/reflection/anonymous identity indicators. Always partial with explicit unassessed categories | PASS positive indicators, negative controls, failures and budget tests | PASS partial Full lab result. CSP corroborates Headers and deduplicates into one finding. No invented SQLi, XSS or auth-bypass result. Native database/API/PDF and Windows report | Five indicator checks do not establish complete OWASP Top 10 coverage |
| Nuclei | Strict bounded parser for one reviewed CSP check. Hashed, expiring per-job request-capability helpers implemented but unregistered | PASS parser scope/evidence tests and lease fixtures | PENDING actual tool execution, kernel egress, native tool findings and browser integration | DISABLED. Needs fixed tool binary/template, isolated proxy/broker and runtime connection-denial tests |
| FFUF / Enumeration | Strict parser with exact proxy origin/path, trusted response corroboration and baseline suppression. Same dormant capability boundary | PASS parser and lease fixtures | PENDING actual tool execution, kernel egress and persisted tool findings | DISABLED. Needs pinned binary, bounded wordlist/baseline and isolated proxy execution |
| Web Scan | Existing worker gate retained. Separate network-none ZAP daemon/API authentication probe passed | Parser-independent common admission fixtures PASS. Full ZAP/Nikto/Katana integration PENDING | PENDING actual target execution and persistence. API startup alone is not scanner functionality | DISABLED. Needs kernel-constrained tool environment, authenticated ZAP passive flow, Nikto/Katana acquisition and output validation |

All live profiles remain exact lab opt-ins. No unrestricted subprocess path or production collector was enabled. No browser/process tool receives a Docker socket. A Docker network containing a worker and control services alone does not prove tool egress containment.

### Actual verification evidence

Counts overlap and must not be added.

| Run | Pass | Fail | Skip | Limits |
| --- | ---: | ---: | ---: | --- |
| Latest full Windows host pytest, current source | 470 | 0 | 8 | 32 passing subtests, 60 warnings. Service fixtures and Linux-only deadline coverage are skipped on host |
| First host invocation with incomplete host library paths | 445 | 19 | 14 | Missing OpenSSL executable and incompatible GTK library path. Retained failed transcript. Recovered using existing Git OpenSSL and reviewed 64-bit PDF DLL directory, without installing dependencies |
| Focused lease plus lifecycle regressions | 49 | 0 | 0 | Two warnings. Lifecycle regression first failed twice for lost counters, then passed after preservation fix |
| Built Linux candidate suite at `5080b3d` | 421 | 0 | 7 | Includes positive slow-trickle deadline test, two warnings and 32 subtests. Predates later metadata/capability changes |
| Native PostgreSQL/Redis/Celery suite earlier in this session | 7 | 0 | 0 | Includes shared product persistence and report retrieval. Backup/restore matched seven tables and three stored reports. Predates Recon/OWASP and dormant lease changes |
| Real Windows browser Quick workflow | PASS | 0 | n/a | Mailpit OTP, password login, session revocation replay denial, fresh login, Quick job, stored findings, PDF download |
| Real Full lab workflow | PASS | 0 | n/a | Headers/Tech/Recon complete, OWASP partial, TLS and three subprocess tools skipped. Seven findings, risk score 3 |
| Existing Full report Windows browser retrieval | PASS | 0 | n/a | Authenticated rendering/download and temporary session revocation. Six-page 50,014-byte PDF with 13 content assertions |
| Candidate runtime topology verifier | PASS | 0 | n/a | Ten project containers including successful one-shot migration, six networks and correct separate database mount |

PDF assertions include report identity, exact approved domain, Recon observations, declarations that discovered paths were not requested, OWASP PARTIAL, skipped tool names, request counts 1/1, 5/5 and 0/0, and limitations. The initial content assertion was case-sensitive and expected the wrong request label. It failed, then passed with whitespace/case normalization against the actual PDF labels. Pattern-based redaction remains regression tested. Human privacy review remains required before developer distribution. Imported evidence retains its import provenance and is never labelled a newly collected live scan.

### Dormant tool admission implementation

`backend/contained_leases.py` locks and refreshes the scan row for mutations. It binds pending/claimed work to scan ID, owner, exact domain, Full mode, current registry authorization and expiry. It hashes capability tokens, uses constant-time comparison, checks cancellation/revocation per permit, and atomically charges one upstream request. Proposed per-attempt limits are FFUF 8 requests/60 seconds, Nuclei 4/60, Web Scan 20/180, with 50 total tool requests across retries. Failed, cancelled, expired and invalid results discard findings. The CLI uses bounded JSON stdin and fixed sanitized errors. `backend/routers/contained.py` is deliberately not registered. These helpers do not yet enforce actual subprocess outbound traffic and do not enable tools.

`scan_orchestrator.py` now preserves tool request counters and bounded lease audit when pausing for an operator decision and when finalizing reports. The final review found no critical/high issues in this six-file change. Native row-lock/process-level validation for the new helper remains pending.

### Capacity and operational boundaries

Physical free space at the latest snapshot is approximately C: 5.11 GiB and D: 14.59 GiB. Docker reports four vCPUs and 7.706 GiB RAM. Windows reported about 15.90 GiB visible RAM and 2.76 GiB available. These values change with runtime/pagefile activity. Docker reports images 8.58 GB, containers 246.6 MB, volumes 330.6 MB and build cache 5.982 GB. These categories overlap and must not be summed as expected cleanup gains. Virtual disk capacity is not physical expansion capacity.

Further builds, pulls and service creation are on HOLD because C: headroom has deteriorated. No safety threshold was lowered and no cache/data was deleted. Recheck physical C:/D: and the Docker backing allocation before resuming. The next tool binary, proxy-layer and ZAP working-set costs remain unmeasured. ZAP alone used about 584 MiB within a 768 MiB limit, with about 184 MiB of its 256 MiB tmpfs during the network-none probe. The current candidate's configured total including the exited migration and TLS fixture is 4,288 MiB, 7.75 CPU quota units and 992 PIDs. Quotas share four vCPUs, they are not reserved capacity.

The original six operational containers remain running. Their PostgreSQL and Redis report healthy. Operational ZAP remains exited 255 with OOMKilled false and was not modified or restarted. Its exit cause is unproven. The isolated ZAP probe is stopped and retained, with no target traffic. ZAP can log supplied API keys at startup, so future per-run fixture keys and diagnostic redaction are required. Do not reuse its transient probe key. No operational source mounts, credentials, volumes, backups or scan history were changed.

### Controlled continuation and rollback

Keep the current working candidate and synthetic PostgreSQL volume. Before any approved service change, verify the exact project/container/image/volume IDs, the current registry and certificate validity, zero active/reserved/scheduled Celery work, database/queue status and physical storage. The latest task inspection returned zero for all three task categories.

The next implementation step is a fixed trusted host broker plus one proxy per job. Tools must run on an isolated internal bridge with no host gateway/default route, no control-service membership and no direct target route. Only the bounded proxy may join the approved target/control networks and spend the scoped capability. Verify actual denied outbound connections to host, metadata, PostgreSQL, Redis, API and off-scope destinations before enabling a single tool. This architecture is pending implementation and runtime acceptance.

For an approved future candidate API/worker rollout, restore the existing private fixture environment without printing it and inspect the effective configuration first. The following commands are proposed and were NOT executed for the later source-only commit:

```powershell
# ONUS_ACCEPTANCE_PROJECT and private fixture values must already be restored.
# ONUS_PRIVATE_OVERLAY must point to the reviewed lab-only overlay.
docker compose --env-file NUL -p $env:ONUS_ACCEPTANCE_PROJECT -f compose.acceptance.yaml -f $env:ONUS_PRIVATE_OVERLAY --profile lab config --quiet
# After capacity, backup, task and source/image gates pass:
docker compose --env-file NUL -p $env:ONUS_ACCEPTANCE_PROJECT -f compose.acceptance.yaml -f $env:ONUS_PRIVATE_OVERLAY --profile lab up -d --no-deps --no-build --pull never backend worker
$env:ONUS_ACCEPTANCE_TLS_FIXTURE='1'
python scripts/verify_acceptance_runtime.py
```

Build only from a verified clean committed snapshot, preserving exact image IDs and truthful revision labels. Do not copy concurrently modified/untracked agent source into an image labelled with another commit. The current image was checked and does not contain the later lease helper. New builds remain held pending capacity.

Source-only changes require no runtime rollback. For a future failed candidate rollout, stop submissions, account for tasks, restore the previously recorded API/worker image IDs and matching overlay, and use the same no-deps command. Recheck auth, topology, stored scan/PDF retrieval and queue health. Preserve the PostgreSQL volume and reports. To stop only the disposable project when expressly intended, use the exact recorded project/overlay with `stop`. Do not use `down -v`, prune, reset Desktop or delete a VHDX. Operational rollback or restore requires its own approved maintenance window.

### Release verdict and approvals

- Local testing: PASS for the stated bounded lab and evidence workflows. Full eight-module acceptance: PENDING.
- Internal developer application assessment deployment: NOT READY. Exact developer targets have not been authorized, and three subprocess modules plus broader Recon/OWASP coverage remain incomplete.
- Public Internet deployment: NOT READY. No public deployment or external target testing is authorized.
- Previously scoped disposable lab tests/builds remain authorized, subject to capacity and containment gates. No repeat approval is needed for the same safe scope.
- Separate operator approval is required for operational changes/recovery, credential rotation, deletion of retained evidence/cache/volumes, new external targets, public exposure, or publishing any unfinished work as a completed eight-scanner release. No additional GitHub push occurred.


### Current control checklist and remaining risk

| Control | Verdict | Actual boundary |
| --- | --- | --- |
| Exact scan authorization and ownership | PASS for exercised paths | Current approved domain/mode/owner required, offline revocation/isolation fixtures and native ownership tests |
| DNS, IP, redirects and TLS | PASS for bounded collectors | Guarded pinned HTTP, TLS fixture service/DNS equality and verified original hostname. Uncontained collectors stay disabled |
| Arbitrary subprocess egress | PENDING | Three tool collectors disabled. Parser/admission success alone does not establish runtime egress |
| Evidence provenance and target isolation | PASS for exercised paths | Imported evidence remains imported. Shared/live evidence carries scan/domain/time. Positive native product finding and live lab observations persisted |
| Status accuracy and deduplication | PASS for recorded cases | OWASP partial, unsupported tools skipped, cancellation stays cancelled, CSP correlated once across Headers/OWASP |
| Windows browser and PDF | PASS for bounded profiles | Real Mailpit OTP, session revocation and report download. Existing Full PDF content validated |
| PostgreSQL isolation/restore | PASS for earlier native fixture run | Fresh disposable storage, seven tables/three reports restored. New lease native concurrency PENDING |
| Network separation and loopback publication | PASS for candidate topology | Ten containers, six networks, only ingress publishes on 127.0.0.1. Tools have no enabled execution route |
| Physical capacity for further builds/services | FAIL / HOLD | About 5.11 GiB C: free. No cleanup or threshold bypass |
| Full eight-scanner release | FAIL | Three tools unimplemented, limited Recon/OWASP coverage and broader authorized target acceptance outstanding |
| Private publishing | PENDING | Destination remains private RenzSarucam/ONUS. No additional push or completed-platform release |

Critical: no new critical issue was found in the reviewed capability/lifecycle diff. This is not a whole-platform assurance or completed independent security review. High: subprocess runtime containment remains incomplete, broader assessments are not accepted, and host storage is constrained. Those collectors remain gated. Medium: manual lab authorization grant rather than completed operator application-registration workflow, HTTPS-only fixture causes a Headers failure requiring Continue, per-module kernel namespaces for trusted Python collectors are not implemented, and generic module descriptions still describe broader planned capabilities. Transport-level containment is verified for the bounded Python profiles, while the worker retains required database/broker membership. Medium: redaction is pattern-based, application/team/testing-window report metadata remains incomplete, and failure/recovery acceptance is not exhaustive across every module. Low: UTC/AnyIO/native PDF library deprecations and status polling that does not capture every intermediate transition.

### Implementation commit ledger

```text
7aa4e388c6216e2b94d1f7b8a305a4b49dce89da Derive lab technology findings from the authorized Headers response
c0b4257a80f5377bb3a8a4eb83a00ed22455ffca Add fixture-only pinned TLS handshake collector and bounded HTTPS lab
5f4c88e3463cdb033e2fea25bb8bfeb05fb69df1 Close reviewed collector boundaries and verify native evidence reporting
c37d02ca4959c1907782f1dfbfaefe8208db584a Describe verified session and product observations without invented weaknesses
9072c75fa6abe10625046525edb9bd0a56f21a0e Add gated Full-lab Recon and OWASP checks with hard transport deadlines
5080b3d2c059f9611a84a66b14eab8711ddbe702 Bound the shared HTTP task lifetime
36ff792d4e397dce6df1dc58bfae96bb51f9edb4 Correlate shared header findings and retain actual assessment budgets
a65bc719f62b8699f72552668fd9c32efaf91888 Add disabled per-request tool capabilities and preserve retry budgets
```

Files changed since the acknowledged browser baseline, including the current documentation update:

- `backend/analysis/aggregator.py`
- `backend/analysis/contained_tool_parsers.py`
- `backend/analysis/contained_web_checks.py`
- `backend/analysis/offline_capture.py`
- `backend/analysis/ollama_client.py`
- `backend/contained_leases.py`
- `backend/reports/generator.py`
- `backend/reports/templates/report.html`
- `backend/routers/contained.py`
- `backend/tasks/base_task.py`
- `backend/tasks/bounded_web.py`
- `backend/tasks/dispatch.py`
- `backend/tasks/headers.py`
- `backend/tasks/owasp.py`
- `backend/tasks/recon.py`
- `backend/tasks/scan_orchestrator.py`
- `backend/tasks/shared_technology.py`
- `backend/tasks/ssl_tls.py`
- `backend/tasks/tech_fingerprint.py`
- `backend/tasks/tls_collector.py`
- `backend/tasks/transport_deadline.py`
- `backend/tests/test_bounded_web_transport.py`
- `backend/tests/test_candidate_postgres.py`
- `backend/tests/test_contained_leases.py`
- `backend/tests/test_contained_tool_parsers.py`
- `backend/tests/test_contained_web_checks.py`
- `backend/tests/test_report.py`
- `backend/tests/test_report_sanitization.py`
- `backend/tests/test_shared_technology.py`
- `backend/tests/test_tls_collector.py`
- `backend/tests/test_tool_budget_lifecycle.py`
- `backend/tests/test_transport_deadline.py`
- `compose.tls-fixture.yaml`
- `scripts/fixtures/browser-login.mjs`
- `scripts/fixtures/report-download.mjs`
- `scripts/tls_https_fixture.py`
- `scripts/verify_acceptance_runtime.py`
- `README.md`
- `docs/CONTROLLED_LOCAL_ACCEPTANCE.md`

The two private handoff reports were updated in the original checkout. Their Git ignore rules remain intact. No real target registry, credential, private capture, backup or synthetic private key was staged. The six-file capability commit passed staged Gitleaks with no detected leaks. Detection is pattern-based and does not guarantee absence of every sensitive value.

## Earlier acceptance snapshots

Bounded disposable acceptance has passed for the profiles recorded below. Eight-module acceptance remains incomplete. Operational changes and external targets require separate authorization.





## Windows loopback acceptance

The acceptance Compose profile uses a non-root fixed-upstream ingress for 127.0.0.1 ports 23000 and 23025. Frontend and Mailpit retain internal-only memberships. The original five networks remain internal, with one added edge network used exclusively by ingress. Worker, lab, database and broker have no membership on edge. Candidate totals are nine containers including migration, six networks, 4224 MiB configured RAM, 7.5 CPU quota units and 960 PIDs.

Windows Edge passed actual signup, Mailpit OTP, password login, logout/revocation, a scoped Juice Shop Quick job and report PDF download. Current full host regression has 321 passes and six service skips. Fresh native integration passed six tests and restored seven tables/two reports. The Quick trial stored five header findings and risk score 3, with TLS/Technology correctly skipped. These runs overlap and counts must remain separate.

The Technology Fingerprint collector candidate has positive fixture tests for one guarded request, bounded headers, redirect/error denial and authorization rechecks. Its worker gate remains disabled. SSL/TLS and Technology imported evidence remain separately labelled. All seven live restricted collectors still need independent acceptance. The eight-scanner objective remains incomplete.

Use scripts/verify_acceptance_runtime.py and scripts/fixtures/browser-login.mjs --approved-disposable-login, optionally followed by --approved-lab-quick for the operator-approved local trial. The optional trial requires an unexpired local lab registry, a fresh synthetic allowlisted account and a private ONUS_ACCEPTANCE_EVIDENCE_DIR. Preserve the acceptance session and PostgreSQL volume. Check queue work before project-specific stop/recreation. The source changes reuse existing verified images for ingress, with its script mounted as a read-only Compose config.

## Approved candidate build and test status, 19 November 2026

API/worker and frontend images built at source 0df5564 after fixing TSX encoding. Native PostgreSQL/Redis/Celery tests passed all six cases, including concurrent imports and backup/restore. Current full host tests passed 316 with six service skips. Built API image tests passed 300 with six skips. Five browser fixtures passed. Counts overlap.

A disposable isolated Quick lab job completed using the Headers collector, saved five findings, and returned its PDF. TLS and Technology stayed skipped. The other five scanners remain restricted. This is an incomplete eight-module implementation.

The actual Windows browser runner failed because the configured internal networks had empty effective host bindings. Startup verification now detects this. Internal frontend-to-Mailpit authentication passed, with the host-browser flow still failed. No unrestricted ingress/egress workaround was enabled. Candidate services were stopped after checking idle task counts, preserving their fresh synthetic volume.

Publication remains on hold pending the release gates. Existing operator approval covers the previously scoped builds, disposable integration and lab trials. The detailed private handoff records actual image identities, evidence, operational status, resource changes and retained volume. Existing operational data and services were preserved.

## Developer report implementation, 19 November 2026

Commit 0e6da8d4e3072457aad17b4d097e64fe879f31de adds copied-content sanitization to the primary PDF and imported-evidence supplement. Recognized Authorization/Cookie headers, password/access-token/session-token/API-key fields, URL user credentials and email addresses are redacted. Raw database evidence is preserved. The primary PDF now carries its scan/report ID and explicit review limitations. This is pattern-based redaction, with residual risk from other personal data and secrets in unsupported formats. A human review remains required before developer distribution. Application identity, operator attribution and durable testing-window fields remain incomplete in the main report model.

Changed implementation files are backend/reports/sanitization.py, backend/reports/generator.py, backend/reports/evidence.py, backend/reports/templates/report.html and backend/tests/test_report_sanitization.py. Documentation updates cover README.md and the three handoff documents. This work does not establish eight-module acceptance.

Latest automated evidence is **315 pytest passed, 0 failed, 6 skipped**, 32 passing subtests and 59 warnings. Five Node/browser tests passed, 0 failed, 0 skipped. Seven new tests check credential/email redaction, preservation of source records and extracted PDF identity and limitations. Native service tests remain skipped. Logs are D:/onus-publication-checks/developer-report-full.txt and developer-report-browser.txt.

| Module | Implementation | Offline functional evidence | Containment | Lab | Persistence/API | Dashboard | PDF | Blockers |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Headers | Guarded live handler enabled | Synthetic findings and error handling PASS | Guarded transport fixtures PASS, runtime PENDING | PENDING | Existing synthetic coverage, native PENDING | Existing status interface, full stack PENDING | Fixture PASS | Approved startup and live acceptance |
| SSL/TLS | Imported capture and trusted in-memory session | Positive parsing and certificate checks PASS | Wrong host and scope rejection PASS, live PENDING | PENDING | WASM and mocked API PASS, native PENDING | Imported supplement fixture PASS | Fixture PASS | Job-bound live collection, budgets and cancellation |
| Technology | Imported header analysis | Positive sanitized advertised-product findings PASS | Scope rejection PASS, live PENDING | PENDING | WASM and mocked API PASS, native PENDING | Imported supplement fixture PASS | Fixture PASS | Independently contained live transport |
| Recon | Registered, restricted | Execution refusal only | Independent live egress PENDING | PENDING | Positive results PENDING | Registration only | Positive results PENDING | DNS/subprocess connection control |
| OWASP | Registered, restricted | Execution refusal only | Independent live egress PENDING | PENDING | Positive results PENDING | Registration only | Positive results PENDING | Bounded active checks and authorization |
| Nuclei | Registered, restricted | Execution refusal only | Independent live egress PENDING | PENDING | Positive results PENDING | Registration only | Positive results PENDING | Reviewed template isolation and total budgets |
| FFUF | Registered, restricted | Execution refusal only | Independent live egress PENDING | PENDING | Positive results PENDING | Registration only | Positive results PENDING | Destination enforcement and termination |
| Web Scan | Registered, restricted | Execution refusal only | Independent live egress PENDING | PENDING | Positive results PENDING | Registration only | Positive results PENDING | Browser/tool egress and control-service isolation |

Docker inspection again found six running operational containers, PostgreSQL/Redis healthy, and ZAP exited 255. No operational recovery was attempted. Candidate images remain missing for API/worker, frontend and Mailpit. Static acceptance topology and fresh project/port checks passed. Startup preflight exited 1 pending those three images. Current physical free space is C: 11.29 GiB, D: 15.67 GiB. The 6?10 GiB build allowance remains an estimate, subject to the existing reserve and actual peak measurement. Runtime concurrency under Docker's four vCPUs and 7.706 GiB RAM remains untested.

The controlled guide contains the exact digest-qualified acquisition/build commands, startup sequence and volume-preserving rollback. Image acquisition/build approval must precede that work. Native fixture services and isolated startup require separate approval. The later Juice Shop Quick test requires exact target/mode/budget approval. No production site is included. Seven restricted collectors remain disabled pending independent containment.

The full eight-module objective is INCOMPLETE. Readiness for fellow developers' applications is PENDING module containment, authorized native acceptance, report metadata completion and review of residual redaction risks. Public/internal deployment release gates remain FAIL. No build, pull, operational migration, live scan or push occurred.

## Docker recovery assessment, 19 November 2026

The Docker Linux engine is verified available at this assessment. Docker Desktop 4.99.0 and engine 29.9.3 responded through desktop-linux and npipe:////./pipe/dockerDesktopLinuxEngine. The docker-desktop WSL2 distribution, WslService, Desktop UI and backend processes were running. A separate com.docker.service registration was absent. The responding engine demonstrates availability despite that absence.

Six operational containers were running, worker, frontend, backend, Juice Shop, PostgreSQL and Redis. PostgreSQL and Redis reported healthy. ZAP was exited with code 255, OOMKilled false, empty state error, and finish time 19 November 08:17:58 Perth. Current container starts were clustered around the Desktop startup. No recovery, container start/restart, image acquisition, build, migration or scan was performed by this session.

The Desktop launcher log records a backend exit at 18 November 18:35:24 Perth with status 0x40010004. The previous pipe disappearance is consistent with backend termination and subsequent Desktop/WSL startup. The exact initiating cause remains unverified. Inspected evidence does not establish disk exhaustion or a damaged virtual disk. The least disruptive action is to use the available engine for read-only checks and retain the diagnostic evidence. ZAP requires a separate operational assessment before any start. A future approved Desktop restart can interrupt every operational container and in-flight task, including PostgreSQL/Redis clients. WSL shutdown has broader distribution impact. Before either, capture active/reserved Celery work and scan status, backups and current resource identities in an approved window. Reinspect health, queue state and retained reports afterward. Neither reset nor VHDX deletion is proposed.

### Build and startup gates

| Control | Current result |
| --- | --- |
| Docker availability | PASS for read-only API queries. Six containers running, ZAP exited. |
| Physical disk | C: 11.30 GiB free, D: 15.67 GiB free at final preflight. Docker backing directory remains D:/DockerData/DockerDesktopWSL/disk/DockerDesktopWSL. |
| Virtual disk | 943.7 GiB available inside the Docker filesystem. This exceeds physical expansion capacity on D:. |
| Existing allocation | 7.88 GB images, 3.923 GB build cache, 281.2 MB volumes and 239.3 MB container layers. Nothing reclaimed. |
| Peak build estimate | 6?10 GiB additional planning allowance for sequential builds, extraction/cache, fixture storage and contingency. At the upper estimate D: would retain about 5.67 GiB. This subtraction does not establish compliance with the existing reserve. Capacity approval remains PENDING. |
| Apt snapshot | PASS read-only metadata checks for Debian trixie, trixie-updates and trixie-security at 20261117T000000Z. Dated sources committed. Update/security metadata valid until 23 November 2026. apt signature and freshness checks retained. A later build must recheck expiry. |
| Image references | Existing PostgreSQL, Redis and Juice Shop digest references passed local inspection. Missing API/worker, frontend and Mailpit. Python and Node bases need the documented acquisition. Migration uses the same candidate API image. |
| Static Compose | PASS isolated topology and resource limits. New project had no resource collision, empty registry and free loopback ports 23000/23025. |
| Startup preflight | Exit 1, PENDING APP_IMAGE, FRONT_IMAGE and absent MAIL_IMAGE. No fully passing startup/build claim. |
| Runtime resources | Eight candidate containers including migration, five internal networks and one fresh PG volume. Limits total 4096 MiB, 7 shared CPU quota units on four vCPUs, and 896 PIDs. Coexistence under load unverified. |
| Native acceptance | PENDING approval. PostgreSQL 16/concurrent import/restore, actual Mailpit browser login, queue recovery and runtime egress tests remain unexecuted. |

Commit 3898ff538ea80b999e0222ae776fe71a89c5854a adds backend/acceptance.sources, scripts/check_apt_snapshot.py and its three tests, and updates backend/Dockerfile. Acceptance mode replaces Debian sources after checking the base codename. It retains Debian keyring signature validation and rejects expired metadata. Metadata inspection itself checks suite/date/digest over HTTPS. Apt signature verification requires the approved build. The selected Python image must support HTTPS apt transport and the configured trixie keyring, which remain build acceptance checks.

Latest automated results are 308 pytest passed, 0 failed, 6 skipped, 32 passing subtests, 59 warnings; five Node/browser tests passed, 0 failed, 0 skipped. The six native service tests were skipped. Evidence is D:/onus-publication-checks/recovery-full-final.txt, recovery-browser-final.txt and apt-snapshot-current.json. Test-owned loopback fixtures ran with the offline guard. Existing imported findings, PDF, OTP, authorization and scoring tests remain covered. All eight scanners retain their previous execution policy, Headers alone has an enabled guarded live handler, TLS/Technology evidence imports are offline, and seven live collectors remain restricted.

The prior guide's exact pinned image pulls, archive-context API/frontend builds, setup_acceptance.ps1, preflight and project-specific startup commands remain the proposed sequence. First rerun python scripts/check_apt_snapshot.py. The build uses the current committed revision label. Native test_postgres.py execution needs separate approval because it creates its own temporary services and restore database. Approve disposable startup independently from the later Quick trial. Only after native checks, browser login and runtime isolation acceptance should an operator approve the exact Juice Shop hostname, Quick mode and traffic budget. No production target is included.

Rollback for a future candidate startup remains project-specific compose down after verifying recorded IDs and active task state. Preserve the new pgdata volume and evidence. An aborted build requires no operational stack rollback. It may leave candidate tags/cache whose deletion requires operator approval. No current runtime rollback is needed for these source changes.

Readiness is offline local testing PASS for the stated scope, disposable startup PENDING, internal/public deployment release gates FAIL. Approval is required for image acquisition/builds after reserve review, disposable startup/migration, native fixture services, mailbox writes/live testing, any operational recovery or credential change, deletion and publication. The only publishing destination remains the private RenzSarucam/ONUS repository, with no push authorized.

## Release candidate and isolation

1. Record the base commit, dirty source inventory, patch digest, tested image IDs, mount hashes, effective overlay order, volume IDs, published ports and available space in a restricted evidence directory. Separate private values from the review bundle.
2. Query scan counts grouped by status in a read-only database transaction. Ask each expected Celery worker for active, reserved and scheduled task counts. Count unacknowledged and waiting broker work, including delayed jobs. A missing worker response or inaccessible queue leaves the gate pending. Repeat immediately before cutover after suspending submissions and scheduling.
3. Back up operational data in an approved window. Preserve database roles securely and produce a custom-format database dump. Record hashes, restrict access, then restore to a distinct database with separate credentials. Compare migration revision, owners, scan and report counts, representative report hashes and login/report retrieval. Record restore duration and free space. Stop if any comparison fails.
4. Assemble the candidate in a separate directory. For the clean-history review branch, guarded transport and router changes are already in the tree. For the original private checkout, apply the matching patch to the isolated copy. Build API and worker from the same reviewed source. Check the API's image-baked transport and the worker's mounted or baked transport independently. Render the exact Compose file list, name a separate project, use fresh volumes and unused loopback ports, and inspect resolved mounts, networks and secrets for references to operational resources. Ensure only the worker can reach the lab target and only required services can reach the database and broker. Check disk capacity before image builds.
5. Start only the approved named services in the disposable project. Verify migration revision, PostgreSQL authentication, Redis anonymous denial and authenticated access, worker UID and limits, ZAP API denial, and absence of externally bound ports. Inject two synthetic operators via the approved sign-in flow. Check OTP delivery, session cookies, ownership isolation and report authorization end to end.
6. For credential rehearsal use a restricted administrative connection, a generated replacement and independently recoverable prior secret. Rotate the synthetic database role and update both application clients and backup tooling together. From fresh connections verify the new credential succeeds and the former credential fails. Reverse this procedure on the disposable role and repeat both checks. Apply to operational roles only after separate approval.
7. Run the checks below. Preserve sanitized outcomes, timings and test inputs. Stop on unexpected egress, foreign-owner access, a silent module omission or a success status after failure.

## Eight-module acceptance matrix

For offline cases, inject fixture results, intercept DNS and transport, and fail the test on unexpected subprocess creation. For an approved local job, capture module selection, state transitions and report coverage. The candidate checks scope on every dispatch. Its headers-only execution gate has no runtime override.

| Registered module | Offline input and assertion | Approved isolated lab expectation |
| --- | --- | --- |
| Headers | Mock normal, foreign-origin redirect, revoked approval and TLS failures. Verify only authorized sends and accurate outcomes. | Quick can execute headers against the exact configured fixture. Reconcile findings with a known static response. |
| TLS | Feed synthetic certificate metadata and a timeout to parser/status fixtures. | Quick selects TLS. Expect skipped with a reason and zero tool starts. |
| Tech fingerprint | Use canned product metadata and empty output. Check selected mode and visibility. | Quick selects fingerprinting. Expect skipped with a reason and zero tool starts. |
| Recon | Feed a synthetic inventory and partial result. Preserve incomplete coverage. | Absent from Quick. A worker fixture for an otherwise eligible Full job must skip before dispatch. |
| Web scan | Use an empty synthetic result and a failed result. Distinguish failure from zero findings. | Absent from Quick. Verify denial with the worker fixture and no ZAP access. |
| OWASP | Use a synthetic finding and skipped module envelope. Preserve status and provenance. | Absent from Quick. Verify denial before DNS or tool invocation. |
| Nuclei | Feed duplicate synthetic records and a failed result. Check deduplication and terminal status independently. | Absent from Quick. Verify denial before tool invocation. |
| Enumeration | Feed a missing-input error, cancellation and synthetic output. Preserve error and cancellation. | Absent from Quick. Verify denial before tool invocation. |

Check all eight registrations separately from execution. The five Full-only modules have no active lab acceptance step in this profile. Keep seven refusals in place until each module has independently reviewed containment and a separate acceptance decision.

## Acceptance and recovery decision

- Submit one authorized Quick job in the disposable stack. Confirm headers coverage and two visible skips, cancellation behavior, bounded timeout, progress polling, persisted findings, repeat-finalization idempotency, PDF retrieval and analysis provenance. Compare report scores to independently rated fixtures. Verify a second user cannot discover or retrieve the first user's work.
- Capture counts and report hashes before and after a disposable service recreation. Check worker health, queue recovery and report retrieval. Confirm storage and resource ceilings under representative benign load.
- A failed check stops promotion. For an approved operational rollback, suspend new submissions, drain or account for in-flight jobs, and reinstate captured image IDs, bind-mounted source revisions, overlay order and compatible secrets as one release. Keep existing volumes. Preserve the additive nullable migration unless a separate restore or downgrade is approved. Verify login, queue state, scan counts, representative PDFs and loopback bindings before reopening submissions.
- Production credential changes, database restoration and service interruption each require operator approval. Local acceptance and independent review precede a separate internal or public deployment decision.

## Offline authorization acceptance

The registry accepts an optional timezone-aware ISO 8601 `expires_at` and boolean `revoked` per target. Malformed values deny use. Removing an entry or setting `revoked` to true denies subsequent guarded sends. An in-flight request still has its configured timeout.

With the local QA image built and the PostgreSQL 16 Alpine and Redis 7 Alpine images already available, run `python scripts/test_postgres.py` from the repository. The runner uses fresh fixture credentials, tmpfs database storage, no host ports and an isolated network namespace. It migrates only its own disposable instance, starts a disposable authenticated Redis and non-root Celery worker, verifies all eight task registrations, tenant-isolated report access, session revocation, PDF persistence and challenge renewal under concurrent completion, then stops its containers. No scan tasks are submitted. The offline unit suite skips these database cases when the disposable fixture is absent.

## Isolated dashboard and lab profile

`compose.acceptance.yaml` is a standalone, unactivated definition. Start from the empty registry. Before a change window, choose an unused `ONUS_ACCEPTANCE_PROJECT`, confirm its project labels, networks and volume name do not exist, and check free space on both system and Docker drives. Bind the fixture dashboard and synthetic inbox only to the declared loopback ports. The included SMTP sink is for synthetic identities.

Supply `ONUS_ACCEPTANCE_EMAIL` and independent generated hexadecimal values for `ONUS_ACCEPTANCE_SIGNING_KEY`, `ONUS_ACCEPTANCE_ADMIN_PASSWORD`, `ONUS_ACCEPTANCE_DB_PASSWORD` and `ONUS_ACCEPTANCE_REDIS_PASSWORD` in a private environment. Set the six `ONUS_ACCEPTANCE_*_IMAGE` references to reviewed locally available immutable images. API, worker and migration must share the same candidate image built from the backend Dockerfile. The frontend image needs its build-time API origin set to `http://backend:8000`. Use PostgreSQL 16 Alpine, Redis 7 Alpine, Mailpit and the reviewed Juice Shop image for the four supporting references.

Render with `docker compose -f compose.acceptance.yaml --profile lab config --quiet`. The five internal networks separate dashboard, database, broker, mail and target traffic. Check the fresh project-scoped volume and the distinct bootstrap and application roles. The lab service has no published port. Obtain approval before activation or any scan. For the approved Quick trial only, supply a private override pointing the registry config to a single exact `juiceshop.test` Quick-only entry with credentialed work disabled. Verify mounted contents in both API and worker and the worker's effective egress before submitting anything.

The expected Quick trial is one headers result and two explicit skips. Recon, OWASP, Nuclei, FFUF and Web Scan are outside Quick selection. Stop on unexpected network access, foreign-owner visibility, contradictory module state or a changed target. Revoke the trial approval after acceptance. Preserve the test volume and evidence for review. Operational rollback still requires a separately approved maintenance decision.

The disposable integration runner now tests signup, verification, password login and logout against real PostgreSQL and Redis, with in-memory mail delivery. It restores a custom-format dump into a second database and compares the table inventory and every application row, including PDF bytes. It never reads an operational database.

## Offline capture analysis

From `backend`, run `python -m analysis.offline_capture --host fixture.example --registry PATH_TO_FIXTURE_REGISTRY` with a UTF-8 JSON capture on standard input. For this offline example only, use a separate registry containing a Quick approval for the exact synthetic hostname. Keep the Compose acceptance registry empty. The parser checks current scope before analysis and before returning output. It limits input to 16 KiB and processes one observation without opening sockets or invoking tools.

```json
{"host":"fixture.example","observed_at":"2025-05-15T12:00:00Z","tls":{"protocol":"TLSv1.3","not_before":"2025-05-01T00:00:00Z","not_after":"2025-06-01T00:00:00Z"},"headers":{"Server":"Caddy"}}
```

Either evidence section can be supplied independently. TLS findings describe the recorded protocol and validity interval at capture time. Header observations identify allowlisted advertised products. These are operator-supplied assertions. The SHA-256 identifies the input bytes; certificate chain trust, actual software installation, negotiated cipher coverage and capture provenance require independent evidence. Output is JSON suitable for offline aggregation. No job is enqueued or saved in PostgreSQL. The worker continues to deny both network collectors.

## Read-only preflight and approval boundary

Run `python scripts/check_acceptance.py` before proposing startup. With missing inputs it renders a preview, prints pending controls and exits nonzero. Set independent fixture secrets and select immutable, locally available image references only in the private environment. The checker validates rendered network membership, loopback ports, application privileges and resource ceilings, project-specific volume identity, an empty registry, local image presence for supplied references, existing Docker resources and loopback port availability. A successful render alone does not prove available Docker disk space, image provenance, egress containment or a successful build.

After image preparation and a successful preflight, the proposed service operation for separate approval is `docker compose -f compose.acceptance.yaml --profile lab up -d --no-build --pull never` with the fresh project name. This creates five internal networks, one new PostgreSQL volume and eight containers including the one-shot migration. Combined configured ceilings are 4096 MiB, 7 CPUs and 896 PIDs including migration. They are limits, not measured requirements. Database volume, logs, image layers and Docker Desktop overhead require additional capacity. The dashboard and synthetic inbox publish only on 127.0.0.1 at 23000 and 23025. Keep the deny-all registry for login and isolation checks. Changing to a Quick-only lab registry and submitting one job require separate approval. Preserve any resulting test data pending the owner's retention decision.

For TLS verification with independently generated evidence, run `python -m unittest tests.test_memory_tls -v` from `backend` with OpenSSL on PATH. The test generates a temporary fixture identity and feeds handshake records between two Python MemoryBIO endpoints. No listening port, DNS or live target is used. The analyzer reads the negotiated protocol and cipher, certificate fingerprint and validity window from the client session. A single negotiated session provides no evidence about other supported protocols or ciphers. These tests supplement the capture parser and do not enable a Celery collector.

| Module | Offline execution and evidence | Live collector gate |
| --- | --- | --- |
| SSL/TLS | Successful in-memory TLS handshake and certificate evidence analysis; untrusted or wrong-name peer and mismatched target denied | Collection transport, per-job cancellation, connection budget and lab persistence unverified |
| Technology Fingerprint | Successful allowlisted header interpretation; unrecognized values produce no finding; versions and sensitive headers omitted | No independently authorized live evidence source or isolated subprocess collector |
| Recon | Denial only | Per-destination DNS and connection containment for tool subprocesses missing |
| OWASP Top 10 | Denial only | No validated per-request origin, redirect, credential and cancellation boundary for active checks |
| Nuclei | Denial only | No template-specific egress restriction or verified total request budget |
| FFUF | Denial only | No verified destination pinning for every request or bounded child-process termination |
| Web Scan | Denial only | No verified isolation of ZAP, browser subrequests, crawler redirects and tool subprocesses from control services |
| Security Headers | Guarded handler and prior synthetic findings tests | Only enabled network collector; live local acceptance pending |

## Evidence supplements and acceptance commands

From a verified operator session, the report dashboard accepts one explicitly selected JSON capture up to 16 KiB. The scan must belong to the caller, carry authorization, and its exact domain must have both Quick permission and `"allow_evidence_import": true` in the server registry. Use only synthetic entries in fixtures. Leave the startup registry empty. The API accepts `PUT /api/scan/{scan_id}/evidence` with application/json. An identical byte stream returns the existing supplement. A different digest receives 409. Read the owner-scoped manifest with GET at the same path, or append `?pdf=true` for the supplement PDF. A missing section is skipped and yields partial import coverage. An invalid supplied section rejects the entire import. Live module states and scores are independent.

Install fixture dependencies in an isolated directory using the candidate Python test requirements and `npm ci --prefix scripts/fixtures`. The browser fixtures also need Edge and the frontend packages from its package-lock file. Put OpenSSL on PATH. Run `python scripts/test_acceptance_offline.py`. The runner exercises an in-process PostgreSQL WASM database, real PDF extraction, mocked Edge interactions, topology mutations and scoring. It does not create Docker resources or contact the lab. Native PostgreSQL 16/psycopg and full Next/Mailpit acceptance are separate gates.

### Prepare and build after capacity approval

Use a dedicated PowerShell process rooted in the clean publication checkout. Choose a fresh project, for example `onus-acceptance-evidence-r1`. Set ONUS_ACCEPTANCE_PROJECT and ONUS_ACCEPTANCE_EMAIL to the selected project and a fresh synthetic operator at fixture.example. Set the four ONUS_ACCEPTANCE_ variables ADMIN_PASSWORD, DB_PASSWORD, REDIS_PASSWORD and SIGNING_KEY to separately generated random values of 32 bytes each, hex encoded. Keep them in the private process environment through rollback. Record six immutable local image references in APP_IMAGE, FRONT_IMAGE, PG_IMAGE, REDIS_IMAGE, MAIL_IMAGE and LAB_IMAGE with the same ONUS_ACCEPTANCE_ prefix. Do not print rendered secrets. Verify the review origin of all six images.

Capture `docker info`, `docker system df`, host free space and Docker VM free space before building. Compare predicted peak layer/cache growth, synthetic DB/restore copies and rollback reserve to available host backing storage and the existing capacity threshold. Archive sizes and VM virtual free space alone cannot establish this. Supply reviewed digest-qualified base image refs in ONUS_PYTHON_BASE and ONUS_NODE_BASE. Resolve dependencies for the actual target Linux platform and record the apt snapshot, Python wheel hashes and npm lockfile before claiming byte-reproducibility. A host resolver failure blocks that claim. No builds have been authorized.

```powershell
$rev = git rev-parse HEAD
docker build --pull=false --build-arg "PYTHON_BASE=$env:ONUS_PYTHON_BASE" --label "org.opencontainers.image.revision=$rev" -t "onus-review-api:$rev" -f backend/Dockerfile .
if ($LASTEXITCODE) { throw 'API build failed' }
docker build --pull=false --build-arg "NODE_BASE=$env:ONUS_NODE_BASE" --build-arg NEXT_INTERNAL_API_URL=http://backend:8000 --label "org.opencontainers.image.revision=$rev" -t "onus-review-web:$rev" -f frontend/Dockerfile frontend
if ($LASTEXITCODE) { throw 'Frontend build failed' }
$env:ONUS_ACCEPTANCE_APP_IMAGE = docker image inspect "onus-review-api:$rev" --format '{{.Id}}'
$env:ONUS_ACCEPTANCE_FRONT_IMAGE = docker image inspect "onus-review-web:$rev" --format '{{.Id}}'
python scripts/check_acceptance.py
```

Build instructions require separate approval for image acquisition and build-time dependency downloads. An approved build uses cached verified base images. The build can still access package repositories. GPU and external scanner images are unnecessary for these checks.

### Proposed startup, verification and rollback

Recheck empty project, labeled resources and free ports immediately before approval. Record the startup resource IDs for teardown. The following commands apply only to that newly created project. Each group has a separate approval boundary.

```powershell
$project = $env:ONUS_ACCEPTANCE_PROJECT
if ($project -notmatch '^onus-acceptance-[a-z0-9][a-z0-9-]{0,42}$') { throw 'Invalid project' }
python scripts/check_acceptance.py
if ($LASTEXITCODE) { throw 'Preflight incomplete' }
docker compose --env-file NUL -p $project -f compose.acceptance.yaml --profile lab up -d --no-build --pull never
if ($LASTEXITCODE) { throw 'Inspect partial startup before proceeding' }
python scripts/verify_acceptance_runtime.py
if ($LASTEXITCODE) { throw 'Runtime topology mismatch' }
```

After separate approval to create synthetic account and mailbox state, run `node scripts/fixtures/browser-login.mjs --approved-disposable-login`. This requires the newly created project and checks port ownership first. It retrieves only a newly delivered message for the designated operator, checks cookie replay after logout and obtains a fresh session by signing in again. Every run requires a fresh account or disposable project. Sessions use fixed TTL. Redis-backed revocation, native ownership and idempotent import integration, queue transitions and restore still require service acceptance. The separate native fixture runner creates and stops its own no-port tmpfs services and needs its own approval:

```powershell
python scripts/test_postgres.py --app-image $env:ONUS_ACCEPTANCE_APP_IMAGE --postgres-image $env:ONUS_ACCEPTANCE_PG_IMAGE --redis-image $env:ONUS_ACCEPTANCE_REDIS_IMAGE
```

Review process-level control-service denial separately. The worker legitimately shares networks with the broker and DB. Network membership inspection cannot prove scanner egress denial on these networks. A Quick job targeting the exact local lab origin, cancellation, retry and recovery require a separately approved target, mode and traffic budget. No browser or fixture command above submits a scan.

For a failed startup, first list the recorded project and compare its container IDs, volume and networks with the startup inventory. Confirm no unexpected jobs before stopping a worker. If the identity matches, the proposed rollback is:

```powershell
docker compose --env-file NUL -p $project -f compose.acceptance.yaml --profile lab ps -a
docker compose --env-file NUL -p $project -f compose.acceptance.yaml --profile lab down
docker volume inspect "${project}_pgdata" --format '{{.Name}}'
```

This preserves the new volume for review. Obtain separate approval to delete that volume after verifying its original ID/name, project label, zero mounts and retained evidence. Preserve existing volumes, operational images and backups. Stop before any shared-stack change or publication.

## Acceptance prerequisite update, 19 November 2026

Use the committed setup script in a dedicated PowerShell session. It selects a unique project, independent process-local secrets, a synthetic operator and the inspected immutable infrastructure references. Keep this session through teardown. The last live Docker query failed because its Linux-engine pipe disappeared. Obtain operator direction on Docker availability before attempting resource creation. No engine restart is authorized by this procedure.

The staged archive directory is private local material, excluded from Git. It contains 475 verified files totaling 297,386,473 bytes. The Linux CPython 3.11 wheels total 59,896,157 bytes compressed and 181,781,254 bytes expanded. The unchanged npm lock installed 390 host packages offline. Host package installation and a Linux wheel dry-run passed. Linux npm native installation and the Dockerfiles still require an approved build. The new Python acceptance lock freezes versions and archive hashes for Linux amd64 Python 3.11.3 or later within 3.11. The default apt repositories still move. Byte-identical image rebuilds require an independently verified apt snapshot or captured package artifacts. Do not claim those builds passed.

The proposed image acquisitions are the pinned Python base, Node base and Mailpit references in scripts/setup_acceptance.ps1. The registry metadata measured 45,603,297, 48,356,157 and 15,106,405 compressed layer bytes respectively. These values exclude unpacked snapshots and BuildKit overhead. No image was pulled. PostgreSQL, Redis and Juice Shop were already locally available at the earlier inspection.

A planning allowance for sequential builds is 6–10 GiB additional physical space on D, consisting of 0.5–1 GiB bases/Mailpit and extraction, 1–2 GiB new candidate snapshots, 1–2 GiB intermediates/npm cache/temp, 0.5–1 GiB synthetic DB/log/restore allowance, 0.5–1 GiB transfer/snapshot overhead, and 2 GiB retained contingency. These are estimates with overlapping shared layers, rounded upward to the 6–10 GiB range. Existing operational images remain allocated in the measured baseline. Existing disk safety thresholds and any larger rollback reserve take precedence. Physical free space was about 15.66 GiB on D after fixture downloads. Approval still requires current host free space and the existing threshold to cover the upper estimate plus the operator's reserve. RAM coexistence at the 4 GiB aggregate candidate limit remains untested on the 7.706 GiB Docker VM.

After capacity and acquisition approval, from D:/ONUS-publication:

```powershell
. ./scripts/setup_acceptance.ps1
docker pull --platform linux/amd64 $env:ONUS_PYTHON_BASE
docker pull --platform linux/amd64 $env:ONUS_NODE_BASE
docker pull --platform linux/amd64 $env:ONUS_ACCEPTANCE_MAIL_IMAGE
$rev = git rev-parse HEAD
$archives = 'D:/onus-acceptance-archives-r2'
docker build --platform linux/amd64 --pull=false --build-context "dependency_archives=$archives" --build-arg REQUIRE_ACCEPTANCE_ARCHIVES=1 --build-arg "PYTHON_BASE=$env:ONUS_PYTHON_BASE" --label "org.opencontainers.image.revision=$rev" -t "onus-review-api:$rev" -f backend/Dockerfile .
if ($LASTEXITCODE) { throw 'API build failed' }
docker build --platform linux/amd64 --pull=false --build-context "dependency_archives=$archives" --build-arg REQUIRE_ACCEPTANCE_ARCHIVES=1 --build-arg "NODE_BASE=$env:ONUS_NODE_BASE" --build-arg NEXT_INTERNAL_API_URL=http://backend:8000 --label "org.opencontainers.image.revision=$rev" -t "onus-review-web:$rev" -f frontend/Dockerfile frontend
if ($LASTEXITCODE) { throw 'Frontend build failed' }
$env:ONUS_ACCEPTANCE_APP_IMAGE = docker image inspect "onus-review-api:$rev" --format '{{.Id}}'
$env:ONUS_ACCEPTANCE_FRONT_IMAGE = docker image inspect "onus-review-web:$rev" --format '{{.Id}}'
python scripts/check_acceptance.py
if ($LASTEXITCODE) { throw 'Preflight pending' }
```

The named archive context overrides the empty dependency_archives stage. Docker documents this behavior in https://docs.docker.com/reference/cli/docker/buildx/build/. Build one image at a time and record actual peak host space and memory. Verify all image labels, registry hashes and source commit before the separate startup decision. Base image or dependency download failure stops the sequence.

After separate startup approval and a fully passing current preflight:

```powershell
$project = $env:ONUS_ACCEPTANCE_PROJECT
docker compose --env-file NUL -p $project -f compose.acceptance.yaml --profile lab up -d --no-build --pull never
if ($LASTEXITCODE) { throw 'Inspect partial startup' }
python scripts/verify_acceptance_runtime.py
```

This creates eight containers including migration, five internal networks and one new project volume. Configured ceilings total 4096 MiB, 7 CPU quota units sharing four vCPUs, and 896 PIDs. Only ports 23000 and 23025 on loopback are published. Before rollback compare exact recorded project resource IDs, scan/task state and volume identity. The proposed stop preserves the candidate volume:

```powershell
docker compose --env-file NUL -p $project -f compose.acceptance.yaml --profile lab ps -a
docker compose --env-file NUL -p $project -f compose.acceptance.yaml --profile lab down
docker volume inspect "${project}_pgdata"
```

Any volume deletion, operational migration, credential rotation, lab scan or push requires its own approval. The native PostgreSQL integration runner and concurrent import test remain pending approval to create their disposable services. The expanded offline runner is python scripts/test_backend_offline.py with a host-installed requirements-dev environment and WeasyPrint native dependencies. It permits ephemeral test-owned loopback listeners and denies other Python TCP destinations.
