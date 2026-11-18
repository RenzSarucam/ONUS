# Controlled local acceptance

A reviewer can exercise this plan on disposable synthetic data. Live acceptance is pending. Obtain operator approval before starting or recreating services, applying mounted changes, changing credentials or running a lab job.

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
