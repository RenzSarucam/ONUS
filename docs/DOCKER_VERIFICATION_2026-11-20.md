# Docker verification - 20 November 2026

Source baseline: `982294a5032f95878dfdddbad08cc7002756c813` on `main`, plus the uncommitted runtime/test fixes described below. No commit, push or operational deployment was performed in this verification.

## Actual results

- Docker Linux engine 29.9.3 / linux-amd64 was available. All test resources were fresh and separately owned.
- Final Linux QA image: **613 passed, 20 skipped, 32 passing subtests**, exit 0. The skips are eight native database tests and twelve host Compose configuration tests, not failures counted as passes.
- Final separate native test run: **8 passed**, exit 0; real PostgreSQL migrations through `ab19f0c2d671`, Redis/Celery and report persistence; backup/restore compared **9 tables and 3 stored reports**.
- Host topology checks: **5 passed**. The final host safe suite also covers Compose rendering; its result is recorded in the remediation status.
- Actual frontend Dockerfile build passed; hardened network-none/nonroot/read-only container served homepage/CSS with 200, returned local JSON 404 for ten internal-route GET/POST requests, and passed its healthcheck.
- Contained scanner harness completed **exit 0 without debug instrumentation** using the real broker `run_one_tool`, proxy, guarded target transport, Unix relay, fixed invocations and production output parsers.

| Binary | Actual execution | Corroborated requests | Supported findings |
|---|---|---:|---:|
| nuclei | success | 1 | 1 |
| ffuf | success | 7 | 1 |
| nikto | success | 6 | 0 |
| katana | success | 2 | 1 |
| zap | success | 4 | 2 |

Nikto produced a valid bounded report with zero supported findings after its request budget was exhausted; this is not evidence of target safety. Web Scan remains a partial coverage profile.

## Isolation proof

- Effective tool inspection verified network-none, UID 1000, read-only root, a single read-only Unix volume, dropped capabilities, no-new-privileges and finite CPU/memory/PID/tmpfs limits.
- Kernel probe saw only loopback. Eleven direct TCP probes to Internet, metadata, host/control/target/database/broker names and numeric fixture addresses all failed. This describes selected probes, not an exhaustive adversarial audit.
- Six unapproved path/host/method/CONNECT cases returned 403 without target forwarding. Four permitted requests succeeded; the following six were refused by the local budget.
- Oversized/nonregular report reads were denied; runner timeout killed the owned process group and excessive output was refused. Observation files did not retain the synthetic secret cookie.
- Label-checked cleanup verified no test fixture containers/networks or per-request containers/volumes remained. Existing six operational container IDs, image IDs, running state and start times matched the saved baseline.

## Runtime fixes demonstrated by failures

- Verify/extract original SHA256-pinned scanner archives inside Linux rather than trusting mutable extracted Windows files; reject empty Nikto entrypoint/config at image build.
- Install Nikto XML::Writer and select its actual packaged default config; disable update checking. Accommodate its exact loopback Host header without allowing arbitrary host/port values or changing the fixed upstream.
- Install an isolated eight-package hash-pinned ZAP Python client closure, verified at build time. Additional client advisory check reported zero current PyPI advisories.
- Keep the mandatory/passive-baseline packaged ZAP add-ons. Bound ZAP workspace files at 16 MiB within its existing 256 MiB tmpfs so required libraries can load; accepted reports still have a 1 MiB read limit. Use the real `/zap/wrk/zap.json` report path.
- Normalize the exact ZAP origin-only root URL to `/` before strict path/observation matching. Authority/query/path restrictions otherwise remain strict.
- Normalize PDF assertion whitespace across Linux/Windows font wrapping. Explicitly separate host-only Docker Compose tests from the Docker-free QA image.

## Exact tested image IDs

- proxy: `onus-remediation-runtime:20261120-r2` / `sha256:dced1904a13d3e0ab351845ee2e07cdbac3c1ced654099f1013b778c15769a5c`
- tools: `onus-remediation-tools:20261120-r7` / `sha256:e1eab3dd07f5e92ba815251d0ceed93063f2ac0cc229008ff30c2e90c84ff45d`
- zap: `onus-remediation-zap:20261120-r6` / `sha256:024c4c8ced9c5908bc30d61f16f57b8bc009ac7cc2c102404e71a34b9265d69b`
- qa: `onus-remediation-qa:20261120-verified` / `sha256:fb8cfa2de8cc0f9358f60360b5242c809cc36d532ac7ba3d4096435f47e729f0`
- frontend: `onus-remediation-frontend:20261120` / `sha256:1c68f0f4a34e476904df1f5a39020cd51a34659f715bc4023777528613abb830`

## Evidence and limits

Local evidence: `D:/onus-scanner-runtime-verified-20261120/summary.json` (SHA256 `247639742b8e48c934f4ef6d47c6921ef00ceb99074439d12d7349d2c6e0ee41`), its output/observation/inspection files, `D:/onus-scanner-runtime-verified-20261120.log`, `D:/onus-linux-verified-20261120.log`, `D:/onus-native-verified-20261120.log`, and `D:/onus-frontend-image-*-20261120.*`. Reproducible scanner harness: `scripts/test_contained_runtime.py`.

The scanner fixture capability API is deliberately synthetic; it does not prove the real authorization endpoint, host broker lease lifecycle and all eight modules together. Native authorization tests and tool runtime tests are separate evidence. Full authenticated browser/API-to-queue-to-broker-to-report acceptance, revocation/cancellation races with actual tools, current-image OS/SBOM review and full release acceptance remain outstanding. No runtime manifest was accepted or activated. No production or third-party target was scanned.
