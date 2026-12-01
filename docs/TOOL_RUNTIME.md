# Contained tool runtime

## Local status, 25 November 2026

The bounded operator-confirmed Full profile is now active in the owner's local
installation. All eight module capabilities are available; actual HTTPS
browser-to-PDF acceptance and data-preserving cutover are recorded in
[Full runtime continuation](FULL_RUNTIME_2026-11-25.md). Web Scan and OWASP
retain partial coverage. That record also discloses an earlier unproven Nikto
refusal; comprehensive/production acceptance remains outstanding.

The current local parsers support dynamic login bodies for matching header/path
observations, while retaining strict FFUF fingerprints and refusing conflicting
security evidence. New report summaries distinguish execution failures from
limited coverage and HTTP-only TLS non-applicability. See the dynamic-response
repair in the current runtime record for exact-image verification.

## Candidate evidence, 24 November 2026 (historical)

The source now binds operator-confirmed Full VAPT tool leases to the original
signed URL and gives the per-job proxy its exact scheme, host and port. The
three contained collectors remain limited to their documented fixed checks.
This integration was not activated or accepted at that point. Docker runtime verification resumed
on 20 November after the engine became available. See `DOCKER_VERIFICATION_2026-11-20.md`
for actual image, native and contained fixture results. No production or external
target was scanned. Runtime smoke evidence alone does not authorize activation.

On 24 November, current-source images at commit `6aa29cf` passed the disposable
fixture harness: Nuclei (1 request), FFUF (7), Nikto (6), Katana (2), and ZAP
(4) all executed successfully. A separate Nuclei request reached the
operator-confirmed `http://juiceshop.test:8088/App/` origin through the proxy,
with one corroborated response and finding. The kernel probe and label-checked
cleanup passed. API, scanner and ZAP image IDs were
`sha256:1296a4839f3d028844dc840f197784ac04578f96d4fc57696f8b94a5e92dbdc8`,
`sha256:f3f6e268db44b431937c5f26f509df4e34577818080104ab7dc7bdc965f8e957`,
and `sha256:516bd2a160e1e6a71194d6ca6dc587ec46d179c5e6eac3c099f17c6a28db0a4f`.
The latest local synthetic evidence is in
`D:/ONUS-publication/.tmp/runtime-evidence-port-6aa29cf/summary.json`
(SHA256 `f57eecc92f1aa10b0834693ad37395ddd6c54fe06b7a11009fc9ac18cc36377f`).
Its permission API is synthetic; signed database leases, real cancellation
races, and browser-to-report operation still need disposable acceptance. The
live worker has neither contained-tool flags nor a runtime manifest.

## Implemented boundary

Celery enqueues an original-owner/approval/claim-bound database lease, then polls
for its result. A separate trusted host script uses local Docker CLI access to
claim it. Neither worker nor scanner receives a Docker socket. An accepted runtime
record binds the exact tool image(s) and acceptance-evidence digest to that lease;
changing/removing the manifest or revoking target/operator approval or changing
the original confirmed URL stops permits
and result release. One worker timeout abandons its request so it cannot start late.

Each tool container runs with `network=none`, UID 1000, read-only root, no Linux
capabilities, no-new-privileges, CPU/memory/PID bounds and bounded tmpfs. Its only
volume is a read-only per-job Unix socket directory. A loopback relay inside that
network namespace forwards HTTP bytes to a trusted per-job Unix proxy. The tool
has no route to a target, host, metadata service, API, PostgreSQL or Redis.

Only the trusted proxy joins the selected project's dashboard and lab/outbound
networks. It sends fixed GET paths to the exact original confirmed origin, including
an explicit non-default port, through the guarded
pinned-address/TLS transport. Client Host, credentials and arbitrary destinations
are never forwarded. Redirects, query strings and unapproved paths are refused.
Request parsing and response reads are deadline bounded; bodies are capped at
256 KiB. The collector homepage maps to the exact confirmed page and query;
fixed non-homepage paths remain origin-relative. API capability checks spend one request atomically and recheck current
scope during transport. No captured cookie/credential headers or bodies are
written into trusted observation files; only permitted metadata/digests remain.

Nuclei has four requests, FFUF eight (one baseline plus six fixed candidates,
with unused headroom), and Web Scan twenty per attempt across three tools, with at
most six per individual Web Scan proxy. The persistent shared tool cap is fifty.
Retries do not reset it. Per-module and whole-process time limits also apply.

The host broker caps combined Docker stdout/stderr while streaming, not after
unbounded capture. Runner report reads are bounded regular-file reads; scanner
descendants are killed after completion. Containers and volumes are preregistered
by generated names and removed only after matching their request label. No prune,
operational container removal, service restart or database cleanup is used.

## Actual supported checks

- Nuclei: one repository-owned CSP-absence template, corroborated by a complete
  successful proxy observation. This is not a general CVE template catalogue.
  The 26 November source candidate adds a fixed `/.git/HEAD` check. It requires
  a complete HTTP 200 response of at most 1024 bytes independently recognized
  by the trusted proxy, and retains only a boolean and fingerprint. Supported
  HEAD forms are simple ASCII branch references (letters, digits, `_`, `-`,
  `/`) and lowercase 40/64-character detached object IDs. Other valid Git ref
  forms are outside this bounded grammar. Conflicting repeated bodies are
  refused. No Git objects, credentials or repository reconstruction are tested.
  The four-request/60-second lease is unchanged. Separate candidate images
  passed authenticated synthetic HTTPS/browser-to-PDF acceptance on 26 November;
  see [current status](CURRENT_STATUS.md). They are **not activated in the
  owner's installation**; its earlier accepted images remain CSP-only.
- FFUF: six fixed candidate paths, compared with a separately recorded baseline.
  Distinct responses are informational observations, not proof of a vulnerability.
- Web Scan: fixed ZAP baseline, Nikto and Katana commands. Current parsers support
  corroborated CSP absence and informational requested paths. Other claims,
  arbitrary tool prose/CVSS/CVEs and discovered external links are not findings.
  The module remains partial because comprehensive web coverage is not established.

Those limited profiles must be disclosed even after positive execution. API,
dashboard and PDF preserve subtool states, actual charged requests and selected
immutable image provenance. An unsuccessful or revoked result supplies no findings.

## Preparation completed

`backend/tool_runtime/assets.json` pins Nuclei 3.11.1, FFUF 2.3.0, Katana 1.8.0
and Nikto 2.6.1 archives to HTTPS publisher sources and exact SHA256s.
`scripts/stage_scanner_tools.py` verified/staged all four on this machine under
`D:/onus-remediation-scanner-staged`, outside Git. This establishes archive
integrity and extraction only, not installed or successful scanner execution.

The tool build consumes the raw hash-named archive cache, not mutable extracted
Windows files. It verifies and extracts archives again inside Linux and rejects an
empty Nikto entrypoint. The ZAP build uses `requirements-zap.lock` for an isolated
hash-pinned Python client closure and selects only packaged baseline add-ons.
`stage_acceptance_dependencies.py` stages those client wheels too. The ZAP process
has a 16 MiB per-file workspace limit for library extraction within its existing
256 MiB tmpfs; accepted report reads remain capped at 1 MiB.

The tool image uses `backend/tool_runtime/Dockerfile`; a separate ZAP image uses
`Dockerfile.zap`. Both require explicit reviewed base image inputs. Build the
current application image first and label its dirty source snapshot accurately;
do not label uncommitted source as an exact clean HEAD build. A bare `sha256:...`
is not a valid Dockerfile FROM reference in this builder; use a reviewed local
tag (verify its resolved ID before/after), or a full repository@sha256 reference.

Preparation commands (choose reviewed local tags and record their resolved image IDs):

```powershell
python scripts/stage_scanner_tools.py D:/onus-tool-staging
docker build --build-context scanner_archives=D:/onus-tool-staging-archives --build-arg ONUS_APP_IMAGE=<reviewed-local-app-tag> -f backend/tool_runtime/Dockerfile -t onus-contained-tools:review .
docker build --build-context dependency_archives=D:/onus-dependency-archives --build-arg ONUS_APP_IMAGE=<reviewed-local-app-tag> --build-arg ONUS_ZAP_IMAGE=<reviewed-zap-reference-by-digest> -f backend/tool_runtime/Dockerfile.zap -t onus-contained-zap:review .
```

## Configuration after acceptance

Worker/API flags are `ONUS_CONTAINED_TOOLS=nuclei,enumeration,webscan` and
`ONUS_TOOL_RUNTIME_MANIFEST=/protected/tool-runtime.json`. Keep them absent until
the evidence below exists. The protected manifest has this shape:

```json
{
  "profile": "network-none-unix-v1",
  "tools": {
    "nuclei": {"image": "sha256:<64 hex image ID>", "accepted": false, "acceptance_sha256": "<64 hex evidence digest>"},
    "enumeration": {"image": "sha256:<64 hex image ID>", "accepted": false, "acceptance_sha256": "<64 hex evidence digest>"},
    "webscan": {"image": "sha256:<64 hex tools image ID>", "zap_image": "sha256:<64 hex ZAP image ID>", "accepted": false, "acceptance_sha256": "<64 hex evidence digest>"}
  }
}
```

The explicit trusted host entrypoint is `python scripts/run_contained_tools.py
--config <protected-config.json>`. Configuration names the exact local worker
container ID, project, proxy image ID, host registry path, and project dashboard
plus lab/outbound network. No credentials belong in this file:

```json
{
  "project": "onus-acceptance-<isolated-id>",
  "worker": "<exact local worker container ID>",
  "proxy_image": "sha256:<64 hex current runtime image ID>",
  "registry_file": "D:/private/approved-targets.json",
  "dashboard_network": "onus-acceptance-<isolated-id>_dashboard",
  "target_network": "onus-acceptance-<isolated-id>_lab"
}
```

The broker verifies project labels and local Docker context before reading jobs.
Tool tokens travel only through private stdin/control requests; they are not
printed or mounted into scanner containers. Public HTTPS profiles additionally
require `ONUS_APPROVED_HTTP=1` and a reviewed project's `_outbound` network; private
lab permission does not authorize other internal addresses.

## Required before activation

1. Build reviewed immutable current-source proxy/tool/ZAP images; inspect actual
   source hashes, versions, licenses, OS/dependency advisories and effective limits.
2. Prove tool processes cannot connect directly to host, metadata, API, database,
   broker, target or any off-scope destination, including direct socket misuse.
3. Run actual binaries against an explicitly approved disposable fixture. Verify
   outputs, required dependencies/flags, Unix permissions, image mounts and Docker
   behavior on the actual Linux engine. Offline parsed fixtures are not this proof.
4. Verify current native approval/claim/operator/registry revocation, deadlines,
   cancellation, request/output limits, cleanup during create/attach failures,
   retries and shared budget exhaustion under concurrent PostgreSQL sessions.
5. Verify stored findings, per-tool coverage, authenticated API/browser/PDF and
   backup/restore on the current images. Only then record the evidence hash and
   accept that exact runtime. Do not infer readiness from the broker source alone.
