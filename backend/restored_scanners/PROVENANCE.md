# Original source provenance and compatibility changes

This package restores the pure scanner functions from maverickaayush/ONUS,
revision 4fd65e68d7e346c13ad46d27548b500af937c046, downloaded in upstream.zip.
The upstream MIT license is LICENSE.upstream. upstream-sha256.json records
SHA-256 of the original source bytes before adaptation, including the root
zap-scripts/vapt_form_auth.js. The original task files map one-to-one to this
package; verifier.py comes from backend/analysis/verifier.py.

Compatibility changes:
* Anonymous OWASP test families overlap at most two at a time with separate
  cookie/header snapshots and copied confirmed-origin context. Authenticated
  checks keep their original shared-session order. Payloads, URL coverage and
  retries remain unchanged. Cooperative request cancellation and daemon worker
  teardown preserve timely supervised soft-timeout results, including finished
  families from the current URL.
* Remove Celery app imports and decorated dispatcher functions. Keep the
  original pure scanner logic, payloads, finding classes, parsers and tools.
* Reuse current tasks.base_task normalization, result schema, tool version
  formatting and timeout scaling through compat.py. No DB calls are made.
* Resolve the target exclusively from the caller's signed transport scope,
  preserving HTTP, custom port, path and query. Headers no longer guesses a
  scheme. FFUF paths extend the signed base path before its query. TLS tools
  and Python sockets use the confirmed HTTPS port; HTTP is not applicable.
* Package-only Session preserves auth/cookies, disables environment proxies,
  retains numeric destination pools and scope checks, rejects off-origin
  redirects before sending, and permits deliberate invalid-TLS inspection.
  Explicit REQUESTS_CA_BUNDLE/SSL_CERT_FILE configures verification without
  enabling environment proxies. Every response (including redirect bodies)
  has a streaming decoded-body cap of 4 MiB; overflows are execution errors.
  Full original payload paths may contain traversal encodings; origin checks
  still go through the shared authorization gate. Default net_guard unchanged.
* Copy contextvars into upstream thread workers so calibration and ZAP helper
  threads retain scope and telemetry. Temporary output files use the worker's
  per-job temp directory rather than hardcoded /tmp shared paths.
* process.py spools tool stdout/stderr to temporary files and reads at most
  16 MiB per stream. The supervisor applies a file-size resource limit, kills
  the inherited process group on cancellation, and owns whole-job deadlines.
  Tool timeouts, nonzero exits, missing binaries/assets and caught/logged parser
  errors are surfaced in execution_coverage and cannot become clean success.
* Preserve flushed Nuclei JSONL findings after a timeout (upstream discarded
  them before reaching its parser). Keep six original categories under the
  accepted template root (including helper payloads), disable updates and
  out-of-band interaction. Omit raw responses and embedded template bodies
  from streamed output without dropping finding metadata.
* ZAP always uses a local per-job daemon and ephemeral loopback port. Shared
  sidecar sessions are not touched; the supervised group owns cancellation.
  Each daemon has a unique configuration directory, and process coverage
  distinguishes a ready daemon stopped deliberately from startup failure.
  Startup/add-on/scanner-rule automatic updates are disabled to retain pinned
  assets. Naabu explicitly uses its valid CONNECT scan mode (-scan-type c)
  in the unprivileged worker, retaining original top-1000-port breadth and
  removing the upstream invalid Nmap-style -sT fallback.
  Literal-IP recon runs Nmap, native HTTPX on the exact confirmed URL, and
  Naabu. Domain discovery/WHOIS/DNS are explicitly not applicable rather than
  treated as failed domain operations. HTTPX exact-URL inputs disable protocol
  fallback and TLS-SAN expansion, and never enable redirect following.
  Authentication script is copied unchanged from the pinned archive.
* Match actual retained CLIs: Nuclei uses `-no-interactsh`, testssl.sh uses
  `--connect-timeout`, and Katana uses JSONL with nested request/response parsing.
  Katana must retain response bodies internally: native loopback probes showed
  `-omit-body` suppresses JS-only endpoint discovery in this version. Raw output
  remains omitted; the supervisor still bounds files and result output.
  Nikto HTTPS requires Bookworm Perl SSL packages, hash-pinned in the image;
  inventory checks their imports as well as the Nikto version command.
* Auth helper references route to this package. Failed OWASP authentication
  yields partial coverage and does not run authenticated IDOR unauthenticated.
  JSON login retains response cookies on the same session as the bearer token.
* Verifier HTTP uses the same pinned sessions. Playwright is loaded lazily;
  HTTP requests are fulfilled through guarded transport, service workers and
  websocket network requests are blocked. Missing browser capability demotes
  verification with an explicit note, without disabling HTTP verifiers.

No claim of runtime parity follows from source tests alone. Tool-enabled
controlled-target acceptance, authenticated fixtures, browser verification,
resource bounds, cancellation and report persistence remain integration gates.
