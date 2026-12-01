# Full VAPT execution design

## Intent

Quick Assessment runs Headers, verified TLS where the target uses HTTPS, and Technology Fingerprint derived from Headers. Full VAPT selects all eight registered modules and reports each actual outcome. Selection never implies execution or complete coverage.

## Target scope

Both modes accept an operator-confirmed public domain or URL and intentional RFC1918 IP targets with an explicit scheme, port and path. Reachability, TLS trust and a running service are prerequisites for successful observations; localhost, metadata, link-local and reserved destinations remain refused.

The operator confirms a normalized scheme, host, port and path. Full mode must separately display and bind authorization for active requests across the confirmed host and port, including paths outside the submitted URL path. Redirects to another origin are refused. Changes to scope require a new confirmation and signed scan record. Quick remains limited to the confirmed URL.

## Collectors

- Headers uses the existing pinned guarded request.
- Technology Fingerprint derives only from the authorized Headers observation; it sends no extra request. Its pure parser must accept confirmed IP targets without substituting the managed registry approval check.
- TLS performs one verified handshake only for HTTPS targets on the approved port. HTTP targets record TLS as not applicable, never as a successful TLS assessment.
- Recon and OWASP use bounded guarded requests on the approved origin, retain their documented partial coverage, and refuse redirects outside scope.
- Nuclei, Directory Enumeration and Web Scan require accepted isolated runtimes with per-request leases. The broker revalidates the signed scan, exact origin, request budget and cancellation on every permit. No worker subprocess or unrestricted network fallback is allowed.

## Verification

Use synthetic HTTP/TLS fixtures, DNS rebinding and redirect tests, explicit-port and nested-path tests, worker authorization tests, disposable database and tool-runtime tests, and frontend/browser tests. A Full scan is not called complete when any selected module is skipped or partial. No live external target is scanned automatically.

## Approaches considered

Removing the backend gate is small but lets tools leave the confirmed target and does not provide missing runtimes. Reusing managed authorization fails because operator-confirmed scans intentionally do not have managed application approvals. Scoped collectors and accepted runtime leases preserve the local workflow and are the chosen design.
