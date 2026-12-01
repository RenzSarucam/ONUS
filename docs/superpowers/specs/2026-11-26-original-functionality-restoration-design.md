# Restore original ONUS functionality

The owner approved restoration of original open-source scanner functionality;
retain the current visual design, login/accounts, data and historical reports.
The upstream authority is the downloaded archive of maverickaayush/ONUS revision
`4fd65e68d7e346c13ad46d27548b500af937c046`, not the narrower replacement collectors.

## Chosen implementation

Restore the original self-hosted tool-enabled execution path as the `original`
scanner execution profile. Keep bounded execution available for historical jobs
and existing deployments. New owner-local submissions select the configured
profile, durably bind it to authorization, and dispatch original pure scanner
functions in a supervised child process. This avoids replacing accounts/API/UI
with an unrelated stock installation or extending each one-off bounded check.

Vendor original scanner pure functions into `backend/restored_scanners/` with
provenance and minimal documented compatibility adapters. Restore recon tools,
ZAP active scanning/Katana/Nikto, testssl/sslscan, headers, OWASP crawl/tests,
WhatWeb/WAFW00F, curated Nuclei categories and original FFUF wordlists. Restore
target authentication and passive evidence verification. Retain accurate genuine
timeout/partial/not-applicable statuses; labels never substitute for execution.

## Contracts

- Profile setting: `SCANNER_EXECUTION_PROFILE`, `bounded` by default or `original`.
  Original execution is owner-local/operator-confirmed, using a tool-enabled
  worker whose accepted inventory is recorded in `ONUS_ORIGINAL_RUNTIME_MANIFEST`.
- Persist `Scan.execution_profile`; legacy NULL means bounded. Include original
  profile in the signed confirmation digest. Old confirmations must not silently
  acquire broader tool behavior after changing a deployment setting.
- Dispatch calls `tasks.restored_runtime.collect(module, scan_id, domain, mode,
  auth, quick=...)`. Availability calls `tasks.restored_runtime.available(module)`.
- Pure package entrypoint: `restored_scanners.execute(module, scan_id, domain,
  auth=None, quick=False)` within a transport scope carrying the exact confirmed
  target. The runner receives JSON and returns one module-result JSON envelope.
- Parent supervisor rechecks durable authorization and scan cancellation while
  the child runs; termination kills its process group and preserves only valid
  results. Child receives no operational DB/broker/session credentials. Tool
  subprocesses have finite output, memory, process and execution budgets.
- Restored HTTP session support pins destinations, preserves cookies/auth for
  the confirmed origin, and refuses credential-bearing off-origin redirects.
  Full tests may vary same-origin paths/query as original tools require; Quick
  retains its passive module selection. Exact scheme/port/base path are retained.
- Image assets and parser/runtime capability evidence are verified independently
  of API module selection. Missing templates, wordlists or optional tools cannot
  be accepted as successful full functionality.
- Preserve existing report scoring/redaction fixes, original finding classes,
  tool versions, execution coverage, retry/cancel decisions and PDF persistence.

## Acceptance

Source regression tests plus actual original tool execution against controlled
HTTP/HTTPS fixtures, authenticated target fixtures, cancellation, migrations and
data preservation, then real dashboard/API/PDF verification on candidate images.
Back up the existing database and verify no active scan before local cutover.
No automatic rescan of the owner's paused target and no public publication.

Work is performed in the owner's current working tree: earlier uncommitted work
is part of this continuation and is retained. No reset/clean/history rewrite.
