# Operator-confirmed scanning verification

**25 November continuation:** the bounded Full runtime is now activated locally,
with all eight capabilities available. See [the current verification and limits](FULL_RUNTIME_2026-11-25.md).
The 24 November snapshot below preserves the earlier authorization-only cutover.

Verified on 2026-11-24 (Australia/Perth) against the owner's existing local ONUS project `onus-acceptance-current-1ae7e67`.

## Result

The local installation uses `operator_confirmation`. A signed-in verified operator selects Quick or Full, enters the exact target URL, and confirms authorization. No developer-approval dropdown, application registration, or ownership challenge is required in this mode. Each submission creates a new signed confirmation bound to its scan UUID, operator, canonical target, mode modules, policy, and timestamp. Workers revalidate the original confirmation. Changed deployment requirements reject stale form submissions and require fresh confirmation.

The local dashboard is `http://127.0.0.1:23000`. Its existing LAN ingress was retained. Frontend, backend, and worker passed container health checks; the dashboard and `/api/health/ready` returned HTTP 200. Both API and worker advertise the same policy, and all 12 affected backend source-file SHA-256 values match the checkout. The frontend running build ID matches the verified production build.

## Verification performed

| Check | Result |
| --- | --- |
| `python scripts/test_backend_offline.py` | 675 passed, 9 service-dependent skips, 32 subtests passed |
| `node --test frontend/tests/*.test.mjs` | 24 passed |
| `npm.cmd --prefix frontend run typecheck` | Passed |
| `NEXT_INTERNAL_API_URL=http://backend:8000` followed by `npm.cmd --prefix frontend run build -- --webpack` | Production build passed with Next.js 16.4.6 |
| `python scripts/test_compose_configs.py` | All three public Compose templates validated using synthetic inputs |
| `python scripts/verify_operator_migration.py --app-image onus-operator-api:20261124` | Native PostgreSQL upgrade preserved synthetic accounts, scans, PDF bytes, and managed approvals; legacy fields stayed NULL; new signed confirmation revalidated after persistence |
| Corrected frontend image with `--network none` | Actual production runtime returned HTTP 200 |
| Post-deploy source, policy, capability, and data verification | Passed |
| Unchecked synthetic submission to live API | HTTP 403, no job created |
| Checked synthetic submission without a live session | HTTP 401, no job created |

Backend tests used the pre-existing host dependency directory and local WeasyPrint/OpenSSL tools. Test secrets were synthetic. The offline runner prevented external DNS and connections while permitting test-owned ephemeral loopback listeners. Browser tests exercised the actual form and API client against synthetic authenticated fixtures. Dependency deprecation warnings remain; test results above count actual passes and skips.

The regression cases include verified versus unverified or missing operators, checked versus unchecked consent, Quick versus Full, distinct confirmations, managed expiry and revocation, queued policy changes, modified consent fields, scan-ID rebinding, explicit ports, forbidden address families, mixed forbidden DNS answers, public-hostname rebinding into LAN space, path and origin redirects, cancellation, request-budget lifecycle, and stale/incomplete capability responses.

## Deployment and preservation

The additive migration is `bc284e910a72`, based on `ab19f0c2d671`. It adds five nullable scan fields without rewriting existing jobs. Legacy scans retain their original semantics; new managed scans retain managed approval checks.

The original PostgreSQL custom-format backup is retained at `scratchpad/operator-deploy/pre-operator-confirmation.dump`, restricted by Windows ACL to the current account. Its archive inventory was checked with `pg_restore --list`. The private deployment override is `D:/ONUS-current-local/operator-confirmation.override.json`. It selects the rebuilt API/worker and frontend images and the explicit local policy while retaining existing infrastructure, ports, credentials, and volumes. Historical table counts and content fingerprints before and after deployment are identical, including accounts, scans, PDFs and approvals.

Runtime images were rebuilt from the existing local images after confirming the backend dependency lock fingerprint and frontend Next.js version. No package acquisition was needed. The first frontend runtime failed because its previous standalone image omitted Webpack runtime files; health verification triggered automatic runtime rollback. The matching compiled framework runtime was then included, tested in isolation, and deployed successfully. The original database backup was retained throughout.

Local build, fixture, migration, deployment, and verification logs remain under ignored `scratchpad/`. The changes are on `feat/operator-confirmed-scanning`; existing unrelated UI/report edits are preserved. No merge or push was performed.

## Execution limits

- Only Headers currently demonstrates exact URL execution for the new local policy. Other selected modules report explicit skipped/unavailable outcomes; shared technology does not convert unsupported execution into a failed assessment.
- LAN permission applies only to an explicitly confirmed RFC1918 IPv4 literal. Hostnames that resolve into private space do not acquire LAN permission. Loopback, link-local/metadata, multicast, unspecified, and other existing prohibited ranges remain blocked. Network reachability still depends on existing deployment containment; no network isolation was removed.
- Managed mode retains its registered-host approval model. Exact URL confirmation is a local-mode feature.
- Confirmation signatures use the deployment signing key; rotating that key invalidates queued local confirmations and requires a new submission.
- No external target was scanned, and no new live authenticated scan was initiated against the owner's operational deployment. Authenticated acceptance and execution behavior were demonstrated with synthetic fixtures; the live checks above verified health, deployed code, requirements, rejection paths, and data preservation.
- The nine skipped service-dependent tests are not claimed as passed. The dedicated native migration test was run separately. Full contained scanner runtime acceptance remains separate from this authorization change.
