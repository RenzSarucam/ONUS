# Security theme and report branding plan

**Goal:** Apply the user-requested security/VAPT visual identity and personal report attribution, then rebuild and update the current LAN test app.

**Design:** Professional dark navy surfaces, cyan actions, readable neutral type, restrained grid/radar accents, consistent severity colors, accessible focus and reduced-motion behavior. Preserve existing actual data and operator workflow. PDF uses a coordinated security report treatment, removes source-repository/promotional text, and uses configurable escaped ?Prepared by? attribution. Existing software LICENSE remains intact. The exact user-supplied preparer is configured in private runtime settings.

- [x] Update frontend theme and relevant screens without changing scan/auth policy.
- [x] Add configurable PDF preparer name; remove GitHub/hosted-use promotional text; verify text and long evidence.
- [x] Run frontend interaction tests, typecheck/build, focused PDF regressions, actual browser screenshots at desktop/mobile and PDF render review.
- [x] Build current dirty-source application/frontend images with accurate source fingerprints; update only the current local test project's image bindings and report-name setting, preserve its database/users/history.
- [x] Verify LAN endpoints and deployed source, report actual coverage and remaining limitations.

Independent ownership: frontend agent owns frontend theme, PDF agent owns backend report/config/test files, parent owns integration/browser QA/deployment. No commits, pushes or external-target scans.

## Verification

628 backend tests passed, 9 environment skips, 32 passing subtests; 20 frontend tests passed. Typecheck, production build, current-source Docker builds and deployed runtime readiness passed. Twelve actual browser snapshots (synthetic API fixtures; no account or scan writes) covered sign-in/new-scan/scans/report at1440,390,320px; no page errors/overflow. Independent review found a320px nav truncation, corrected and visually verified after deployment. PDF64 focused tests passed, generated samples rendered/inspected, deployed backend generated a branded preview without persistence. Existing saved PDFs retain historical bytes. No commits/pushes; current dirty source fingerprint and rollback backups are retained privately.
