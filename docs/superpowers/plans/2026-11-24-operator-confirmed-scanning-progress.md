# Execution ledger — plan: 2026-11-24-operator-confirmed-scanning.md

Approved design and implementation breakdown; native execution authorized by owner.

Ruling: use feature branch in existing checkout to preserve the approved, uncommitted UI and report work needed by this implementation. A clean worktree would omit those changes. No existing changes are discarded.

Pre-flight: Task 1 canonical target feeds Tasks 2–4. Keep host-only identity for old records and managed application registration; persist exact URL separately for new local jobs.
Pre-flight: Task 2 persisted policy feeds Task 3 worker/lease validation and Task 4 capability-driven form. Deployment flags never reinterpret existing jobs.
Pre-flight: Task 3 cannot enable unsupported integrations. Explicitly skip collectors without exact URL support and retain runtime acceptance gates.

Task 1: complete — canonical target and frontend tests observed RED then GREEN; scheme, explicit port, path and query retained; zero ports and ambiguous paths rejected; HTTP wire encoding canonicalized.
Task 2: complete — API admission tests observed RED then GREEN; verified operator and checked consent required, distinct UUID-bound signed confirmation per submission, managed approval tests retained.
Task 3: complete — worker/transport tests observed RED then GREEN; signed fields revalidated, exact scope and cancellation enforced, unsupported host-only leases refused.
Task 4: complete — local Quick/Full browser submissions, managed selector, missing capabilities, target changes, and stale policy responses tested. Frontend suite: 24 passed; typecheck passed.
Task 5: complete — broad offline suite: 675 passed, 9 service-dependent skips, 32 subtests passed. Native migration-preservation test passed. Compose templates validated. Production Webpack build and isolated runtime smoke passed. Local deployment and post-deploy source/policy/data-preservation checks passed.

Ruling: RFC1918 permission requires the exact confirmed IP literal, not a private DNS answer — prevents public-hostname rebinding and mixed public/private answers from granting LAN access. Cost: users must enter a LAN address instead of relying on a private hostname.
Ruling: collectors without demonstrated exact-URL support are explicitly skipped in local confirmation mode, including shared technology and contained host-only tools — avoids silently scanning a different origin/path. Cost: current local execution coverage is Headers only; eight scanner integrations remain a separate deliverable.
Ruling: preserve managed host-based authorization semantics and label them accurately — avoids changing existing managed approvals and jobs. Cost: managed mode continues to authorize a registered host; exact URL confirmation is provided by the new local mode.
Ruling: reuse existing dependency-identical runtime images and build with Webpack because the host's cached dependencies are linked outside the Turbopack root — avoids downloads and preserves the installed Linux runtime. Cost: package dependency changes require a separate dependency rebuild.

Final review: independent read-only reviewer reported no Critical findings and six Important findings. All Important findings fixed with observed RED→GREEN assertions: scan UUID binding, displayed policy mismatch, port zero rejection, wire encoding, private DNS denial, and unsupported shared-technology skip. Incomplete capability validation and misleading managed helper text were also addressed. No findings deferred.

Deployment: first attempt failed frontend health because the existing Turbopack runtime lacked the Webpack app runtime. Automatic rollback restored all previous runtime images while preserving the additive schema. Matching Next.js compiled runtime files were added, isolated HTTP 200 verified, and the second deployment passed.

Evidence: `docs/operator-confirmed-scanning-verification.md`; detailed local logs and protected original database backup remain under ignored `scratchpad/operator-deploy/`. Existing unrelated edits remain uncommitted; no push, merge, external scan, or database-volume deletion occurred.
