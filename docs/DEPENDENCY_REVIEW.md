# Dependency remediation review — 2026-11-19

Fresh npm lock audits, run separately with and without `--omit=dev`, report zero
affected dependency entries. This replaces the audit baseline of six production
and 25 total affected entries. No `npm audit fix --force` was used.

- Next.js and `@next/third-parties` now use matching exact `16.4.6` releases.
  Next.js is the deployed same-origin API proxy and server renderer; its advisory
  surface includes deployment/feature-dependent paths. Upgrading the supported
  release is preferable to assuming unused optional features remove that surface.
  Review [upstream advisories](https://github.com/vercel/next.js/security/advisories).
- Compatible transitive `baseline-browser-mapping` and `source-map-js` updates
  remove [invalid-input termination](https://github.com/advisories/GHSA-w5vr-8v7q-w6rv)
  and [source-map offset resource exhaustion](https://github.com/advisories/GHSA-68fv-2mgg-jv7q)
  entries. These are framework/build dependencies; no malicious source map or
  affected application exploit was demonstrated.
- The unused `shadcn` scaffolding CLI was removed from development dependencies.
  Existing components remain ordinary source files and require no CLI at runtime.
- urllib3 is pinned to `2.8.0`, covering the upstream proxy TLS, chunked deflate
  and chunk-size-line fixes. The guarded scanner disables proxy use and compressed
  bodies, but that does not replace patching lower-level HTTP parsing. See
  [upstream advisories](https://github.com/urllib3/urllib3/security/advisories).
- dnspython is pinned to `2.9.2`, covering the wire decompression and zone/WKS
  resource issues. Current production parser use was not found during the audit;
  package advisory presence was not a demonstrated attack path. See the
  [upstream WKS advisory](https://github.com/rthalley/dnspython/security/advisories/GHSA-vvf4-9x63-8xvv).
- The full Python inventory also found numerous advisory matches in test-only
  `pypdf==5.9.0`. The development manifest/lock now pins `7.1.1`. It is absent from
  the runtime lock. WeasyPrint is now exactly pinned to the previously resolved
  `70.0` release rather than a lower bound.

The runtime and acceptance locks contain 65 and 80 exact pins respectively. Every
one of the 80 distinct pins was queried against current PyPI version vulnerability
metadata with zero advisories returned. Both CPython 3.11 Linux x86_64 dependency
closures resolved offline using uv 0.13.9 and locally staged wheels; all 80 wheel
archive SHA-256 values were checked. The locks include the Python-3.11-only
`async-timeout` dependency, which was absent from the previous acceptance lock.
This is a complete current **PyPI metadata** check, not an OS/SBOM audit or proof
that no undisclosed vulnerability exists.

Node 20 is end-of-life; the frontend base moves to pinned Node 24 LTS. Python 3.11
Trixie and Node 24 Alpine manifest digests were read from the official Docker
registry without pulling images. The Debian snapshot metadata was fetched and
its suites/expiry checked. Build-time package installation now uses that snapshot
on both ordinary and acceptance paths. Runtime Python builds install only the
runtime hash lock; the explicit `qa` target adds the acceptance lock.

No Docker image was pulled, built, started or restarted during this remediation.
Container OS/SBOM scans, effective runtime image hardening, clean Linux image
installation, current-image service acceptance and repository required-check
policy remain release gates. Local offline resolution and archive verification
do not establish a successful container build.

On 2026-11-20 the current frontend source, including the application approval UI,
passed the unmodified `npm run build` command with Next.js 16.4.6 Turbopack in a
fresh scratch copy with the reviewed dependencies physically inside its root.
TypeScript and all ten page outputs completed. A node_modules junction outside
the scratch root was rejected by Turbopack's package resolution boundary; the
physical copy resolved that test-environment issue. This is a Windows host build,
not a successful Linux frontend image build. Fresh full and production-only npm
audits again reported zero affected entries, and all 80 Python pins again returned
zero current PyPI advisories. Both Linux dependency closures resolved offline with
hash checking and all 80 staged archive digests matched. The Docker Linux engine
was unavailable, so current-image PostgreSQL migration, queue, report and restore
acceptance remains unrun. Native tests now create real application approval and
original domain claim records and include expiry/revocation revalidation checks;
their collection does not establish that those native checks passed.

## Docker follow-up, 20 November 2026

The earlier Docker-unavailable statement above is historical. Actual Linux backend/QA/frontend/tool/ZAP builds and native migration/queue/report/restore tests have now run; see `DOCKER_VERIFICATION_2026-11-20.md`. `backend/tool_runtime/requirements-zap.lock` adds an isolated eight-package baseline client closure (six pins shared with the runtime lock, plus six 1.17.0 and zaproxy 0.6.0). All eight wheels installed with SHA256 verification, the build-time imports succeeded, and exact-version PyPI metadata audit reported zero advisories. CI advisory checks and archive staging include this lock. This does not establish an OS image advisory/SBOM clearance.
