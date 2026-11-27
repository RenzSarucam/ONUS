# Original scanner candidate assets

This is an isolated diagnostic worker, not an activated deployment. Inventory
never sets `accepted: true`; controlled scanner fixtures and a source-matched
release rebuild remain necessary. Existing services, volumes and reports are
unchanged.

## Pinned inputs

- Original full tool image: `onus-worker:latest`, Docker image ID
  `sha256:f64cc29361746c3a00a9a274a58e065984ae9e1d05bbd814e9b0dc248c82a7e2`.
  Contains Nmap, Subfinder, Amass, httpx, Naabu, WHOIS, testssl.sh, sslscan,
  WhatWeb, WAFW00F, Nuclei 3.3.7, FFUF, Nikto, Katana and Playwright 1.61.0
  with its Chromium headless shell. These are retained local binaries, not new
  downloads. Their executable hashes and actual version commands are recorded
  by inventory.
- Current Python runtime packages: `onus-dynamic-api:20261125`, image ID
  `sha256:3e668660183f810d1aa2609b121d509aacdc64bac3ed3c9c57d56914e18eb84c`.
  Both inputs use CPython 3.11.18. Current packages remain isolated under
  `/opt/current-runtime`; the original bookworm OS, scanner databases, Ruby,
  Perl, browser libraries and original ZAP Python SDK remain available.
  Current lockfile wheels support manylinux 2.28 or older.
- Local ZAP distribution and Java 17: `onus-vapt-zap:6aa29cf`, image ID
  `sha256:516bd2a160e1e6a71194d6ca6dc587ec46d179c5e6eac3c099f17c6a28db0a4f`.
  `/zap` becomes `/opt/zap`; Java plus its external security configuration and
  certificate links are copied explicitly. This adds about 415 MB before
  compression. Each scanner owns its local daemon and temporary ZAP directory.
- Official [Nuclei templates v10.1.0](https://github.com/projectdiscovery/nuclei-templates/releases/tag/v10.1.0),
  commit `f2a6d1c61f60b5a2bb639753aad52890a8f06371`;
  [immutable archive](https://codeload.github.com/projectdiscovery/nuclei-templates/zip/f2a6d1c61f60b5a2bb639753aad52890a8f06371)
  SHA256 `248c2a5aa53474c8f275ec3ba3887643f074b8018737138f04d254d56fac3b4f`.
  The original engine is retained instead of silently replacing it with 3.11.1.
  Six original HTTP categories contain 6,752 files total: cves 2,779,
  vulnerabilities 913, misconfiguration 647, exposed-panels 1,199,
  technologies 698 and exposures 516. Official root `helpers/` payloads are
  required too. Preparation excludes code and other protocol templates.
- Original FFUF `/opt/wordlists/common.txt`: SHA256
  `47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a`.
  Original `directories.txt`: SHA256
  `2e58212afcc76205e1274e47e22e2550a8ae8a6bd40b893716d9279aca817b60`.
  Both come from the immutable original image and are checked during the build.
- Original ZAP form authentication script is vendored with the scanner package
  and copied to `/zap-scripts/vapt_form_auth.js`; its provenance is in that
  package's documentation.

## Rebuild

First verify the three named image tags still resolve to the exact IDs above.
The archive must be the only file in `.tmp/original-assets/build-input/`, named
`nuclei-templates.zip`. `.tmp/` remains excluded from the default Docker context;
only this dedicated directory enters through a named context. Preparation runs
inside Linux: host antivirus may block opening some CVE filenames on Windows.

```powershell
docker image inspect onus-worker:latest onus-dynamic-api:20261125 onus-vapt-zap:6aa29cf --format '{{.Id}}'
Get-FileHash .tmp/original-assets/build-input/nuclei-templates.zip -Algorithm SHA256
docker build --network=none -f backend/Dockerfile.original --build-context original_tools=docker-image://onus-worker:latest --build-context current_runtime=docker-image://onus-dynamic-api:20261125 --build-context original_zap=docker-image://onus-vapt-zap:6aa29cf --build-context original_assets=.tmp/original-assets/build-input -t onus-original-candidate:20261126 .
docker image inspect onus-original-candidate:20261126 --format '{{.Id}}'
```

`prepare_original_assets.py` verifies the archive before extraction, rejects
unsafe paths and symlinks, checks category completeness, and emits a content
lock at `/opt/onus-assets/assets.lock.json`. Directory hashes include sorted
relative names and file SHA256 hashes. The scanner supplies this root with
Nuclei `-ud` and each category with `-t`; `-duc` disables automatic updates and
`-disable-interactsh` disables external OAST services.

## Offline checks

```powershell
python -m unittest discover -s scripts/tests -p 'test_original_runtime*.py'
docker run --rm --network none --entrypoint python onus-original-candidate:20261126 /app/scripts/original_runtime_inventory.py --image <exact-image-ID>
```

The inventory records exact eight module IDs, mandatory tool startup, immutable
asset hashes, complete template validation and real offline browser launch.
It imports `tasks.restored_runtime.source_fingerprint()` so the acceptance
manifest matches the supervisor's source hash. Missing binaries, helper payloads,
incompatible templates, browser or local ZAP produce unavailable modules.
`--output` can write a JSON evidence file to a dedicated mounted directory.
The draft manifest's `acceptance_errors` always includes the outstanding
controlled-fixture verification; inventory presence alone establishes no parity.

Initial diagnostic image `sha256:aa0df4d907c28c5a5e29d411a8e653dd9beff0bc9dbd403cab769ee942ee7906`
verified all six template hashes, both wordlists and browser launch, but exposed
missing root helper payloads and a ZAP Java home directory failure. Both are
addressed in the Dockerfile/helper; subsequent validation results are recorded
below after running the rebuilt image. No original-profile manifest is accepted
by this document.

The next diagnostic image,
`sha256:4fdbe97ace722fcb39d2c9ee5ca5c84f4caacf6ea03cdab1cdeeacbaa66f36c1`,
passed all 16 tool version/startup commands, browser launch, both wordlist hashes,
six category hashes, helper hash, and complete category validation under Nuclei
3.3.7 (`All templates validated successfully`, exit 0). The saved draft is
`.tmp/original-runtime-evidence/diagnostic-inventory.json`, `accepted: false`.
The ZAP 2.17.0 version command runs with Java 17.0.21 after supplying a UID 1000 passwd
entry and a writable temporary home. Its logging prints hostname lookup warnings
under Docker `--network none`; its version command still exits 0. No target was
scanned for these inventory checks. The nine inventory/preparation fixture tests
pass, including missing tools, missing SDK evidence, template payload inclusion,
content/name tampering and archive traversal refusal. This diagnostic image
predates final scanner/transport edits and needs rebuilding before acceptance.

An additional controlled Naabu check ran as UID 1000 in a `--network none`
container against one ephemeral loopback listener. Explicit `-scan-type c -Pn`
returned the correct TCP port in JSON, exit 0, empty stderr. The retained binary
already reports connect mode as its default for this user. Evidence is
`.tmp/original-runtime-evidence/naabu-connect.json`; no external target or broad
port range was scanned.

A native httpx UID 1000 check used an ephemeral loopback HTTP fixture with the
exact URL `/custom/base?proof=exact` on a custom port. With
`-no-fallback-scheme -duc` it sent exactly one request to that path/query and
returned the unchanged HTTP URL and port, exit 0 and empty stderr. Evidence is
`.tmp/original-runtime-evidence/httpx-exact-url.json`. Retained httpx help confirms
that `-tls-probe` expands probes to certificate DNS names, and
`-follow-host-redirects` promises host matching rather than origin matching;
the exact-URL IP recon branch omits both flags.

Final source-matched candidate built after the canonical child environment fix:
`sha256:cdaec3795700fb5ed49c3c62259018810972c5acf1b1c79436c7c5baaad17526`
(`onus-original-candidate:20261126`, 3,623,012,226 bytes including shared base
layers). Actual image and host source fingerprints both equal
`38152c78a36969db55babe9f0e60e7661ed6c7111c44693de326f358096a444e`.
Its baked inventory command exited 0 and saved
`.tmp/original-runtime-evidence/release-inventory.json`: all eight modules
available, all 16 tools executable, all pinned assets valid, complete Nuclei
category validation successful, browser launch successful, and all scanner
imports including the lazy ZAP SDK successful. The draft remains
`accepted: false`, with only controlled-fixture verification outstanding.
This establishes runtime readiness, not completed original scanner acceptance.

After the production reaper deadline and persisted-profile status metadata fixes,
the cached rebuild produced current candidate
`sha256:a77ce38209933f64a9b1173ebdbaa0fdcc62cfbd388c65d1897019baba3b1a61`.
Image and host source fingerprints match
`237d8ba555ad91d0041d71216e0e92c3078ba5784bbc5bdbfaaa7ddd9236854b`.
The baked inventory again exited 0 with all eight modules available, no invalid
assets or unavailable tools, and only controlled-fixture verification outstanding.
Current evidence remains `release-inventory.json`; the preceding draft is
retained as `pre-reaper-fix-inventory.json`. No acceptance stamp or deployment
was performed.

Native Full acceptance exposed CLI incompatibilities that version-only inventory
did not detect. The retained Nuclei needs `-no-interactsh`, Katana needs `-jsonl`
and nested request/response parsing, and testssl.sh needs `--connect-timeout`.
An actual loopback JavaScript fixture also proved Katana's `-omit-body` disables
JS-only endpoint discovery in this retained version. Removing only that flag
restored discovery (`.tmp/original-native-command-body-only.log`). Nuclei matched
a synthetic template with a real successful native invocation in the same probe.

Nikto's missing HTTPS support was traced to missing Perl modules, not a valid
finding exit code. Matching Bookworm packages were fetched through Debian's
authenticated package index and are installed offline with exact SHA256 checks:

- `libio-socket-ssl-perl_2.081-2_all.deb`:
  `07a9a62d4443cea64cd9fa073a42eecdf04de46a89a2bb370135a7b0bcf262bb`
- `libnet-ssleay-perl_1.92-2+b1_amd64.deb`:
  `33b84b99b0374dcc8bf4a339554b06c035189359deb9f0aab431d16b170ca52a`
- `perl-openssl-defaults_7+b1_amd64.deb`:
  `49b4e398d9d9f1d767bc7b72fad8cd06ba3f3d12d98a9a942e1519c91159393f`

Inventory now requires both Perl SSL imports for Web Scan availability. Candidate
`sha256:9d105cd38dd1e9227026aa63b00133849cf874f172cdc1af382e56b6f826d033`
contains these native fixes. Its actual authenticated HTTPS Full fixture with
cancellation and browser/PDF checks is in progress under
`.tmp/original-full-auth-20261126-c/`; it has not been deployed or accepted yet.

### Final local acceptance, 27 November 2026

The preceding candidate statuses are historical. Release
`sha256:f5e5ee93b86622c287a18f2d7c207209ebc76dd25e67fc41b1ad3226c1c025fd`
passed exact-image inventory and authenticated HTTPS Full JSON-login acceptance
in `.tmp/original-full-auth-20261127-f/`: all eight applicable modules and real
native tools successful, cancellation completely reaped, browser login and
browser/API PDF identical. Form-login fixture d and HTTP Quick also passed.

This release is now deployed in the owner's local API/worker with an accepted
private runtime manifest. Cutover proved database backup restoration and
preserved all historical table/PDF hashes. Worker init is enabled to reap
orphaned native children. These controlled fixtures do not prove external
DNS/WHOIS/subdomain behavior or real-world CVE exploitation.
