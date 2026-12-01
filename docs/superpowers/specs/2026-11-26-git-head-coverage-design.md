# Nuclei Git HEAD coverage

The owner prioritizes actual scanner coverage. Add one reviewed exposure check
beside the existing CSP template: a GET of `/.git/HEAD` on the confirmed origin.
This is a bounded increment toward the gaps in the upstream parity research.

The trusted proxy must independently recognize a complete Git HEAD response
(a branch reference or detached object ID), with HTTP 200 and no more than
1024 bytes. Preserve only a boolean observation and response fingerprint, never
the reference or raw body. A tool match alone cannot create a finding. Refuse
conflicting repeated body evidence. Unknown templates remain refused.

Use a dedicated `exposed_git_head` finding, a confidentiality-only CVSS vector,
and remediation that distinguishes exposed metadata from unproven repository
or credential access. Keep the four-request/60-second Nuclei lease, exact-origin
authorization, revocation checks, no redirects, and image acceptance gates.

Approaches considered: expanding arbitrary upstream templates requires a much
larger evidence and transport contract; reusing the sensitive-file rule claims
unsupported integrity and availability impact. A fixed template with independent
content corroboration fits the existing isolated runtime and evidence boundary.
The implementation choice is the agent's, within the requested coverage work.

Source checks can establish parser/proxy/pipeline behavior. Docker binary,
authenticated browser-to-PDF acceptance and activation require fresh candidate
images. Do not relabel existing runtime acceptance as evidence for this change.

The fixed command uses Nuclei's comma-separated local template list and
`-omit-raw` to suppress HTTP request/response pairs in tool JSONL. See the
[first-party CLI reference](https://github.com/projectdiscovery/nuclei).
