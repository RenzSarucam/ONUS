# Restore original ONUS AI analysis

The owner requested restoration of the original AI after confirming scanner
restoration left `analyse()` permanently using the rule-based fallback.
Restore the original Ollama/Qwen 2.5 7B report-writing path. Preserve numeric
scoring, existing deterministic finding templates, visual design and all stored
reports/accounts. This follows the already authorized original-functionality
restoration direction; no new product design decision is required.

## Approach

Restore the pinned upstream provider adapter and routing, retaining local fixes.
Use local Ollama because no existing service/model or GitHub credential is
configured. Keep provider/model configurable. Run official CPU Ollama inside
Docker, reachable only on the app's private internal network. Persist model
assets separately, mounted read-only, and unload after each generation.
Cloud providers remain optional, only when explicitly configured.

The PC has 16 GiB RAM, Docker has about 7.7 GiB, and no supported discrete GPU.
Native Windows inference passed alone but exhausted host memory during Full.
The contained CPU service shares Docker's bounded memory pool and has no host
port. The complete official Linux 0.40.18 archive SHA256 was verified; the CPU
image verifies copied file hashes and excludes unused GPU libraries. Models
remain on D:. Exact accepted image/resource/model identities gate deployment.

Hardware ruling after actual inference: retain installed original 7B, but select
Qwen 2.5 3B for this owner's 16 GiB PC. The 7B model passed a 106.5-second single
finding/PDF probe, then exhausted host memory during full-stack inference and
made Docker API/status/cleanup operations time out. Supported no-repack and
explicit mmap fixed model loading, but not full-stack resource pressure.
Preserve the original default and allow both sizes in local acceptance/startup;
bind deployment to the model that actually passes. No scanners, finding families,
deterministic scores or report history are reduced by the runtime model choice.

Only descriptions, remediation and executive summary may come from the model.
The owner explicitly selected faster local reports: AI summary plus the three
highest-priority AI-routed findings. Every scanner finding remains in the report.
AI_MAX_FINDINGS keeps the original default50; the accepted owner profile sets3.
Use batches of at most3 for context/output space, validate every submitted ID,
and reject output truncated by the provider. All batches share one elapsed budget.
The selected service is contained CPU Ollama (4 GiB/4 CPUs, optimized packing),
sharing Docker's memory pool; host-native inference failed full-stack memory tests.
Validate response shape, accept only submitted finding IDs and bounded nonempty
text, fall back truthfully for bad responses/outages, and never modify scoring.
Bound prompt size and request/retry budgets. Do not log credentials or finding
bodies. Historical reports remain untouched.

## Acceptance

Regression tests prove a real provider call, useful response incorporation,
malformed response retry/fallback, template/managed-platform routing, capped
prompt inputs, unexpected IDs rejection and deterministic scoring. Real local
Qwen generation must return `ai_unavailable: false` for synthetic input. Build
and inventory a source-matched candidate, test report/PDF integration, back up
the owner runtime/data, deploy without active scans, and verify health/startup
and preserved historical hashes. Never submit a real target scan implicitly.
