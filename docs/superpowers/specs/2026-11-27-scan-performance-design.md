# Faster ONUS scans with original coverage

User requested faster execution after their original Full scan took23m52s;
OWASP15m11s dominated collection. Preserve the earlier explicit requirements:
all original scanner capabilities, the selected three-finding local AI profile,
current visual design, accounts and historical reports. No target rescan is
implied by this performance work.

Run at most two independent anonymous OWASP test families concurrently, using
separate copies of the crawl session's headers/cookies. Keep authenticated
families ordered on their shared session. Preserve every payload, discovered
URL, retry policy, per-request timeout and full result. Copy confirmed-origin
context for every job. Check the existing budget before starting each family.
On soft timeout, stop queued work and future requests, return findings already
collected (including completed families from the current URL), and let the
existing supervisor tear down the runner group. Daemon workers avoid holding
timeout-result serialization hostage to a blocked HTTP request; bounded queue
polling allows prompt Python signal delivery.

Expose persisted completed_at through the existing status API with explicit UTC
serialization. Terminal elapsed time uses completed_at minus started_at; active
scans retain their ticker. Change no layout or visual design.

Controlled benchmark used all five original OWASP families, same21 requests and
identical results:0.857s sequential vs0.526s parallel (1.63x). A real guarded HTTP
fixture also asserts the same payload multiset and peak concurrency2. This is
not a promised real-target speedup. Separate AI thread tuning produced no useful
timing sample before the experiment was stopped; keep accepted AI settings.

Require regression suites, actual authenticated Full/native/browser/AI/PDF
acceptance, fresh independent review and backed-up cutover before claiming the
change active. Compare all historical table/PDF hashes before/after and verify
source, startup, live health and real deployed behavior.
