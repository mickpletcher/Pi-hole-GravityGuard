# Assessment
Prototype suitable for offline evaluation only; no promotion or live tests conducted. Global set size misses loss isolated to one group, and the group checks catch that. Exact entries are not runtime block decisions. Source row counts identify possible shrinkage but are not threat scores. Default thresholds require operator review and should be calibrated to real evidence.

v0.2.0 adds local historical context: even small changes can warrant review when they overlap previously allowed or blocked lookups on the intended network. History is from an operator-supplied, timestamped snapshot and may be incomplete; no per-client or actual website access inference. Native ingestion and retention operations still require validation.

v0.3.0 adds optional per-query client IP and time history and a local troubleshooting CLI. Supports IPv4, IPv6, mixed legacy/text and linked-ID data; 24 synthetic tests passed. Missing client information and incomplete windows are explicit. DNS is not a full connection trace; third-party requests may not belong to the failing app. Native integration not tested.

v0.4.0 constructs independent review-only candidates and audits them without Pi-hole. Nine builder regression tests cover preservation, failures and mocked HTTPS. Plain conventional domain feeds only; installed-version compatibility, physical DNS effects and real fetch performance require verification.

Activation adapter implemented for dedicated disconnected Docker fixture only; eight added mocked tests (41 total). Docker is unavailable here; no real activation, DNS reload, or rollback observed.
