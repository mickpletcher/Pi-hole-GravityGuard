# Architecture
Pure Python CLI and sqlite3 read-only immutable connections on standalone stable snapshots, with query_only, trusted_schema disabled, schema checks and SQLite quick_check. SQL selects unique sorted enabled gravity entries scoped to group names. An ordered merge compares the two streams without holding all domains in Python memory. Sources are keyed by SHA-256 of their exact URL; only fingerprints and counts are output. File stamps and SHA-256 detect changes during reads. SQLite sorting may use temporary disk. No API requests, schedule, live DB writes, update hooks or network connections.

v0.2.0 adds gravityguard/collect_history.py, a local-only offline collector. It resolves FTL query_storage domain IDs via domain_by_id, aggregates a selected time window, and atomically installs a new 0600 observation file with versioned metadata. The audit loads the aggregate domain index, joins against exact-entry additions/removals in the merge loop, and reports counts plus optional bounded top-query samples. History memory is proportional to unique observed names, not query events. No client identities, raw query records or upstreams are stored. Snapshot evidence requirements remain unchanged.

## v0.3.0
Explicit client-history mode resolves FTL client IDs via client_by_id.ip or legacy text. A separate indexed query_events table stores each included domain, canonical IP or NULL, original UTC epoch timestamp and status/category. Aggregate and detailed counts reconcile before atomic publication. The local gravityguard/troubleshoot.py CLI filters an IP and explicit time window; audit output remains aggregate-only.

## v0.4.0
Independent candidate construction uses a consistent read-only baseline clone, exact domain inputs from approved HTTPS or offline files, per-source deduplication, integrity and preserved policy checks, then runs the audit. Creates a new private staged artifact only; no native command/reload.

Experimental gravityguard/activate_candidate.py scopes the switch/reload to a positively identified, unmounted, disconnected Docker fixture. Reviewed digests, synthetic before/after DNS responses, backup and rollback verification; no production adapter.
