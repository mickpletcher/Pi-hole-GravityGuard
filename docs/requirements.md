# Requirements
1. Compare two stable, offline Pi-hole v6 gravity snapshots without modifying them.
2. Report exact entries added, removed, retained and raw exclusions overall and by enabled group; deduplicate overlapping sources.
3. Flag loss thresholds, protected removals, inactive or failed sources, lost groups, excluded non-exact syntax and empty baseline.
4. Produce JSON, deterministic outcome codes, source fingerprints and input hashes; default to no domain samples.
5. Reject unsupported schema, sidecar files, corrupt inputs, invalid thresholds or changing snapshots.
6. Do not claim effective DNS behavior, threat safety, or permit deployment based on this report alone.
7. Optionally aggregate a site-specific FTL database snapshot to private on-disk SQLite, with a bounded lookback, DNS name, count by handling category, first/last seen and window provenance; no per-client data.
8. Compare prior observed allowed entries with added block entries and prior blocked entries with removed block entries; flag overlaps, empty/stale data and missing usable names. No inference of website visits or automated policy changes.

9. On explicit opt-in, retain one event per included DNS query with client IP, UTC timestamp, status and domain; preserve repeats, flag missing/hidden IP without inference, and keep files local.
10. Read-only troubleshooting by IP and time range, chronological requests including third-party names observed in logs, blocked-only filter, truncation/window visibility; no automated allowlisting.

11. Build candidate gravity/antigravity membership without invoking Pi-hole commands. Preserve local policy and source associations, reject missing/invalid/unsupported data, and never overwrite or update a live database.
12. Future activator requires native compatibility, concurrency control, baseline recheck, backup, reload and verified DNS health, rollback on failure; no activation yet.

13. Implement an isolated test adapter to transfer a hash-approved candidate, preserve file mode/ownership, verify baseline and rollback hashes, run reloadlists, probe a synthetic name, restore known prior state on failure. Reject any non-isolated target.
