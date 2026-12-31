# Changelog
## 0.1.0 — 2026-12-30
- Initial offline SQLite snapshot audit, exact-entry deltas, group comparisons, source fingerprints, review thresholds, protected domains and CLI regression tests.

## 0.2.0 — 2026-12-30
- Add local FTL snapshot collector, private bounded history and optional audit overlay for previously allowed/blocked domains.
- Add 8 synthetic tests for aggregation, integrity, privacy and impact.

## 0.3.0 — 2026-12-30
- Add opt-in indexed per-query event records, including client IP, timestamps and status.
- Add local device/time troubleshooting CLI, optional blocked-only filter, coverage and truncation indicators.
- Six new synthetic regression tests; preserve old aggregate-only behavior.

## 0.4.0 — 2026-12-31
- Build candidates from approved HTTPS sources or staged files without Pi-hole commands.
- Reject incomplete/unsupported feeds, preserve policy, record source provenance, audit candidate before staging.
- Nine new synthetic/mocked regression tests.

- Implement isolated Docker activation adapter with reloadlists, synthetic DNS probe and verified rollback; eight more mocked tests (41 total).
