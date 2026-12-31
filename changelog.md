# Changelog

## Main branch history

<!-- history -->
- 2026-12-31 [4de3a9815d](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/4de3a9815d17ca064580b766ad5a32a26fb40037) `Add review-only initial source registry and manifest-pinned inventory (#22)` (9 files)
- 2026-12-31 [f7f1522695](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/f7f1522695a30cc3571ba6ab57b0631f63316de2) `GU-011: Reject incomplete or unframed HTTPS feeds (#20)` (4 files)
- 2026-12-30 [6f0b43d3cd](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/6f0b43d3cdc2751083a20f05488ad2b3c5684d1c) `Show live main-branch checks and license in README (#18)` (1 files)
- 2026-12-30 [be5ab82e69](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/be5ab82e693247d09f03c96dfeb3c982a9463fe8) `GU-001: Stage offline candidates against the Pi-hole Core 6.7 schema (#16)` (13 files)
- 2026-12-30 [c999d038e5](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/c999d038e53754b91980459ccbcbb49e53b89aad) `GU-009: Test interrupted sandbox swaps and verified recovery (#15)` (4 files)
- 2026-12-30 [ca2b3e0995](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/ca2b3e0995efb711f930207592d8974b867ee196) `Preserve the LABEL import and standalone history test (#13)` (4 files)
- 2026-12-30 [53d4920744](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/53d492074498aa6bad03c54ce5e17bd0ce8cd79b) `Separate SQLite snapshots and DNS history from comparison logic (#10)` (10 files)
- 2026-12-30 [d243b5aad4](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/d243b5aad45a97ff3f0a5c202fe9818b1c88f681) `Share synthetic fixtures without importing other test suites (#11)` (6 files)
- 2026-12-30 [f3318c7c44](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/f3318c7c441d925d08b14030798e484aae70717d) `Group design documents and synthetic reports (#9)` (23 files)
- 2026-12-30 [f184234a8e](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/f184234a8e97d3ce3725dfc3b939b5ccb4d66d9d) `Move GravityGuard into a Python package and preserve script commands (#7)` (25 files)
- 2026-12-30 [af59b69ce7](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/af59b69ce7233479e8c9d93283c2bf21209a37a4) `Reject shared sandbox namespaces and stop recursive records PRs (#5)` (6 files)
- 2026-12-30 [620cc58f26](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/620cc58f2622e78b12d9f61fbdf78a9e2dc69eec) `Track mainline changes and replenish three upgrade tiers from validated completions (#3)` (9 files)
- 2026-12-31 [b254302e46](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/b254302e46f9a99f7dcb6fc22d2eae4b4501f21e) `Generate README usage from GravityGuard commands (#2)` (6 files)
- 2026-12-31 [bbb645d2c8](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/bbb645d2c88ed51a4a95c19c3af8d4dc27fc0cdc) `Add GravityGuard v0.4.0 prototype, synthetic tests and documentation (#1)` (27 files)
- 2026-12-31 [aa83eabd5e](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/aa83eabd5ec88837af6675ecd1a88462d54c814f) `Initial commit` (3 files)

## Release notes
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
