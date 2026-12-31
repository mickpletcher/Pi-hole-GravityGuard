# Completed upgrades
- Initial v0.1.0 read-only comparison prototype with synthetic regression suite. No native or deployment acceptance yet.
- v0.2.0: Offline local FTL-derived observation database and observed-query impact comparison. All 18 synthetic tests pass; no live deployment.

- v0.3.0: Opt-in client IP/UTC event database and device/time troubleshooting with blocked-only filter. 24 synthetic tests passed; not deployed.

- v0.4.0: independent review-only exact-domain candidate builder, optional explicit HTTPS source host mode and automatic audit. No live activation.

- v0.4.0 also includes sandbox-only hash-approved reload/rollback adapter with eight mocked tests; native tests remain pending.

- [PR #2](https://github.com/mickpletcher/Pi-hole-GravityGuard/pull/2): Generated command reference and README drift checks. Verified with 44 tests and hosted CI.

- GU-008: Reject shared PID and IPC namespaces in the activation fixture; verify rejection before any Docker exec or DNS probe. **Evidence:** [validation and reassessment](docs/completions/GU-008.md), 2026-12-30 [af59b69ce7](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/af59b69ce7233479e8c9d93283c2bf21209a37a4), tier 1.

- GU-009: Add a regression fixture for sandbox activation during an interrupted database swap. **Evidence:** [validation and reassessment](docs/completions/GU-009.md), 2026-12-30 [c999d038e5](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/c999d038e53754b91980459ccbcbb49e53b89aad), tier 1.

- GU-001: Version-matched isolated Pi-hole candidate builder and real schema integration tests. **Evidence:** [validation and reassessment](docs/completions/GU-001.md), 2026-12-30 [be5ab82e69](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/be5ab82e693247d09f03c96dfeb3c982a9463fe8), tier 1.

- GU-011: Add a regression fixture for candidate builds during a truncated HTTPS response. **Evidence:** [validation and reassessment](docs/completions/GU-011.md), 2026-12-31 [f7f1522695](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/f7f1522695a30cc3571ba6ab57b0631f63316de2), tier 1.
