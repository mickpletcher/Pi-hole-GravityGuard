# Completed upgrades
- Initial v0.1.0 read-only comparison prototype with synthetic regression suite. No native or deployment acceptance yet.
- v0.2.0: Offline local FTL-derived observation database and observed-query impact comparison. All 18 synthetic tests pass; no live deployment.

- v0.3.0: Opt-in client IP/UTC event database and device/time troubleshooting with blocked-only filter. 24 synthetic tests passed; not deployed.

- v0.4.0: independent review-only exact-domain candidate builder, optional explicit HTTPS source host mode and automatic audit. No live activation.

- v0.4.0 also includes sandbox-only hash-approved reload/rollback adapter with eight mocked tests; native tests remain pending.

- [PR #2](https://github.com/mickpletcher/Pi-hole-GravityGuard/pull/2): Generated command reference and README drift checks. Verified with 44 tests and hosted CI.

- GU-008: Reject shared PID and IPC namespaces in the activation fixture; verify rejection before any Docker exec or DNS probe. **Evidence:** [validation and reassessment](docs/completions/GU-008.md), 2026-12-30 [af59b69ce7](https://github.com/mickpletcher/Pi-hole-GravityGuard/commit/af59b69ce7233479e8c9d93283c2bf21209a37a4), tier 1.
