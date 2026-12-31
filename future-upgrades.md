# Future upgrades

Proposals only. Require owner approval before implementation. See [workflow](docs/lifecycle.md).

## Tier 1 — Safety and correctness

- GU-008: Reject shared PID and IPC namespaces in the activation fixture; verify rejection before any Docker exec or DNS probe.
- GU-001: Version-matched isolated Pi-hole candidate builder and real schema integration tests.
- GU-007: Native version-matched candidate parity tests plus remaining feed formats, isolated activation/reload/query verification and rollback. Only then consider background scheduling.

## Tier 2 — Coverage and troubleshooting

- GU-002: Source-level membership changes, policy-aware coverage and known-threat corpus testing.
- GU-003: Local query-impact replay and operator review report; no cloud logging.
- GU-005: Verify real FTL query schema, local snapshot rotation, retention and resource limits on isolated Pi-hole. Add optional scheduled collection with operator approval; separate multiple sites.

## Tier 3 — Optional features and rollout

- GU-006: Optional local troubleshooting dashboard, with private device/time filters, query-type and CNAME evidence where supported, and review-only allowlist proposals.
- GU-004: One-node monitored canary, backup/rollback verification and optional upstream proposal.
