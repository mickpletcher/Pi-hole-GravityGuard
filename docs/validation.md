# Validation
Run python3 -m unittest discover -s tests -v. Synthetic schema represents required documented Pi-hole v6 table/column subset. Cases cover losses/gains, unchanged coverage, group-only loss, deduplication, disabled/allow lists, protected entries, unsupported syntax, source ID changes/fetch failure, empty baseline, schema/WAL rejection, argument limits, CLI exit codes and SHA-256 preservation. Fixture success is not native Pi-hole acceptance. Native validation must use a version-matched isolated container, actual snapshots, rule semantics, measured resource usage and tested rollback.

## Recorded local validation (2026-12-30)
Python 3.12.16, all 10 tests passed. Synthetic scale test: current and candidate each contained 200,000 unique entries, 40,000 removed and 40,000 added, 160,000 retained. The tool correctly returned REVIEW_REQUIRED (exit 1) even though net change was zero; elapsed 2.569 seconds on this cloud computer. See [sample-report-v010.json](../examples/sample-report-v010.json). Not a benchmark on Mick's hardware or a native Pi-hole build.

## v0.2.0 (2026-12-30)
18 synthetic regression tests pass (10 original, 8 history): mixed FTL ID/text domain storage, case/root-dot normalization, bounded lookback, blocked/allowed/unknown classification, no client data, private 0600 output, unchanged source digest, no overwrite, count/timestamp reconciliation, expected impact flags, empty/stale data, unsupported input, CLI entry points and sample redaction. Real FTL database data was not accessed. See [sample-history-report.json](../examples/sample-history-report.json), generated from synthetic data only. The earlier scale report demonstrates v0.1.0 baseline and is not a v0.2.0 timing benchmark.

## v0.3.0 (2026-12-30)
24 synthetic tests pass. Additional checks cover mixed IPv4/IPv6 IDs and raw text, hidden/unresolved clients, repeated simultaneous requests, detail/aggregate reconciliation, missing schema, opt-in and redaction, device/time filtering, blocked-only third-party requests, report truncation and out-of-window flags. Real Pi-hole/network traffic not accessed; no deployment.

## v0.4.0 (2026-12-31)
33 tests pass: 24 previous and nine builder tests. Synthetic baseline verifies source associations, manual rules, client/group configuration, allow and block membership, private output, strict failure handling and CLI codes. HTTPS transport is mocked, including non-public address rejection, response type/size check and pinned connection behavior. Native Pi-hole equivalence, real external downloads, reload and rollback not verified.

41 total tests passed after isolated activation adapter implementation. Eight mocked tests: container isolation and reload command target, baseline/candidate mismatch, successful workflow, failed reload, failed probe, unknown digest and failed rollback. Docker absent, so no real instance tested.

## Layout compatibility

The package suite checks that `gravityguard.core.LABEL` references the snapshot validator and `python3 -E tests/test_history.py` runs without relying on PYTHONPATH.

## Interrupted sandbox swap (GU-009)

`python3 -m unittest tests.test_interrupted_swap -v` runs the activation CLI entry function and real Sandbox commands against an in-memory Docker command model with synthetic SQLite bytes. It checks timeout before and after the move, recoverable Ctrl-C, unknown active digests, corrupt backup rejection and a restored file with incorrect DNS state. Verified failures return exit 2 without success JSON; rollback requires the approved original digest and original DNS answer. The original files remain unchanged, temporary candidate/restore paths are removed, and the backup is retained.

This models command outcomes, not actual Docker cancellation, Pi-hole reload semantics, process death or persistence across restarts. A timeout may leave an in-flight Docker exec; no atomic recovery guarantee is made. Hard process termination, daemon loss and concurrent writers remain outside the prototype's verified behavior. Do not deploy to a live server.

## HTTPS response framing (GU-011)

Run `python3 -m unittest tests.test_http_truncation -v` to exercise the real Python HTTP body reader with synthetic wire responses inside the candidate builder. The cases cover complete and short Content-Length bodies, complete and interrupted chunked bodies, close-delimited responses, conflicting framing and unsupported transfer encodings. The checks require exact source membership on success, unchanged original bytes and directory contents on failure, and no later source request after a failed second feed.

Remote feeds must declare a positive Content-Length or use chunked transfer encoding, not both. Close-delimited responses are rejected even when they contain valid domains. This deliberately excludes some otherwise legitimate HTTP feeds. HTTP framing does not establish publisher-side completeness, and these tests do not exercise TLS or real network interruption.

## Local source inventory

Run `python3 -m unittest tests.test_source_review -v` for synthetic manifest, strict parsing, membership and overlap checks. See [source review](source-review.md) for a reproducible CLI fixture and provider eligibility gates. No actual provider contents or Pi-hole data are required. Large-feed performance and real provider freshness remain unverified.
