# Pi-hole-GravityGuard

[![Unit tests and README sync](https://github.com/mickpletcher/Pi-hole-GravityGuard/actions/workflows/readme.yml/badge.svg?branch=main&event=push)](https://github.com/mickpletcher/Pi-hole-GravityGuard/actions/workflows/readme.yml?query=branch%3Amain+event%3Apush)
[![Offline Pi-hole schema and Docker tests](https://github.com/mickpletcher/Pi-hole-GravityGuard/actions/workflows/schema.yml/badge.svg?branch=main&event=push)](https://github.com/mickpletcher/Pi-hole-GravityGuard/actions/workflows/schema.yml?query=branch%3Amain+event%3Apush)
[![MIT license](https://img.shields.io/github/license/mickpletcher/Pi-hole-GravityGuard)](./LICENSE)

Compare Pi-hole v6 blocklists before changing DNS. See which domains would disappear, investigate a device's DNS queries and build a separate candidate database without running `pihole -g`.

> **Prototype:** Use standalone snapshots only. Activation and rollback are experimental and limited to a disposable Docker fixture. They have not been verified on a running Pi-hole.

[Project map](project-map.md) · [Synthetic reports](examples/README.md)

<!-- gravityguard:usage:start -->
## Quick start

Use Python 3.11 or newer. The offline tools use only the standard library.

```sh
git clone https://github.com/mickpletcher/Pi-hole-GravityGuard.git
cd Pi-hole-GravityGuard
python3 -m unittest discover -s tests
python3 -m gravityguard --help
```

The tests use synthetic data. No Pi-hole connection is needed.
Run module commands from the repository root. No installation is required.
The original five root scripts remain compatibility launchers. For example,
`python3 gravityguard.py --help` still runs the same comparison command.

| Goal | What to use |
| --- | --- |
| Compare two snapshots | `python3 -m gravityguard` reports removals and additions separately. |
| Investigate a failed stream | Collect detailed history, then filter with `python3 -m gravityguard.troubleshoot` by device and time. |
| Preview a refresh | `python3 -m gravityguard.build_candidate` writes a new database without touching DNS. |
| Review initial source feeds | `python3 -m gravityguard.source_review` reports local, hash-pinned exact-domain overlap; see [offline source review](docs/source-review.md). |
| Exercise rollback | `python3 -m gravityguard.activate_candidate` is for isolated test containers only. |

**Example:** If a TV fails to start a stream, note its IP and the time. Use the device troubleshooting example below with a window spanning the failure. Compare all queries with a second run using `--blocked-only`. Third-party domains may matter, but a matching timestamp alone isn't a reason to allow a domain. Keep the results private.

## Compare two snapshots

```sh
python3 -m gravityguard --current current.db --candidate candidate.db
python3 -m gravityguard --current current.db --candidate candidate.db --max-loss-percent 5 --max-loss-count 10000 --protect known-threat.example
python3 -m unittest discover -s tests -v
```

Use two stable **standalone copies** of the SQLite gravity database (e.g. an authorized SQLite online backup of the baseline, then a separately built database from an isolated Pi-hole). Do not point the tool at a live database. A database copied with an ordinary file copy during a write may be inconsistent; don't rely on such a copy. The tool refuses snapshots with journal/WAL/SHM sidecars, checks schema and SQLite integrity, opens them read-only, and verifies input file hashes before and after processing. The comparison command never invokes Pi-hole, fetches URLs, or changes DNS configuration.

Keep output local; JSON is written to stdout. By default, exact domain samples are omitted and list URLs are replaced by SHA-256 fingerprints; **group names** are still included. `--sample-limit` opts into domain samples. Protected-domain arguments may be visible to other local users via process listings. Do not share unredacted output if it contains sensitive policy details.

## Reading the report
- `global`: distinct conventional lower-case DNS-name entries from enabled blocklists assigned to at least one enabled group. Entries shared between lists count once.
- `groups`: the same comparison for each named group (not each client).
- `sources`: stored row counts and Pi-hole status for each blocklist, matched by URL fingerprint rather than database IDs.
- `alerts`: count/percentage loss, protected entries removed, enabled sources/groups disabled or missing, unsuccessful/unknown candidate fetch status, non-exact entries, or an empty baseline.
- Exit **0**: no configured threshold violations found; not a safety clearance. Exit **1**: review required. Exit **2**: invalid input or audit failure.

Defaults (more than 10% removal or more than 100,000 removed entries) are provisional operator thresholds, not Pi-hole standards. The percentage considers removals rather than the net count. Additions never cancel removals. Changing the thresholds is not evidence of safety.

Limitations: this compares stored entries and does not implement runtime policy precedence (allowlists, manual rules, antigravity, regex/ABP, CNAMEs, DNS resolver behavior or client membership unions). An unchanged exact entry may still no longer be blocked at runtime. Unrecognized entry syntax is flagged for separate review. Database format assumptions reference the official [Pi-hole domain database](https://docs.pi-hole.net/database/domain-database/) and [group management](https://docs.pi-hole.net/database/domain-database/groups/) documentation. The implementation is tested with synthetic schema fixtures only; native Pi-hole deployment is future work.

## Planned
A sandbox candidate builder using the official Pi-hole version, complete rule coverage, local query-impact replay with anonymized or synthetic test data, and a human-reviewed one-node canary. No production integration until tested. See the requirements in the docs directory and future-upgrades.md at the repository root.

## Local network history (optional, v0.2.0)

Pi-hole's [FTL query database](https://docs.pi-hole.net/database/query-database/) records DNS lookups. On the Pi-hole host, prepare a consistent standalone **backup snapshot** of its configured FTL database. Do not use a raw file copy of a running WAL-mode database. Keep snapshots and the derived observation files in a private directory. Example offline operation:

```sh
python3 -m gravityguard.collect_history --ftl-snapshot ftl-snapshot.db --output observations.db --days 30
python3 -m gravityguard --current current.db --candidate candidate.db --history observations.db
```

The separate database records one row per conventional DNS name in the selected lookback window: total query count, forwarded/cached count (FTL statuses 2, 3, 17), blocked count (documented blocked statuses), other/unknown count, and earliest/latest observation. In default aggregate mode, it projects only domain, timestamp and status from the official query-storage/domain linking tables; it does **not** collect client IPs, individual query records, upstreams, or URLs. The optional detailed mode below records individual client IPs and queries instead, alongside the aggregate table. It normalizes ordinary DNS names to lower case, strips one trailing root dot and counts omitted nonconventional/hidden names. An observation is a DNS lookup, **not** proof anyone visited a website. A previously allowed query does not prove the domain is benign.

On each comparison, the tool counts added exact block entries previously queried/allowed and removed exact block entries formerly queried/blocked. It flags overlap with previously allowed or blocked queries even below numerical loss thresholds. The optional samples rank impacted names by query volume, with historical counts and last-seen timestamp. Without sample opt-in, only aggregate counts and window metadata leave the process. Group-level observations are site-wide context, not attribution to a particular group or a prediction of effective DNS rules.

The collector writes only a new owner-readable/writable (0600) SQLite file, never replaces an existing one, and does not modify its source database. Rebuild a fresh named database from the latest consistent backup when you need updated evidence; choose an explicit retention policy for old snapshots/derived files. No scheduled import, production deployment, log enablement, domain probes, or remote telemetry. The tool flags missing usable history or data older than the configured `--history-max-age-hours` (48 hours default). The absence of hits is not evidence of safety: logs may be incomplete, hidden, disabled, or from a different network. Keep each site's history separate and verify that the snapshot came from the intended site.

History query counts are a practical way to prioritize human review, never a reason to automatically allow or block a domain. Native integration and performance remain unverified.

## Device troubleshooting (optional, v0.3.0)

Enable detailed history explicitly when collecting from a consistent local FTL backup:

```sh
python3 -m gravityguard.collect_history --ftl-snapshot ftl-snapshot.db --output observations-detailed.db --days 30 --include-client-history
python3 -m gravityguard.troubleshoot --history observations-detailed.db --client-ip 192.168.0.123 --start 2026-12-30T18:00:00-05:00 --end 2026-12-30T18:10:00-05:00
```

Example address and times are fictional. Reproduce a problem, record the client IP and local time, then inspect a fresh snapshot taken after Pi-hole has flushed its query records. Add `--blocked-only` to isolate blocked DNS requests. The time interval is start-inclusive/end-exclusive, time zone must be explicit, the range is at most 24 hours, and the results are chronological. Default row limit is 1,000; raise `--limit` up to 100,000 or narrow the time range if truncated. The report flags a window outside snapshot coverage, and counts events without a known IP separately.

The local SQLite `query_events` table stores a separate row for each included conventional domain lookup: normalized domain, client IPv4/IPv6 address (or NULL when missing/hidden), UTC Unix timestamp, original FTL status, and allowed/blocked/other category. Repeated requests at the same timestamp are retained individually. FTL client integer IDs resolve through the documented `client_by_id.ip` column; legacy text addresses also work. Invalid/hidden addresses are not guessed. Indexes support domain/time and IP/time filtering. The existing aggregate audit remains compatible and does not output device IPs or individual event rows.

In an example Prime Video playback failure, inspect the TV's observed requests for that interval, including CDN/authentication/ad-service domains, and review the blocked rows one at a time. The tool cannot establish which application requested a domain, whether a connection succeeded, or which CNAME target triggered a block. It cannot see DNS bypassing Pi-hole, cached requests not logged, or a different Pi-hole's records. An address may represent a router or shared client, and DHCP can reassign addresses. A blocked entry is not automatically safe to allow. No allowlist, firewall, DNS, or live logging settings are changed.

Detailed history is sensitive personal network data: use only on authorized networks, inform affected users as appropriate, store the 0600 database and FTL snapshots in a private local directory, and do not upload or share the troubleshooting JSON. Each import is an immutable rolling-window snapshot (30 days default; configurable 1–366); remove old derived databases and backups under your chosen retention policy. Refresh and retention are not yet automated. Native Pi-hole integration remains untested.

## Independent candidate updater (v0.4.0, review-only)

`python3 -m gravityguard.build_candidate` can construct a new candidate without running `pihole -g`, executing Pi-hole, or needing its web interface. It takes a **consistent standalone backup** of the current gravity database, not the live database. Run under a non-root account in a private staging directory. Two input modes:

```sh
# Offline: put trusted source contents in feeds/<sha256-of-configured-URL>.txt.
python3 -m gravityguard.build_candidate --current current-snapshot.db --source-dir feeds --output candidate-001.db --history observations.db

# Online: opt in to trusted public HTTPS hosts; repeat for every configured host.
python3 -m gravityguard.build_candidate --current current-snapshot.db --allow-host raw.githubusercontent.com --output candidate-002.db --history observations.db
```

The online example uses a placeholder source host only; it fails if another enabled host is not explicitly permitted. It validates TLS, pins a resolved public address, disallows redirects, proxies and URL credentials, accepts only uncompressed plain-text/octet-stream 200 responses, and limits individual source size. Native HTTPS against public services was not tested in this environment. Offline files have unverified freshness (status 0). All enabled sources must succeed; no silent fallback, empty list, partial publish or overwrite. Input source URLs are fingerprinted in reports. Source directory files are named by SHA-256 of the exact URL as stored in adlist.address, UTF-8 encoded.

This prototype implements **one conventional ASCII exact domain per line** with blank lines and # comments; it does not support hosts-format entries, ABP patterns, compressed feeds, authenticated URLs, or other syntax. Unsupported entries abort the build, rather than silently disappearing. It clones the source SQLite schema and data, clears both subscribed block/allow membership tables, inserts deduplicated entries per source ID, preserves group/client/manual-domain policy, and verifies configuration and SQLite integrity. It tracks counts, source digests and fetch status, then runs the existing audit against the immutable baseline and optional history. The audit cannot yet model effective allowlist/regex/CNAME policies; enabled subscribed allowlists always require policy review. Exit 0 means no configured audit warnings, exit 1 means staged candidate with warnings, exit 2 means build rejected (no candidate). **Every result is review-only.**

### Isolated Core 6.7 build (schema 21)

Prepare a **private staging directory** with only a standalone copy named
`snapshot.db` and a `feeds/` subdirectory as described above. Never point this
at a live Pi-hole directory. From the repository root, as a non-root user:

```sh
docker pull python:3.12-slim
sh tools/isolated_build.sh ./staging ./new-output
```

The launcher requires local Docker, disables container networking, mounts
inputs read-only and writes only to a newly created output directory and
ephemeral scratch space. Inspect the JSON and exit code before using
`new-output/candidate.db`. Docker or setup errors are not review verdicts.
A failed run can leave an empty directory; choose a fresh path to retry.

The launcher passes `--pihole-core 6.7`. That flag alone enforces offline
sources, version and exact catalog checks, not container isolation. Without
the flag the original generic preview remains available (`schema_match: null`).
The supported catalog is the [upstream template](https://github.com/pi-hole/pi-hole/blob/f961c0b318cbfdb2e3e628e2f60c35952a915968/advanced/Templates/gravity.db.sql)
with either neither or both native membership indexes. Migrated or customized
layouts may be rejected even at version 21. No automatic migration, installed
version detection, native FTL parity or activation is implied.

### Future activation and timing

The documented Pi-hole v6 `pihole reloadlists` mechanism / FTL real-time signal 0 reopens the gravity database and clears its blocking-decision cache without flushing the ordinary DNS cache. Once a validated and approved database has been safely activated, subsequent queries reaching FTL can use the new rules. Already cached client-side DNS responses and open connections can persist. See [FTL signals](https://docs.pi-hole.net/ftldns/signals/) and [group examples](https://docs.pi-hole.net/group_management/example/).

A production activator must be tested against a pinned native Pi-hole version, coordinate with existing update and admin writers, recheck baseline immediately before switch, preserve ownership/permissions, verify an actual query before and after reload, and restore the previous database and reload on failure. Do not disable the native schedule or modify live databases using this prototype. No production activation, daemon, or scheduled task is included. The builder supports unattended invocation in a future scheduler but has no installer/service yet.

### Experimental sandbox activation adapter

`python3 -m gravityguard.activate_candidate` implements the activation sequence for a **disposable isolated Docker test fixture only**. It is intentionally not a production switch. It verifies container identity, a dedicated label `org.gravityguard.sandbox=true`, disconnected network mode, running state, no mounts, no privileged/host namespaces, and no added capabilities or attached devices. Use a version-pinned Pi-hole test image prepared with synthetic local DNS records, dig, no scheduled/admin writes, and no host mounts. The currently available computer has no Docker or native Pi-hole executable; the adapter has not been tested against a running container.

After reviewing the exact baseline/candidate digests, use a synthetic changed `.test` name for which the isolated DNS fixture has known before and after answers:

```sh
python3 -m gravityguard.activate_candidate --sandbox-container dedicated-test-fixture \
  --candidate candidate-001.db \
  --approved-current-sha256 BASELINE_SHA256 \
  --approved-candidate-sha256 CANDIDATE_SHA256 \
  --test-domain play.example.test --before 192.0.2.10 --after 0.0.0.0
```

Replace the placeholder IDs and answers with reviewed fixture evidence. The source baseline hash must match the standalone database in the fixture byte-for-byte. The adapter checks the baseline DNS answer, copies the candidate separately, preserves database ownership/mode, verifies the rollback copy and source digest, swaps the staged file in the same directory, uses `pihole reloadlists` (not `pihole -g`), and checks the active digest and expected DNS response. On a known failed activation it restores the verified backup and reloads, then checks the original digest and answer. Unknown active digests are never blindly overwritten; failures are reported for manual inspection. It retains the rollback copy in the disposable fixture. Explicit hash approval is for isolated testing, not proof of production safety. No household server, live data, or native scheduler was changed.

Eight additional synthetic/mocked tests cover isolated-container checks, the reload command, successful activation, failed reload/DNS verification, rollback failure and unapproved/unknown digests. The adapter relies on an exclusive, disposable fixture, and is not safe for concurrent production writers; validate interruption recovery, version parity, and actual DNS behavior before any production use.

## Command reference

### python3 -m gravityguard.activate_candidate

```text
usage: python3 -m gravityguard.activate_candidate [-h] --sandbox-container
                                                  SANDBOX_CONTAINER --candidate
                                                  CANDIDATE --approved-current-sha256
                                                  APPROVED_CURRENT_SHA256
                                                  --approved-candidate-sha256
                                                  APPROVED_CANDIDATE_SHA256
                                                  --test-domain TEST_DOMAIN --before
                                                  BEFORE --after AFTER

Experimental activation in a dedicated, disconnected Pi-hole Docker test container only.

options:
  -h, --help            show this help message and exit
  --sandbox-container SANDBOX_CONTAINER
  --candidate CANDIDATE
  --approved-current-sha256 APPROVED_CURRENT_SHA256
  --approved-candidate-sha256 APPROVED_CANDIDATE_SHA256
  --test-domain TEST_DOMAIN
  --before BEFORE
  --after AFTER
```

### python3 -m gravityguard.build_candidate

```text
usage: python3 -m gravityguard.build_candidate [-h] --current CURRENT --output OUTPUT
                                               (--source-dir SOURCE_DIR | --allow-host ALLOW_HOST)
                                               [--pihole-core {6.7}] [--history HISTORY]
                                               [--max-loss-percent MAX_LOSS_PERCENT]
                                               [--max-loss-count MAX_LOSS_COUNT]

Independently build a review-only Pi-hole gravity candidate from a stable snapshot.

options:
  -h, --help            show this help message and exit
  --current CURRENT
  --output OUTPUT       new candidate path; never active gravity.db
  --source-dir SOURCE_DIR
                        directory of files named by SHA-256 of each configured URL plus
                        .txt
  --allow-host ALLOW_HOST
                        fetch only explicitly approved public HTTPS hosts; repeatable
  --pihole-core {6.7}   require pinned Core schema and offline sources
  --history HISTORY
  --max-loss-percent MAX_LOSS_PERCENT
  --max-loss-count MAX_LOSS_COUNT
```

### python3 -m gravityguard.collect_history

```text
usage: python3 -m gravityguard.collect_history [-h] --ftl-snapshot FTL_SNAPSHOT --output
                                               OUTPUT [--days DAYS]
                                               [--include-client-history]
                                               [--as-of AS_OF]

Collect DNS history from an offline Pi-hole FTL snapshot into a private local SQLite
file.

options:
  -h, --help            show this help message and exit
  --ftl-snapshot FTL_SNAPSHOT
  --output OUTPUT       new output SQLite file; never overwritten
  --days DAYS
  --include-client-history
                        opt in to private per-query client IP and UTC timestamp records
  --as-of AS_OF         UTC Unix timestamp; default current time
```

### python3 -m gravityguard

```text
usage: python3 -m gravityguard [-h] --current CURRENT --candidate CANDIDATE
                               [--max-loss-percent MAX_LOSS_PERCENT]
                               [--max-loss-count MAX_LOSS_COUNT]
                               [--sample-limit SAMPLE_LIMIT] [--history HISTORY]
                               [--history-max-age-hours HISTORY_MAX_AGE_HOURS]
                               [--protect PROTECT]

Read-only Pi-hole v6 gravity snapshot comparison. Standard library only.

options:
  -h, --help            show this help message and exit
  --current CURRENT     stable copy of current gravity.db
  --candidate CANDIDATE
                        stable copy of separately built candidate gravity.db
  --max-loss-percent MAX_LOSS_PERCENT
  --max-loss-count MAX_LOSS_COUNT
  --sample-limit SAMPLE_LIMIT
                        opt into at most 100 domain samples per direction and scope
  --history HISTORY     optional local aggregate observation DB created by python3 -m
                        gravityguard.collect_history
  --history-max-age-hours HISTORY_MAX_AGE_HOURS
  --protect PROTECT     exact domain that must stay present wherever previously present;
                        repeatable
```

### python3 -m gravityguard.source_review

```text
usage: python3 -m gravityguard.source_review [-h] --registry REGISTRY --manifest
                                             MANIFEST --source-dir SOURCE_DIR

Review-only local feed inventory; no downloads, DNS changes or publication.

options:
  -h, --help            show this help message and exit
  --registry REGISTRY
  --manifest MANIFEST
  --source-dir SOURCE_DIR
```

### python3 -m gravityguard.troubleshoot

```text
usage: python3 -m gravityguard.troubleshoot [-h] --history HISTORY --client-ip CLIENT_IP
                                            --start START --end END [--limit LIMIT]
                                            [--blocked-only]

Inspect a private GravityGuard client query-history snapshot by IP and time.

options:
  -h, --help            show this help message and exit
  --history HISTORY
  --client-ip CLIENT_IP
  --start START         ISO 8601 with timezone
  --end END             Exclusive end; ISO 8601 with timezone
  --limit LIMIT
  --blocked-only
```
<!-- gravityguard:usage:end -->

## Maintaining this guide

Edit [the usage guide](docs/usage.md) for new workflows and examples. Run `python3 tools/update_readme.py` with Python 3.12 to refresh this guide and the reference from each packaged argparse command's `--help`. Only the marked section changes. Pull requests check for drift. Each push to main regenerates the section and proposes a documentation PR if needed. Protected branches still require review under repository rules.

For automatic pull requests, enable **Allow GitHub Actions to create and approve pull requests** under Settings → Actions → General. This workflow only proposes changes; it never approves or merges them. If that permission is unavailable, run the refresh command locally and include README.md in your own PR.

## Project history and upgrades

[Changelog](changelog.md) · [Three-tier roadmap](future-upgrades.md) · [Completed upgrades](completed-upgrades.md) · [How to record a completion](docs/lifecycle.md)
