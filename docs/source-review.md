# Offline source review (not a production blocklist)

The initial registry is a research inventory, not a list of activated sources. No
provider content is bundled, downloaded automatically, or redistributed. A
`review` entry permits an explicit local exact-domain preview only. A `hold`
entry cannot be selected. Neither status implies that a provider is safe,
complete, current, licensed for redistribution, or approved for activation.

## Provider evidence (reviewed 2026-12-31)

| Provider | Official evidence | Remaining gate |
| --- | --- | --- |
| HaGeZi | [Legacy formats and documented links](https://github.com/hagezi/dns-blocklists-legacy); [license and limitations](https://github.com/hagezi/dns-blocklists) | Hold: repository inaccessible on December 31; reported GitHub interruption. Verify identity, endpoint and freshness before enabling; no automatic mirror fallback. Exact hostnames do not cover dynamic subdomains. |
| OISD | [Download selection](https://oisd.nl/downloads) | Verify format-specific URL, matching semantics and terms; no guessed endpoint. |
| StevenBlack | [Hosts repository](https://github.com/StevenBlack/hosts), [MIT license](https://github.com/StevenBlack/hosts/blob/master/license.txt) | Validate upstream component terms and sinkhole-only hosts adapter, including local aliases. |
| URLhaus | [Community API](https://urlhaus.abuse.ch/api/) | Authenticated hostfile, fair use, secret handling and hosts support; never store key-bearing URLs. |
| Phishing Army | [Downloads and publication manifest](https://www.phishing.army/downloads/) | [Canonical manifest](https://www.phishing.army/download/phishing-army-manifest.json) and [usage terms](https://www.phishing.army/license/) retrieved December 31. Feed bytes still unverified; upstream data rights remain separate. |
| ThreatFox | [Community API](https://threatfox.abuse.ch/api/) | Auth-Key, typed domain IOC filtering, expiry and fair use. |
| The Block List Project | [Repository](https://github.com/blocklistproject/Lists) | Archived October 27, 2026; Unlicense, but freshness not established. |
| AdGuard DNS filter | [Official project and GPL-3.0 license](https://github.com/AdguardTeam/AdGuardSDNSFilter) | Requires ad-block syntax; do not flatten suffixes or exceptions. |

The Phishing Army manifest generated 2026-12-31T14:01:26Z reported 147001 entries and all nine source statuses OK. The canonical domains file was listed as 3188561 bytes, SHA-256 `8e5b0794060436e0e4e52ab9a882e88ebb8f612f0731e9b785d11696179f76f9`. This is historical publisher evidence, not an approved download or permanent manifest; retrieve a fresh manifest and independently check the downloaded bytes and count before review. No source data is redistributed here.

## Reproduce entirely offline

From the repository root:

```sh
python3 -m unittest tests.test_source_review -v
python3 -m unittest discover -s tests -v
python3 -m gravityguard.source_review --help
```

The tests use fictitious .test names. To exercise the CLI without any provider
download, create a private scratch directory and write synthetic data, registry
and manifest using the following script (Python 3.11+):

```sh
umask 077
mkdir -m 700 ./source-review-demo
python3 - <<'PY'
import hashlib, json
from pathlib import Path
root = Path("source-review-demo")
feeds = root / "feeds"
feeds.mkdir()
entries = {"a": b"alpha.test\nshared.test\n", "b": b"bravo.test\nshared.test\n"}
registry, manifest = [], []
for key, raw in entries.items():
    (feeds / (key + ".txt")).write_bytes(raw)
    registry.append({"id": key, "format": "domains", "status": "review"})
    manifest.append({"id": key, "sha256": hashlib.sha256(raw).hexdigest(), "min_unique": 2})
for name, rows in (("registry", registry), ("manifest", manifest)):
    (root / (name + ".json")).write_text(json.dumps({"version": 1, "sources": rows}))
PY
python3 -m gravityguard.source_review \
  --registry ./source-review-demo/registry.json \
  --manifest ./source-review-demo/manifest.json \
  --source-dir ./source-review-demo/feeds
```

Expected: two sources, four memberships, three distinct names, one shared name,
one exclusive name per source. This is an aggregate report, not a candidate
database or a generated blocklist. Exit 0 means successful local review; exit 2
means rejected input and no report.

For actual local review, stage only explicitly selected plain-domain feeds
as `<source-id>.txt` in a private directory. Independently verify publisher
identity, terms, expected SHA-256, expected minimum unique entries and freshness
before constructing the version-1 manifest. Do not derive a "trusted" digest
from a suspect or partial download; the synthetic example deliberately uses
self-generated data only. No automatic fallback to cached or alternate feeds.
A held or unknown provider, missing file, changed bytes, invalid syntax, or
count below the manifest minimum rejects the whole review.

Reports contain aggregate counts, source IDs and hashes, not domain samples
or URLs. The SQLite scratch database is private and deleted after review;
hard interruption may leave temporary files. Run under a non-root account
with adequate local disk space. The existing builder uses separately staged,
URL-hash-named files and a stable baseline snapshot. This inventory does not
change those associations, copy provider data into a Pi-hole database, create
an effective DNS policy, or imply that an omitted source is unnecessary.
Pairwise overlap is not measured threat coverage; performance on large feeds
and native matching behavior still need verification.

## Home test gate

Keep each server separate. Record installed Core/FTL versions and schema,
create a consistent standalone gravity backup in a private directory and
verify hashes before any preview. Run comparison against an isolated candidate
using the existing builder instructions in docs/usage.md. Stop if schema is
unsupported, audit rejects inputs, feed identity/freshness is unresolved, or
coverage loss is unexplained. Run native DNS/reload/rollback only on a disposable
version-matched fixture; production activation requires separate authorization.
No home-server data belongs in GitHub or CI artifacts.
