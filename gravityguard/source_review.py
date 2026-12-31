"""Review-only local feed inventory; no downloads, DNS changes or publication."""
import argparse
import hashlib
import json
import re
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

from .build_candidate import MAX_SOURCES, load_file, parse_rows
from .snapshots import AuditError, file_stamp

_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}", re.ASCII)
_SHA = re.compile(r"[0-9a-f]{64}", re.ASCII)
_MAX_JSON = 1024 * 1024


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AuditError("Duplicate JSON key")
        result[key] = value
    return result


def _read_json(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise AuditError("Expected a regular JSON file")
    before = file_stamp(path)
    with path.open("rb") as stream:
        raw = stream.read(_MAX_JSON + 1)
    if len(raw) > _MAX_JSON or file_stamp(path) != before:
        raise AuditError("JSON input changed or exceeded size limit")
    try:
        return json.loads(raw, object_pairs_hook=_object)
    except (UnicodeError, ValueError, RecursionError):
        raise AuditError("Malformed JSON input") from None


def _records(document):
    if (not isinstance(document, dict) or type(document.get("version")) is not int
            or document["version"] != 1 or not isinstance(document.get("sources"), list)
            or not 1 <= len(document["sources"]) <= MAX_SOURCES):
        raise AuditError("Invalid source document version or size")
    records = {}
    for row in document["sources"]:
        if (not isinstance(row, dict) or not isinstance(row.get("id"), str)
                or not _ID.fullmatch(row["id"]) or row["id"] in records):
            raise AuditError("Invalid or duplicate source ID")
        records[row["id"]] = row
    return records


def review(registry_path, manifest_path, source_dir):
    """Count exact memberships from explicit, hash-pinned local inputs only."""
    registry = _records(_read_json(registry_path))
    manifest = _records(_read_json(manifest_path))
    directory = Path(source_dir)
    if directory.is_symlink() or not directory.is_dir():
        raise AuditError("Expected a regular source directory")
    for row in registry.values():
        if row.get("status") not in ("review", "hold") or row.get("format") not in (
                "domains", "hosts", "pending", "adblock"):
            raise AuditError("Invalid registry status or format")
    # Validate all selections before opening any feed; hold is never implicit approval.
    for sid, row in manifest.items():
        source = registry.get(sid)
        if not source or source["status"] != "review" or source["format"] != "domains":
            raise AuditError(f"Source {sid} is not eligible for exact-domain local review")
        if (set(row) != {"id", "sha256", "min_unique"}
                or not isinstance(row["sha256"], str) or not _SHA.fullmatch(row["sha256"])
                or type(row["min_unique"]) is not int or row["min_unique"] < 1):
            raise AuditError(f"Invalid integrity manifest for source {sid}")
    with tempfile.TemporaryDirectory(prefix="gravityguard-feed-review-") as tmp:
        with closing(sqlite3.connect(Path(tmp) / "membership.db")) as db:
            db.execute("CREATE TABLE membership(domain TEXT NOT NULL, source TEXT NOT NULL, "
                       "PRIMARY KEY(domain,source)) WITHOUT ROWID")
            db.execute("CREATE INDEX by_source ON membership(source,domain)")
            results = []
            for sid, row in sorted(manifest.items()):
                try:
                    raw = load_file(directory, sid)
                    sha = hashlib.sha256(raw).hexdigest()
                    if sha != row["sha256"]:
                        raise AuditError("SHA-256 mismatch")
                    db.executemany("INSERT OR IGNORE INTO membership VALUES (?,?)",
                                   ((name, sid) for (name,) in parse_rows(raw)))
                    count = db.execute("SELECT count(*) FROM membership WHERE source=?", (sid,)).fetchone()[0]
                    if count < row["min_unique"]:
                        raise AuditError("Unique entry count below manifest minimum")
                    results.append({"id": sid, "sha256": sha, "unique_entries": count})
                    db.commit()
                except (AuditError, OSError, ValueError, sqlite3.Error) as error:
                    reason = str(error) if isinstance(error, AuditError) else type(error).__name__
                    raise AuditError(f"Source {sid} failed: {reason}") from None
            db.execute("CREATE TEMP TABLE frequency AS SELECT domain,count(*) AS n "
                       "FROM membership GROUP BY domain")
            db.execute("CREATE UNIQUE INDEX temp.frequency_domain ON frequency(domain)")
            for row in results:
                row["exclusive_entries"] = db.execute(
                    "SELECT count(*) FROM membership m JOIN frequency f USING(domain) "
                    "WHERE m.source=? AND f.n=1", (row["id"],)).fetchone()[0]
            shared = {(a,b): n for a,b,n in db.execute(
                "SELECT a.source,b.source,count(*) FROM membership a JOIN membership b "
                "ON a.domain=b.domain AND a.source<b.source GROUP BY a.source,b.source")}
            ids = sorted(manifest)
            pairs = [{"a": a, "b": b, "shared_entries": shared.get((a,b), 0)}
                     for i,a in enumerate(ids) for b in ids[i+1:]]
            union = db.execute("SELECT count(*) FROM frequency").fetchone()[0]
            multi = db.execute("SELECT count(*) FROM frequency WHERE n>1").fetchone()[0]
            return {"state": "LOCAL_REVIEW_ONLY", "live_activation": False,
                    "sources": results, "not_selected": sorted(set(registry)-set(manifest)),
                    "union_entries": union, "shared_by_multiple_sources": multi,
                    "total_memberships": sum(r["unique_entries"] for r in results),
                    "pairwise_overlap": pairs,
                    "limits": ["Selected local files only; not complete provider coverage.",
                               "Hashes establish correspondence to the supplied manifest, not authenticity or freshness.",
                               "Exact names only; counts do not establish effective policy or threat protection."]}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m gravityguard.source_review", description=__doc__)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--source-dir", required=True)
    args = parser.parse_args(argv)
    try:
        result = review(args.registry, args.manifest, args.source_dir)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (AuditError, OSError, ValueError, sqlite3.Error) as error:
        reason = str(error) if isinstance(error, AuditError) else type(error).__name__
        print(f"GravityGuard: source review rejected: {reason}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
