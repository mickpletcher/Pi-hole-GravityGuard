"""Pinned Pi-hole Core schema identities, not claims about the installed FTL binary."""
import hashlib
import json

from .snapshots import AuditError

CORE = "6.7"
REVISION = "f961c0b318cbfdb2e3e628e2f60c35952a915968"
SCHEMA_SHA256 = "e068c931bcc2600438b63479fcd4f2a8d57d94b7c492b83da740459abb07e788"
# Upstream template before and after gravity.sh creates its two lookup indexes.
CATALOGS = {
    "dcd3b0ef64bfe3ba2ec1f64f8a0592be4a4b1d445a78cba09c675fd620b20116",
    "26041ef93647ae994fdd91cd80d649f75f6740b9b8ed3d80775b5e761a25f84c",
}


def match_catalog(db, core):
    if core != CORE:
        raise AuditError("Unsupported Pi-hole Core target")
    rows = db.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master "
        "WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name"
    ).fetchall()
    fingerprint = hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()
    if fingerprint not in CATALOGS:
        raise AuditError("Unrecognized Pi-hole schema; no migration attempted")
    if db.execute("SELECT value FROM info WHERE property='version'").fetchall() != [('21',)]:
        raise AuditError("Expected Pi-hole gravity schema version 21")
    return {"core_target": CORE, "gravity_version": 21, "core_revision": REVISION,
            "catalog_sha256": fingerprint}
