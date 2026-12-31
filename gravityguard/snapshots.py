"""Read-only SQLite snapshot guards and gravity queries."""
import hashlib
import ipaddress
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path

REQUIRED = {
    "gravity": {"domain", "adlist_id"},
    "adlist": {"id", "address", "type", "enabled", "status"},
    "adlist_by_group": {"adlist_id", "group_id"},
    "group": {"id", "name", "enabled"},
}

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)

class AuditError(Exception):
    pass

def exact(value):
    """Match conventional ASCII DNS names; raw spellings are compared as stored."""
    if not isinstance(value, str) or len(value) > 253 or "." not in value:
        return False
    if not all(LABEL.fullmatch(part) for part in value.split(".")):
        return False
    try:
        ipaddress.ip_address(value)
        return False
    except ValueError:
        return True

def file_stamp(path):
    st = path.stat()
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def sidecars(path):
    return any(Path(str(path) + suffix).exists() for suffix in ("-wal", "-shm", "-journal"))

@contextmanager
def snapshot(filename, schema=REQUIRED):
    path = Path(filename).expanduser().resolve(strict=True)
    if not path.is_file() or sidecars(path):
        raise AuditError("Input must be a standalone database snapshot without journal/WAL/SHM files.")
    before = file_stamp(path)
    sha = digest(path)
    con = sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON")
        # Only ordinary tables, not arbitrary views or virtual tables.
        for table, columns in schema.items():
            row = con.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            if not row or not re.match(r"CREATE\s+TABLE\b", row[0] or "", re.I):
                raise AuditError(f"Unsupported gravity schema: missing ordinary table {table}")
            present = {r[1] for r in con.execute(f'PRAGMA table_info("{table}")')}
            if not columns <= present:
                raise AuditError(f"Unsupported gravity schema: {table} missing {sorted(columns-present)}")
        if con.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise AuditError("SQLite quick_check failed")
        yield con, sha
    finally:
        con.close()
        if sidecars(path) or file_stamp(path) != before or digest(path) != sha:
            raise AuditError("Snapshot changed during audit; use stable standalone copies.")

def groups(con):
    return {str(name): bool(enabled) for name, enabled in con.execute('SELECT name,enabled FROM "group"')}

def sources(con):
    # A list ID can be reassigned between snapshots. Match by URL hash, never expose credentials in URLs.
    result = {}
    rows = con.execute("""SELECT a.address,a.enabled,a.status,a.type,
                    (SELECT count(*) FROM gravity g WHERE g.adlist_id=a.id)
                    FROM adlist a WHERE a.type=0""")
    for address, enabled, status, typ, count in rows:
        key = hashlib.sha256(str(address).encode()).hexdigest()
        if key in result:
            raise AuditError("Duplicate blocklist addresses in a snapshot")
        result[key] = {"enabled": bool(enabled), "status": status, "stored_rows": count}
    return result

def ordered(con, group=None):
    # Core 6.7 vw_gravity retains unassigned lists in the global union.
    # An unassigned source has no named group, not even Default.
    where = ("(ag.group_id IS NULL OR gr.enabled=1)" if group is None
             else "gr.enabled=1 AND gr.name=?")
    query = """SELECT DISTINCT g.domain COLLATE BINARY FROM gravity g
        JOIN adlist a ON a.id=g.adlist_id
        LEFT JOIN adlist_by_group ag ON ag.adlist_id=a.id
        LEFT JOIN "group" gr ON gr.id=ag.group_id
        WHERE a.enabled=1 AND a.type=0 AND """ + where + " ORDER BY 1"
    for (domain,) in con.execute(query, () if group is None else (group,)):
        if not isinstance(domain, str):
            raise AuditError("Invalid non-text domain in gravity")
        yield domain
