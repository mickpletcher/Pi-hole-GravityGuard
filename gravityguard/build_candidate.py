#!/usr/bin/env python3
"""Independently build a review-only Pi-hole gravity candidate from a stable snapshot."""
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import sqlite3
import ssl
import sys
import tempfile
import time
from contextlib import closing
from urllib.parse import urlsplit
from .core import audit
from .schema_match import CORE, match_catalog
from .snapshots import REQUIRED, AuditError, exact, snapshot, digest, file_stamp, sidecars

SCHEMA = {**REQUIRED,
          "adlist": REQUIRED["adlist"] | {"date_updated","number","invalid_domains","abp_entries"},
          "antigravity": {"domain","adlist_id"}, "info":{"property","value"},
          "domainlist":{"id","type","domain","enabled"},
          "domainlist_by_group":{"domainlist_id","group_id"},
          "client":{"id","ip"}, "client_by_group":{"client_id","group_id"}}
MAX_BYTES = 128 * 1024 * 1024
MAX_SOURCES = 200
POLICY_TABLES = ("group","domainlist","domainlist_by_group","client","client_by_group","adlist_by_group")

def url_hash(url):
    return hashlib.sha256(url.encode("utf-8")).hexdigest()

def checked_url(url, allowed):
    parsed=urlsplit(url)
    if (parsed.scheme!="https" or not parsed.hostname or parsed.hostname not in allowed
        or not exact(parsed.hostname) or parsed.username is not None or parsed.password is not None
        or parsed.port not in (None,443) or parsed.fragment or any(ord(c)<33 or ord(c)>126 for c in url)):
        raise AuditError("Source URL not an explicitly permitted HTTPS host")
    return parsed

def fetch_https(url, allowed):
    """No proxies, redirects, credentials or private-address destinations; pin resolved IP for TLS."""
    p=checked_url(url,allowed)
    addresses=sorted({r[4][0] for r in socket.getaddrinfo(p.hostname,443,type=socket.SOCK_STREAM)})
    if not addresses or any(not ipaddress.ip_address(x).is_global or ipaddress.ip_address(x).is_multicast
                            or ipaddress.ip_address(x).is_reserved for x in addresses):
        raise AuditError("Source hostname did not resolve exclusively to public addresses")
    path=(p.path or "/")+("?" + p.query if p.query else "")
    conn=http.client.HTTPSConnection(p.hostname,443,timeout=30,context=ssl.create_default_context())
    conn._create_connection=lambda _target,timeout,source_address: socket.create_connection(
        (addresses[0],443),timeout,source_address)
    with closing(conn):
        conn.request("GET",path,headers={"Accept":"text/plain, application/octet-stream","Accept-Encoding":"identity",
                                        "User-Agent":"GravityGuard/0.4"})
        with closing(conn.getresponse()) as response:
            if response.status!=200 or response.getheader("Content-Encoding","identity").lower()!="identity":
                raise AuditError("Source did not return an uncompressed HTTP 200")
            media=response.getheader("Content-Type","").split(";",1)[0].strip().lower()
            if media not in ("text/plain","application/octet-stream"):
                raise AuditError("Unsupported source content type")
            raw_length=response.getheader("Content-Length")
            transfer=response.getheader("Transfer-Encoding")
            if transfer is not None:
                if raw_length is not None or transfer.lower()!="chunked" or not response.chunked:
                    raise AuditError("Unsupported or ambiguous source transfer framing")
                length=None
            else:
                if raw_length is None:
                    raise AuditError("Source lacks verifiable HTTP body framing")
                if not raw_length.isascii() or not raw_length.isdecimal():
                    raise AuditError("Source content length invalid or too large")
                length=int(raw_length)
                if not 0<length<=MAX_BYTES:
                    raise AuditError("Source content length invalid or too large")
            deadline=time.monotonic()+120
            data=bytearray()
            while True:
                if time.monotonic()>deadline:
                    raise AuditError("Source download exceeded time limit")
                chunk=response.read(65536)
                if not chunk:
                    break
                data.extend(chunk)
                if len(data)>MAX_BYTES:
                    raise AuditError("Source exceeded byte limit")
            if length is not None and len(data)!=length:
                raise AuditError("Source length did not reconcile")
            return bytes(data)

def load_file(directory, key):
    path=directory/(key+".txt")
    if path.is_symlink() or not path.is_file():
        raise AuditError("Missing regular source file")
    before=file_stamp(path)
    with path.open("rb") as f:
        data=f.read(MAX_BYTES+1)
    if file_stamp(path)!=before or len(data)>MAX_BYTES:
        raise AuditError("Source changed or exceeded byte limit")
    return data

def parse_rows(raw):
    """Strict subset: conventional exact DNS names, one per line; blank/comment lines."""
    if not raw or len(raw)>MAX_BYTES:
        raise AuditError("Empty or oversized source")
    try:
        decoded=raw.decode("utf-8-sig")
    except UnicodeError:
        raise AuditError("Unsupported source encoding") from None
    for index,line in enumerate(decoded.splitlines(),1):
        stripped=line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Only exact domain syntax is supported. Do not silently remove patterns, hosts, HTML or other rules.
        name=stripped.lower().removesuffix(".") if stripped.isascii() else None
        if not exact(name):
            raise AuditError(f"Unsupported or malformed source entry at line {index}")
        yield (name,)

def frozen_config(conn):
    # Capture all table columns and rows of the policy tables; sorted by deterministic repr.
    return {table:sorted(conn.execute(f'SELECT * FROM "{table}"').fetchall(),key=repr)
            for table in POLICY_TABLES}

def build(current, output, source_dir=None, allowed_hosts=(), history=None,
          max_loss_percent=10,max_loss_count=100000, *, pihole_core=None):
    if pihole_core is not None and (source_dir is None or allowed_hosts):
        raise AuditError("Version-matched builds require offline staged sources")
    dest=Path(output).expanduser().absolute()
    if os.path.lexists(dest) or dest.name in {"gravity.db","gravity.db.old"} or sidecars(dest):
        raise AuditError("Choose a new non-live candidate filename")
    if (source_dir is None)==(not allowed_hosts):
        raise AuditError("Choose exactly one of source directory or explicitly allowed HTTPS hosts")
    allowed=set(allowed_hosts)
    if any(not exact(h) for h in allowed):
        raise AuditError("HTTPS allowlist requires exact lowercase public hostnames")
    directory=Path(source_dir).expanduser().resolve(strict=True) if source_dir is not None else None
    if directory is not None and not directory.is_dir():
        raise AuditError("Source directory is not a directory")
    fd,tmp=tempfile.mkstemp(prefix=".gravityguard-stage-",suffix=".db",dir=dest.parent)
    os.close(fd)
    stage=Path(tmp)
    try:
        results=[]
        with snapshot(current,SCHEMA) as (src,sha):
            identity = match_catalog(src, pihole_core) if pihole_core is not None else None
            entries=src.execute("SELECT id,address,type,enabled FROM adlist ORDER BY id").fetchall()
            if any(type(i)!=int or i<=0 or not isinstance(url,str) or not url or kind not in (0,1) or enabled not in (0,1)
                   for i,url,kind,enabled in entries):
                raise AuditError("Unsupported list configuration")
            enabled=[(i,url,kind) for i,url,kind,active in entries if active==1]
            if not enabled or len(enabled)>MAX_SOURCES:
                raise AuditError("No enabled sources or source limit exceeded")
            if allowed:
                for _,url,_ in enabled:
                    checked_url(url,allowed)
            policy=frozen_config(src)
            configured=[(i,url,kind,active) for i,url,kind,active in entries]
            with closing(sqlite3.connect(stage)) as out:
                src.backup(out)
                out.execute("PRAGMA trusted_schema=OFF")
                out.execute("PRAGMA foreign_keys=ON")
                out.execute("PRAGMA journal_mode=DELETE")
                with out:
                    out.execute("DELETE FROM gravity")
                    out.execute("DELETE FROM antigravity")
                    out.execute("CREATE TEMP TABLE parsed(domain TEXT PRIMARY KEY) WITHOUT ROWID")
                    for i,url,kind in enabled:
                        key=url_hash(url)
                        try:
                            raw=load_file(directory,key) if directory is not None else fetch_https(url,allowed)
                            out.execute("DELETE FROM parsed")
                            out.executemany("INSERT OR IGNORE INTO parsed VALUES (?)",parse_rows(raw))
                            count=out.execute("SELECT count(*) FROM parsed").fetchone()[0]
                            if not count:
                                raise AuditError("Source contains no usable entries")
                            table="gravity" if kind==0 else "antigravity"
                            out.execute(f"INSERT INTO {table}(domain,adlist_id) SELECT domain,? FROM parsed",(i,))
                            # Offline files have no independently verified freshness. Explicit status 0 (unknown).
                            out.execute("UPDATE adlist SET number=?,invalid_domains=0,abp_entries=0,status=? WHERE id=?",
                                        (count,0 if directory is not None else 1,i))
                            if directory is None:
                                out.execute("UPDATE adlist SET date_updated=? WHERE id=?",(int(time.time()),i))
                            results.append({"source_id":i,"url_sha256":key,"source_sha256":hashlib.sha256(raw).hexdigest(),
                                            "type":"block" if kind==0 else "allow","unique_entries":count,
                                            "freshness":"unverified_local_file" if directory is not None else "downloaded_https"})
                        except (AuditError, OSError, ValueError, http.client.HTTPException) as e:
                            # No URL or credential leak, including URL-containing network errors.
                            reason=str(e) if isinstance(e,AuditError) else type(e).__name__
                            raise AuditError(f"Source {i} ({key[:12]}) failed: {reason}") from None
                    out.execute("INSERT OR REPLACE INTO info(property,value) VALUES ('updated',?)",(int(time.time()),))
                    if identity:
                        for table in ("gravity", "antigravity"):
                            total = out.execute(f"SELECT COUNT(DISTINCT domain) FROM {table}").fetchone()[0]
                            out.execute("INSERT OR REPLACE INTO info(property,value) VALUES (?,?)",
                                        (table + "_count", total))
                        if match_catalog(out, pihole_core) != identity:
                            raise AuditError("Candidate schema changed")
                    if frozen_config(out)!=policy or out.execute("SELECT id,address,type,enabled FROM adlist ORDER BY id").fetchall()!=configured:
                        raise AuditError("Policy configuration changed during build")
                    if out.execute("PRAGMA foreign_key_check").fetchone() is not None:
                        raise AuditError("Candidate foreign key integrity failed")
                    if out.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
                        raise AuditError("Candidate SQLite integrity failed")
        review=audit(current,stage,max_loss_percent,max_loss_count,history_file=history)
        if review["current_sha256"]!=sha:
            raise AuditError("Baseline changed after candidate construction")
        if any(r["type"]=="allow" for r in results):
            review["alerts"].append({"scope":"candidate","reason":"subscribed_allowlists_require_policy_review"})
        review["verdict"]="REVIEW_REQUIRED" if review["alerts"] else review["verdict"]
        # Staging is never deployment approval, even with zero threshold violations.
        report={"state":"STAGED_FOR_MANUAL_REVIEW","live_activation":False,"sources":results,"audit":review,
                "limits":["Strict plain-domain subset only; native Pi-hole equivalence is unverified.",
                          "This does not run the Pi-hole updater or reload DNS, and does not authorize activation."]}
        report["schema_match"] = identity
        os.link(stage,dest)
        return report
    finally:
        stage.unlink(missing_ok=True)

def main(argv=None, *, prog="python3 -m gravityguard.build_candidate"):
    p=argparse.ArgumentParser(prog=prog, description=__doc__)
    p.add_argument("--current",required=True)
    p.add_argument("--output",required=True,help="new candidate path; never active gravity.db")
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--source-dir",help="directory of files named by SHA-256 of each configured URL plus .txt")
    mode.add_argument("--allow-host",action="append",help="fetch only explicitly approved public HTTPS hosts; repeatable")
    p.add_argument("--pihole-core", choices=[CORE], help="require pinned Core schema and offline sources")
    p.add_argument("--history")
    p.add_argument("--max-loss-percent",type=float,default=10)
    p.add_argument("--max-loss-count",type=int,default=100000)
    a=p.parse_args(argv)
    try:
        report=build(a.current,a.output,a.source_dir,a.allow_host or (),a.history,a.max_loss_percent,a.max_loss_count,pihole_core=a.pihole_core)
        print(json.dumps(report,indent=2,allow_nan=False))
        return 1 if report["audit"]["alerts"] else 0
    except (AuditError,OSError,ValueError,sqlite3.Error) as error:
        print(f"GravityGuard: candidate build failed: {error}",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
