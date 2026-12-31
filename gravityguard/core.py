#!/usr/bin/env python3
"""Read-only Pi-hole v6 gravity snapshot comparison. Standard library only."""
import argparse
import hashlib
import ipaddress
import json
import math
import os
import tempfile
import time
import re
import sqlite3
import sys
from contextlib import contextmanager, closing
from pathlib import Path

VERSION = "0.4.0"
REQUIRED = {
    "gravity": {"domain", "adlist_id"},
    "adlist": {"id", "address", "type", "enabled", "status"},
    "adlist_by_group": {"adlist_id", "group_id"},
    "group": {"id", "name", "enabled"},
}
LIMITATIONS = [
    "Compares stored gravity block entries, not effective per-client DNS decisions.",
    "Does not model exact/regex allow or deny rules, antigravity, CNAMEs, ABP syntax, multi-group unions, or effective per-client policy.",
    "Counts are not proof of threat coverage or that new blocks are safe; review separately.",
    "DNS observations are not proof of website visits or successful access. Impact estimates are site-wide, not per-client or group.",
    "Only stable, standalone copies of gravity.db are supported; never supply the active database.",
]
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
    where = "" if group is None else " AND gr.name=?"
    query = """SELECT DISTINCT g.domain COLLATE BINARY FROM gravity g
        JOIN adlist a ON a.id=g.adlist_id
        JOIN adlist_by_group ag ON ag.adlist_id=a.id
        JOIN "group" gr ON gr.id=ag.group_id
        WHERE a.enabled=1 AND a.type=0 AND gr.enabled=1""" + where + " ORDER BY 1"
    for (domain,) in con.execute(query, () if group is None else (group,)):
        if not isinstance(domain, str):
            raise AuditError("Invalid non-text domain in gravity")
        yield domain

FTL_SCHEMA = {"query_storage": {"timestamp", "domain", "status"}, "domain_by_id": {"id", "domain"}}
FTL_CLIENT_SCHEMA = {**FTL_SCHEMA, "query_storage": FTL_SCHEMA["query_storage"] | {"client"},
                     "client_by_id": {"id", "ip"}}
HISTORY_SCHEMA = {"observations":{"domain","queries","allowed","blocked","other","first_seen","last_seen"},
                  "metadata":{"key","value"}}
HISTORY_APP_ID = 0x47554744
ALLOWED = (2,3,17)
BLOCKED = (1,4,5,6,7,8,9,10,11,15,16,18)

def collect_history(source, output, days=30, as_of=None, include_client_history=False):
    """Build a new private observation DB from an offline FTL snapshot; never overwrite."""
    if not 1 <= days <= 366:
        raise AuditError("History window must be 1–366 days")
    end = time.time() if as_of is None else float(as_of)
    if not math.isfinite(end) or end <= days*86400 or end > time.time()+60:
        raise AuditError("History end time must be a valid past or current Unix timestamp")
    start = end-days*86400
    dest = Path(output).expanduser().absolute()
    if os.path.lexists(dest):
        raise AuditError("History output already exists; choose a new file")
    fd, temp_name = tempfile.mkstemp(prefix=".gravityguard-",suffix=".db",dir=dest.parent)
    os.close(fd)
    try:
        with snapshot(source,FTL_CLIENT_SCHEMA if include_client_history else FTL_SCHEMA) as (src,source_hash):
            with closing(sqlite3.connect(temp_name)) as dst, dst:
                dst.executescript(f"""
                    PRAGMA application_id={HISTORY_APP_ID};
                    PRAGMA user_version=1;
                    CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);
                    CREATE TABLE observations(domain TEXT PRIMARY KEY,
                        queries INTEGER NOT NULL,allowed INTEGER NOT NULL,blocked INTEGER NOT NULL,
                        other INTEGER NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL);
                """)
                # FTL v6 query_storage can contain raw text or IDs into domain_by_id.
                # Aggregate mode never selects client IPs or individual query records.
                query = """WITH resolved AS (
                    SELECT CASE WHEN typeof(q.domain)='integer' THEN d.domain
                                WHEN typeof(q.domain)='text' THEN q.domain ELSE NULL END AS raw_domain,
                           q.timestamp,q.status
                    FROM query_storage q LEFT JOIN domain_by_id d
                    ON typeof(q.domain)='integer' AND q.domain=d.id
                    WHERE q.timestamp>=? AND q.timestamp<?),
                    normalized AS (
                    SELECT lower(CASE WHEN substr(raw_domain,-1)='.' THEN substr(raw_domain,1,length(raw_domain)-1)
                                      ELSE raw_domain END) AS domain,timestamp,status FROM resolved)
                    SELECT domain,count(*),
                           sum(CASE WHEN status IN (2,3,17) THEN 1 ELSE 0 END),
                           sum(CASE WHEN status IN (1,4,5,6,7,8,9,10,11,15,16,18) THEN 1 ELSE 0 END),
                           min(timestamp),max(timestamp)
                    FROM normalized GROUP BY domain"""
                excluded=0; included=0; domains=0; first=None; last=None
                for domain, n, allowed, blocked, lo, hi in src.execute(query,(start,end)):
                    if not exact(domain):
                        excluded+=n
                        continue
                    if not all(isinstance(x,(int,float)) and math.isfinite(x) for x in (lo,hi)):
                        raise AuditError("Invalid query timestamps")
                    dst.execute("INSERT INTO observations VALUES(?,?,?,?,?,?,?)",
                                (domain,n,allowed,blocked,n-allowed-blocked,lo,hi))
                    included+=n; domains+=1
                    first=lo if first is None else min(first,lo)
                    last=hi if last is None else max(last,hi)
                meta={"format":1,"source_sha256":source_hash,"window_start":start,"window_end":end,
                      "days":days,"included_queries":included,"excluded_queries":excluded,
                      "observed_domains":domains,"first_seen":first,"last_seen":last}
                if include_client_history:
                    dst.executescript("""
                        CREATE TABLE query_events(
                            event_id INTEGER PRIMARY KEY,
                            domain TEXT NOT NULL REFERENCES observations(domain),
                            client_ip TEXT,
                            timestamp_utc REAL NOT NULL,
                            status INTEGER,
                            disposition TEXT NOT NULL CHECK(disposition IN ('allowed','blocked','other'))
                        );
                    """)
                    event_query = """SELECT CASE WHEN typeof(q.domain)='integer' THEN d.domain
                                                  WHEN typeof(q.domain)='text' THEN q.domain END,
                                            CASE WHEN typeof(q.client)='integer' THEN c.ip
                                                  WHEN typeof(q.client)='text' THEN q.client END,
                                            q.timestamp,q.status
                                     FROM query_storage q
                                     LEFT JOIN domain_by_id d ON typeof(q.domain)='integer' AND q.domain=d.id
                                     LEFT JOIN client_by_id c ON typeof(q.client)='integer' AND q.client=c.id
                                     WHERE q.timestamp>=? AND q.timestamp<?"""
                    event_count=0; unavailable=0
                    for raw_domain,raw_ip,timestamp,status in src.execute(event_query,(start,end)):
                        domain=raw_domain.lower().removesuffix(".") if isinstance(raw_domain,str) and raw_domain.isascii() else None
                        if not exact(domain):
                            continue
                        if not isinstance(timestamp,(int,float)) or not math.isfinite(timestamp):
                            raise AuditError("Invalid individual query timestamp")
                        ip=None
                        if isinstance(raw_ip,str):
                            try:
                                address=ipaddress.ip_address(raw_ip)
                                if not address.is_unspecified and "%" not in raw_ip:
                                    ip=str(address)
                            except ValueError:
                                pass
                        if ip is None:
                            unavailable+=1
                        status=status if type(status) is int else None
                        disposition="allowed" if status in ALLOWED else "blocked" if status in BLOCKED else "other"
                        dst.execute("INSERT INTO query_events(domain,client_ip,timestamp_utc,status,disposition) VALUES (?,?,?,?,?)",
                                    (domain,ip,timestamp,status,disposition))
                        event_count+=1
                    if event_count!=included:
                        raise AuditError("Per-query events do not reconcile with aggregate observations")
                    dst.execute("CREATE INDEX query_events_domain_time ON query_events(domain,timestamp_utc)")
                    dst.execute("CREATE INDEX query_events_client_time ON query_events(client_ip,timestamp_utc)")
                    dst.execute("CREATE INDEX query_events_time ON query_events(timestamp_utc)")
                    meta.update(client_history=True,query_events=event_count,unknown_client_events=unavailable)
                else:
                    meta["client_history"]=False
                dst.executemany("INSERT INTO metadata VALUES(?,?)",
                                [(k,json.dumps(v,allow_nan=False)) for k,v in meta.items()])
        # Publish only after successful verification of unchanged source and complete destination.
        # An atomic hard link refuses replacement, including a racing path.
        os.link(temp_name,dest)
        return meta
    finally:
        Path(temp_name).unlink(missing_ok=True)

def read_history(path):
    with snapshot(path,HISTORY_SCHEMA) as (con,sha):
        if con.execute("PRAGMA application_id").fetchone()[0] != HISTORY_APP_ID or con.execute("PRAGMA user_version").fetchone()[0]!=1:
            raise AuditError("Unsupported observation database format")
        meta={k:json.loads(v) for k,v in con.execute("SELECT key,value FROM metadata")}
        if not {"format","source_sha256","window_start","window_end","included_queries","excluded_queries","observed_domains","first_seen","last_seen"} <= meta.keys():
            raise AuditError("Incomplete observation database metadata")
        meta={k:meta[k] for k in ("format","source_sha256","window_start","window_end","included_queries","excluded_queries","observed_domains","first_seen","last_seen")}
        if meta["format"]!=1 or not isinstance(meta["source_sha256"],str) or not re.fullmatch(r"[0-9a-f]{64}",meta["source_sha256"]) or any(type(meta[k])!=int or meta[k]<0 for k in ("included_queries","excluded_queries","observed_domains")):
            raise AuditError("Invalid observation metadata")
        start,end=meta["window_start"],meta["window_end"]
        if not isinstance(start,(float,int)) or not isinstance(end,(float,int)) or not math.isfinite(start) or not math.isfinite(end) or not 0<end-start<=366*86400+1 or end>time.time()+60:
            raise AuditError("Invalid observation window")
        values={}
        for domain,n,a,b,o,first,last in con.execute("SELECT domain,queries,allowed,blocked,other,first_seen,last_seen FROM observations"):
            if not exact(domain) or domain in values or any(type(x)!=int or x<0 for x in (n,a,b,o)) or n<=0 or n!=a+b+o or not start<=first<=last<end:
                raise AuditError("Invalid local observation record")
            values[domain]=(n,a,b,o,first,last)
        if len(values)!=meta["observed_domains"] or sum(v[0] for v in values.values())!=meta["included_queries"]:
            raise AuditError("Observation metadata counts do not reconcile")
        first=min((v[4] for v in values.values()),default=None)
        last=max((v[5] for v in values.values()),default=None)
        if first != meta["first_seen"] or last != meta["last_seen"]:
            raise AuditError("Observation timestamps do not reconcile")
        return values,dict(meta,history_sha256=sha)

def impact_summary():
    return {"added_observed_domains":0,"removed_observed_domains":0,
            "added_observed_queries":0,"removed_observed_queries":0,
            "added_previously_allowed_domains":0,"added_previously_allowed_queries":0,
            "removed_previously_blocked_domains":0,"removed_previously_blocked_queries":0,
            "added_observed_samples":[],"removed_observed_samples":[]}

def record_impact(summary, history, domain, direction, sample_limit):
    obs=history.get(domain)
    if not obs: return
    n,a,b,o,first,last=obs
    summary[f"{direction}_observed_domains"]+=1
    summary[f"{direction}_observed_queries"]+=n
    prefix="added_previously_allowed" if direction=="added" else "removed_previously_blocked"
    count=a if direction=="added" else b
    if count:
        summary[prefix+"_domains"]+=1
        summary[prefix+"_queries"]+=count
    if sample_limit:
        sample=summary[f"{direction}_observed_samples"]
        sample.append({"domain":domain,"queries":n,"allowed":a,"blocked":b,"last_seen":last})
        # Bounded top-N by total observed query count; deterministic ties.
        sample.sort(key=lambda row:(-row["queries"],row["domain"]))
        del sample[sample_limit:]

def compare(old, new, sample_limit, protected, history=None):
    result = dict(current=0,candidate=0,added=0,removed=0,unchanged=0,
                  current_non_exact=0,candidate_non_exact=0,
                  removed_samples=[],added_samples=[],protected_removed=[])
    impact=impact_summary() if history is not None else None
    # Ordered merge uses bounded Python memory; all duplicate rows were removed by SQLite.
    a,b=next(old,None),next(new,None)
    while a is not None or b is not None:
        if b is None or (a is not None and a<b):
            if exact(a):
                result["current"]+=1; result["removed"]+=1
                if len(result["removed_samples"])<sample_limit:
                    result["removed_samples"].append(a)
                if impact is not None: record_impact(impact,history,a,"removed",sample_limit)
                if a in protected:
                    result["protected_removed"].append(a)
            else: result["current_non_exact"]+=1
            a=next(old,None)
        elif a is None or b<a:
            if exact(b):
                result["candidate"]+=1; result["added"]+=1
                if impact is not None: record_impact(impact,history,b,"added",sample_limit)
                if len(result["added_samples"])<sample_limit:
                    result["added_samples"].append(b)
            else: result["candidate_non_exact"]+=1
            b=next(new,None)
        else:
            if exact(a):
                result["current"]+=1; result["candidate"]+=1; result["unchanged"]+=1
            else:
                result["current_non_exact"]+=1; result["candidate_non_exact"]+=1
            a,b=next(old,None),next(new,None)
    result["removed_percent"]=100*result["removed"]/result["current"] if result["current"] else 0.0
    if impact is not None: result["historical_impact"]=impact
    # Protected names and samples are opt-in and only stored in stdout.
    return result

def audit(current, candidate, max_loss_percent=10, max_loss_count=100000, sample_limit=0, protected=(), history_file=None, history_max_age_hours=48):
    if Path(current).resolve()==Path(candidate).resolve():
        raise AuditError("Use two different snapshot paths")
    if not math.isfinite(max_loss_percent) or not 0<=max_loss_percent<=100 or max_loss_count<0 or not 0<=sample_limit<=100:
        raise AuditError("Invalid thresholds or sample limit")
    if not math.isfinite(history_max_age_hours) or not 1<=history_max_age_hours<=720:
        raise AuditError("History maximum age must be 1–720 hours")
    history, history_meta = read_history(history_file) if history_file is not None else (None,None)
    protected=set(protected)
    if any(not exact(x) for x in protected):
        raise AuditError("Protected domains must be lowercase, conventional DNS names")
    with snapshot(current) as (left,lsha), snapshot(candidate) as (right,rsha):
        lg,rg=groups(left),groups(right)
        overall=compare(ordered(left),ordered(right),sample_limit,protected,history)
        per_group={name: compare(ordered(left,name),ordered(right,name),sample_limit,protected,history)
                   for name in sorted(lg.keys()|rg.keys())}
        ls,rs=sources(left),sources(right)
        alerts=[]
        if history_meta is not None:
            if not history_meta["observed_domains"]:
                alerts.append({"scope":"history","reason":"no_usable_dns_observations"})
            last=history_meta["last_seen"]
            if time.time()-history_meta["window_end"]>3600*history_max_age_hours or last is None or time.time()-last>3600*history_max_age_hours:
                alerts.append({"scope":"history","reason":"history_stale_or_no_recent_observations"})
        for name,stats in [("global",overall)]+[(f"group:{k}",v) for k,v in per_group.items()]:
            if stats["removed"]>max_loss_count or stats["removed_percent"]>max_loss_percent:
                alerts.append({"scope":name,"reason":"loss_threshold_exceeded"})
            if stats["protected_removed"]:
                alerts.append({"scope":name,"reason":"protected_exact_entry_removed"})
            if history is not None:
                h=stats["historical_impact"]
                if h["added_previously_allowed_domains"]:
                    alerts.append({"scope":name,"reason":"new_block_entries_overlap_previously_allowed_queries"})
                if h["removed_previously_blocked_domains"]:
                    alerts.append({"scope":name,"reason":"removed_block_entries_overlap_previously_blocked_queries"})
            if stats["current_non_exact"] or stats["candidate_non_exact"]:
                alerts.append({"scope":name,"reason":"non_exact_entries_require_separate_review"})
        for name in sorted(lg):
            if lg[name] and not rg.get(name,False):
                alerts.append({"scope":f"group:{name}","reason":"enabled_group_removed_or_disabled"})
        for key in sorted(set(ls)|set(rs)):
            if ls.get(key,{}).get("enabled") and not rs.get(key,{}).get("enabled"):
                alerts.append({"scope":f"source:{key}","reason":"enabled_source_removed_or_disabled"})
            if rs.get(key,{}).get("enabled") and rs[key]["status"] not in (1,2):
                alerts.append({"scope":f"source:{key}","reason":"candidate_source_not_confirmed_fresh_or_unchanged"})
        if not overall["current"]:
            alerts.append({"scope":"global","reason":"empty_current_baseline"})
        return {"version":VERSION,"verdict":"REVIEW_REQUIRED" if alerts else "NO_THRESHOLD_VIOLATIONS",
                "current_sha256":lsha,"candidate_sha256":rsha,
                "thresholds":{"max_loss_count":max_loss_count,"max_loss_percent":max_loss_percent},
                "history":history_meta,"global":overall,"groups":per_group,"sources":{"current":ls,"candidate":rs},
                "alerts":alerts,"limitations":LIMITATIONS}

def main(argv=None, *, prog="python3 -m gravityguard"):
    p=argparse.ArgumentParser(prog=prog, description=__doc__)
    p.add_argument("--current",required=True,help="stable copy of current gravity.db")
    p.add_argument("--candidate",required=True,help="stable copy of separately built candidate gravity.db")
    p.add_argument("--max-loss-percent",type=float,default=10)
    p.add_argument("--max-loss-count",type=int,default=100000)
    p.add_argument("--sample-limit",type=int,default=0,help="opt into at most 100 domain samples per direction and scope")
    p.add_argument("--history",help="optional local aggregate observation DB created by python3 -m gravityguard.collect_history")
    p.add_argument("--history-max-age-hours",type=float,default=48)
    p.add_argument("--protect",action="append",default=[],help="exact domain that must stay present wherever previously present; repeatable")
    args=p.parse_args(argv)
    try:
        result=audit(args.current,args.candidate,args.max_loss_percent,args.max_loss_count,args.sample_limit,args.protect,args.history,args.history_max_age_hours)
    except (AuditError, OSError,sqlite3.Error, ValueError,TypeError) as e:
        print(f"GravityGuard: input/audit error: {e}",file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,ensure_ascii=True,allow_nan=False))
    return 1 if result["alerts"] else 0

if __name__=="__main__":
    sys.exit(main())
