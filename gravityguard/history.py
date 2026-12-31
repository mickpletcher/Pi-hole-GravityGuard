"""Local FTL history collection, validation and impact summaries."""
import ipaddress
import json
import math
import os
import tempfile
import time
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from .snapshots import AuditError, exact, snapshot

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
