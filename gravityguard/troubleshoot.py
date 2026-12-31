#!/usr/bin/env python3
"""Inspect a private GravityGuard client query-history snapshot by IP and time."""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
import sqlite3
import sys
from .snapshots import snapshot, AuditError
from .history import HISTORY_APP_ID

SCHEMA = {"metadata": {"key","value"},
          "query_events": {"event_id","domain","client_ip","timestamp_utc","status","disposition"}}

def timestamp(value):
    try:
        parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
        if parsed.tzinfo is None:
            raise ValueError()
        return parsed.timestamp()
    except (ValueError,OverflowError,OSError):
        raise argparse.ArgumentTypeError("Use ISO 8601 with an explicit timezone, e.g. 2026-12-30T18:00:00-05:00")

def iso(value):
    return datetime.fromtimestamp(value,timezone.utc).isoformat().replace("+00:00","Z")

def inspect_history(history,client_ip,start,end,limit=1000,blocked_only=False):
    ip=str(ipaddress.ip_address(client_ip))
    if not start<end or end-start>86400:
        raise AuditError("Choose a nonempty range of at most 24 hours")
    if not 1<=limit<=100000:
        raise AuditError("Limit must be 1–100000")
    with snapshot(history,SCHEMA) as (con,_):
        if con.execute("PRAGMA application_id").fetchone()[0]!=HISTORY_APP_ID:
            raise AuditError("Input is not a GravityGuard observation database")
        meta={k:json.loads(v) for k,v in con.execute("SELECT key,value FROM metadata")}
        if meta.get("client_history") is not True:
            raise AuditError("Collect history with --include-client-history first")
        window_start,window_end=meta["window_start"],meta["window_end"]
        where="client_ip=? AND timestamp_utc>=? AND timestamp_utc<?"
        args=(ip,start,end)
        counts=dict(con.execute("SELECT disposition,count(*) FROM query_events WHERE "+where+" GROUP BY disposition",args))
        total=sum(counts.values())
        if blocked_only:
            where+=" AND disposition='blocked'"
        matching=counts.get("blocked",0) if blocked_only else total
        rows=[{"domain":domain,"timestamp_utc":iso(ts),"status":status,"disposition":decision}
              for domain,ts,status,decision in con.execute(
                  "SELECT domain,timestamp_utc,status,disposition FROM query_events WHERE "+where+
                  " ORDER BY timestamp_utc,event_id LIMIT ?",(*args,limit))]
        unknown=con.execute("SELECT count(*) FROM query_events WHERE client_ip IS NULL AND timestamp_utc>=? AND timestamp_utc<?",(start,end)).fetchone()[0]
        return {"client_ip":ip,"start_utc":iso(start),"end_utc":iso(end),
                "snapshot_window_start_utc":iso(window_start),"snapshot_window_end_utc":iso(window_end),
                "range_inside_snapshot":window_start<=start<end<=window_end,
                "recorded_queries":total,"allowed":counts.get("allowed",0),"blocked":counts.get("blocked",0),
                "other":counts.get("other",0),"unknown_client_queries_all_devices":unknown,
                "blocked_only":blocked_only,"matching_queries":matching,"returned_queries":len(rows),
                "truncated":len(rows)<matching,"events":rows,
                "limitations":["Private local DNS lookup history, not evidence of connections or website visits.",
                               "Third-party names appear only if queried through this Pi-hole and retained in the snapshot.",
                               "IP addresses can be shared or reassigned; no process/site attribution or CNAME target inference.",
                               "Blocked entries are troubleshooting candidates, not automatic allowlist recommendations."]}

def main(argv=None, *, prog="python3 -m gravityguard.troubleshoot"):
    p=argparse.ArgumentParser(prog=prog, description=__doc__)
    p.add_argument("--history",required=True)
    p.add_argument("--client-ip",required=True)
    p.add_argument("--start",required=True,type=timestamp,help="ISO 8601 with timezone")
    p.add_argument("--end",required=True,type=timestamp,help="Exclusive end; ISO 8601 with timezone")
    p.add_argument("--limit",type=int,default=1000)
    p.add_argument("--blocked-only",action="store_true")
    a=p.parse_args(argv)
    try:
        result=inspect_history(a.history,a.client_ip,a.start,a.end,a.limit,a.blocked_only)
        print(json.dumps(result,indent=2,allow_nan=False))
    except (AuditError,OSError,sqlite3.Error,ValueError,KeyError,OverflowError) as error:
        print(f"GravityGuard: troubleshooting failed: {error}",file=sys.stderr)
        return 2
    return 0

if __name__=="__main__":
    sys.exit(main())
