#!/usr/bin/env python3
"""Collect DNS history from an offline Pi-hole FTL snapshot into a private local SQLite file."""
import argparse
import json
import sqlite3
import sys
from .history import collect_history
from .snapshots import AuditError

def main(argv=None, *, prog="python3 -m gravityguard.collect_history"):
    p=argparse.ArgumentParser(prog=prog, description=__doc__)
    p.add_argument("--ftl-snapshot",required=True)
    p.add_argument("--output",required=True,help="new output SQLite file; never overwritten")
    p.add_argument("--days",type=int,default=30)
    p.add_argument("--include-client-history",action="store_true",help="opt in to private per-query client IP and UTC timestamp records")
    p.add_argument("--as-of",type=float,help="UTC Unix timestamp; default current time")
    args=p.parse_args(argv)
    try:
        meta=collect_history(args.ftl_snapshot,args.output,args.days,args.as_of,args.include_client_history)
    except (AuditError,OSError,sqlite3.Error,ValueError) as error:
        print(f"GravityGuard: history collection failed: {error}",file=sys.stderr)
        return 2
    print(json.dumps(meta,indent=2,allow_nan=False))
    return 0
if __name__=="__main__":
    sys.exit(main())
