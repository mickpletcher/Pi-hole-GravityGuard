"""Read-only Pi-hole v6 gravity snapshot comparison. Standard library only."""
import argparse
import json
import math
import time
import sqlite3
import sys
from pathlib import Path
from .snapshots import AuditError, exact, groups, ordered, snapshot, sources
from .history import impact_summary, read_history, record_impact

# Retain the original core imports for existing Python callers.
from .history import collect_history as collect_history
from .snapshots import REQUIRED, LABEL, digest, file_stamp, sidecars
from .history import HISTORY_APP_ID, HISTORY_SCHEMA, FTL_SCHEMA, FTL_CLIENT_SCHEMA, ALLOWED, BLOCKED

VERSION = "0.4.0"
LIMITATIONS = [
    "Compares stored gravity block entries, not effective per-client DNS decisions.",
    "Does not model exact/regex allow or deny rules, antigravity, CNAMEs, ABP syntax, multi-group unions, or effective per-client policy.",
    "Counts are not proof of threat coverage or that new blocks are safe; review separately.",
    "DNS observations are not proof of website visits or successful access. Impact estimates are site-wide, not per-client or group.",
    "Only stable, standalone copies of gravity.db are supported; never supply the active database.",
]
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
