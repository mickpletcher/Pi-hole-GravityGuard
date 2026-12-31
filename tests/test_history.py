import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.fixtures import fixture
from gravityguard.core import collect_history,audit,read_history,AuditError

SCHEMA="""
CREATE TABLE domain_by_id(id INTEGER PRIMARY KEY,domain TEXT NOT NULL);
CREATE TABLE client_by_id(id INTEGER PRIMARY KEY,ip TEXT NOT NULL,name TEXT);
CREATE TABLE query_storage(id INTEGER PRIMARY KEY,timestamp REAL,domain,status INTEGER,client);
"""
class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.ftl=self.root/"ftl.db"
        self.hist=self.root/"history.db"
        self.left=self.root/"old.db"; self.right=self.root/"new.db"
        self.now=time.time()
        self.make_ftl()
        fixture(self.left,[("keep.test",1),("blocked.test",1)])
        fixture(self.right,[("keep.test",1),("allowed.test",1)])
    def tearDown(self):
        self.temp.cleanup()
    def make_ftl(self):
        with sqlite3.connect(self.ftl) as c:
            c.executescript(SCHEMA)
            c.executemany("INSERT INTO domain_by_id VALUES(?,?)",[(1,"Allowed.test."),(2,"blocked.test"),(3,"hidden")])
            rows=[(self.now-10,1,2),(self.now-20,"allowed.test",3),(self.now-30,1,17),
                  (self.now-10,2,1),(self.now-20,2,9),(self.now-20,2,0),
                  (self.now-100,3,3),(self.now-100,777,2),
                  (self.now-31*86400,1,2),(self.now+60,1,2)]
            c.executemany("INSERT INTO query_storage(timestamp,domain,status,client) VALUES(?,?,?,'192.168.0.123')",rows)
    def test_unassigned_history_is_global_not_default(self):
        for path in (self.left, self.right):
            with sqlite3.connect(path) as db:
                db.execute("DELETE FROM adlist_by_group")
        collect_history(self.ftl, self.hist, 30, self.now)
        report = audit(self.left, self.right, history_file=self.hist)
        stats = report["global"]
        self.assertEqual((stats["added"], stats["removed"]), (1, 1))
        impact = stats["historical_impact"]
        self.assertEqual(impact["removed_previously_blocked_queries"], 2)
        self.assertEqual(impact["added_previously_allowed_queries"], 3)
        self.assertEqual(report["groups"]["Default"]["current"], 0)
        self.assertEqual(report["groups"]["Default"]["candidate"], 0)

    def test_collect_aggregated_private(self):
        hash_before=hashlib.sha256(self.ftl.read_bytes()).hexdigest()
        meta=collect_history(self.ftl,self.hist,30,self.now)
        self.assertEqual(meta["included_queries"],6)
        self.assertEqual(meta["excluded_queries"],2)
        self.assertEqual(meta["observed_domains"],2)
        self.assertEqual(meta["source_sha256"],hash_before)
        self.assertEqual(hashlib.sha256(self.ftl.read_bytes()).hexdigest(),hash_before)
        self.assertEqual(self.hist.stat().st_mode & 0o777,0o600)
        h,m=read_history(self.hist)
        self.assertEqual(h["allowed.test"][:4],(3,3,0,0))
        self.assertEqual(h["blocked.test"][:4],(3,0,2,1))
        self.assertNotIn(b"192.168.0.123",self.hist.read_bytes())
    def test_impact_distinguishes_allowed_added_blocked_removed(self):
        collect_history(self.ftl,self.hist,30,self.now)
        r=audit(self.left,self.right,100,100,0,history_file=self.hist)
        impact=r["global"]["historical_impact"]
        self.assertEqual(impact["added_previously_allowed_domains"],1)
        self.assertEqual(impact["added_previously_allowed_queries"],3)
        self.assertEqual(impact["removed_previously_blocked_queries"],2)
        self.assertEqual(impact["removed_observed_queries"],3)
        self.assertEqual(r["verdict"],"REVIEW_REQUIRED")
        encoded=json.dumps(r)
        self.assertNotIn("allowed.test",encoded)
        self.assertNotIn("blocked.test",encoded)
        self.assertEqual(impact["added_observed_samples"],[])
        r=audit(self.left,self.right,100,100,1,history_file=self.hist)
        self.assertEqual(r["global"]["historical_impact"]["added_observed_samples"][0]["domain"],"allowed.test")
    def test_scope_is_not_client_specific(self):
        collect_history(self.ftl,self.hist,30,self.now)
        r=audit(self.left,self.right,100,100,history_file=self.hist)
        self.assertTrue(any("site-wide" in x for x in r["limitations"]))
    def test_no_overwrite_and_reject_wrong_schema(self):
        collect_history(self.ftl,self.hist,30,self.now)
        b=self.hist.read_bytes()
        with self.assertRaises(AuditError): collect_history(self.ftl,self.hist,30,self.now)
        self.assertEqual(b,self.hist.read_bytes())
        with self.assertRaises(AuditError): collect_history(self.left,self.root/"invalid.db",30,self.now)
        self.assertFalse((self.root/"invalid.db").exists())
    def test_empty_window_requires_review(self):
        collect_history(self.ftl,self.hist,1,self.now-2*86400)
        r=audit(self.left,self.right,100,100,history_file=self.hist)
        self.assertIn("no_usable_dns_observations",{x["reason"] for x in r["alerts"]})
        self.assertIn("history_stale_or_no_recent_observations",{x["reason"] for x in r["alerts"]})
    def test_cli_both_entrypoints(self):
        root=Path(__file__).resolve().parents[1]
        p=subprocess.run([sys.executable,str(root/"collect_history.py"),"--ftl-snapshot",str(self.ftl),"--output",str(self.hist),"--as-of",str(self.now)],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)["observed_domains"],2)
        p=subprocess.run([sys.executable,str(root/"gravityguard.py"),"--current",str(self.left),"--candidate",str(self.right),"--history",str(self.hist),"--max-loss-percent","100","--max-loss-count","100"],capture_output=True,text=True)
        self.assertEqual(p.returncode,1,p.stderr)
        r=json.loads(p.stdout)
        self.assertEqual(r["global"]["historical_impact"]["added_previously_allowed_queries"],3)
    def test_corrupted_history_metadata_fails_closed(self):
        collect_history(self.ftl,self.hist,30,self.now)
        with sqlite3.connect(self.hist) as connection:
            connection.execute("UPDATE metadata SET value='9999' WHERE key='observed_domains'")
        with self.assertRaises(AuditError): read_history(self.hist)

    def test_client_history_is_explicit_and_keeps_individual_events(self):
        with sqlite3.connect(self.ftl) as c:
            c.executemany("INSERT INTO client_by_id VALUES(?,?,?)",
                          [(1,"192.168.0.123","private-host"),(2,"2001:0db8::1","private-v6"),(3,"0.0.0.0",None)])
            c.execute("UPDATE query_storage SET client=1 WHERE id=1")
            c.execute("UPDATE query_storage SET client=2 WHERE id=2")
            c.execute("UPDATE query_storage SET client=999 WHERE id=3")
            c.execute("UPDATE query_storage SET client=3 WHERE id=4")
            c.execute("UPDATE query_storage SET client='not-an-ip' WHERE id=5")
            c.execute("INSERT INTO query_storage(timestamp,domain,status,client) VALUES(?,?,?,?)",
                      (self.now-10,1,2,1))
        original=self.ftl.read_bytes()
        meta=collect_history(self.ftl,self.hist,30,self.now,True)
        self.assertTrue(meta["client_history"])
        self.assertEqual(meta["query_events"],7)
        self.assertEqual(meta["unknown_client_events"],3)
        self.assertEqual(original,self.ftl.read_bytes())
        self.assertEqual(self.hist.stat().st_mode & 0o777,0o600)
        with sqlite3.connect(self.hist) as c:
            rows=c.execute("SELECT client_ip,timestamp_utc,disposition FROM query_events WHERE domain='allowed.test' ORDER BY timestamp_utc,event_id").fetchall()
            self.assertEqual(rows,[(None,self.now-30,"allowed"),("2001:db8::1",self.now-20,"allowed"),
                                  ("192.168.0.123",self.now-10,"allowed"),("192.168.0.123",self.now-10,"allowed")])
            self.assertEqual(c.execute("SELECT count(*) FROM query_events WHERE disposition='blocked'").fetchone()[0],2)
            self.assertEqual(c.execute("SELECT count(*) FROM query_events WHERE disposition='other'").fetchone()[0],1)
        self.assertNotIn(b"private-host",self.hist.read_bytes())
        self.assertNotIn(b"private-v6",self.hist.read_bytes())
        report=json.dumps(audit(self.left,self.right,100,100,10,history_file=self.hist))
        self.assertNotIn("192.168.0.123",report)
        self.assertNotIn("2001:db8::1",report)
        self.assertEqual(read_history(self.hist)[0]["allowed.test"][:4],(4,4,0,0))
    def test_aggregate_mode_never_creates_client_table(self):
        meta=collect_history(self.ftl,self.hist,30,self.now)
        self.assertFalse(meta["client_history"])
        with sqlite3.connect(self.hist) as c:
            self.assertIsNone(c.execute("SELECT name FROM sqlite_master WHERE name='query_events'").fetchone())
    def test_detail_mode_missing_schema_fails_without_output(self):
        with sqlite3.connect(self.ftl) as c:
            c.execute("DROP TABLE client_by_id")
        with self.assertRaises(AuditError):
            collect_history(self.ftl,self.hist,30,self.now,True)
        self.assertFalse(self.hist.exists())
        collect_history(self.ftl,self.hist,30,self.now)
    def test_detail_cli_has_no_individual_records_in_stdout(self):
        root=Path(__file__).resolve().parents[1]
        p=subprocess.run([sys.executable,str(root/"collect_history.py"),"--ftl-snapshot",str(self.ftl),"--output",str(self.hist),"--as-of",str(self.now),"--include-client-history"],capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertTrue(json.loads(p.stdout)["client_history"])
        self.assertEqual(json.loads(p.stdout)["query_events"],6)
        self.assertNotIn("192.168.0.123",p.stdout)
        self.assertNotIn("allowed.test",p.stdout)
        with sqlite3.connect(self.hist) as c:
            self.assertEqual(c.execute("SELECT count(*) FROM query_events").fetchone()[0],6)
    def test_troubleshooting_filters_device_and_time_and_flags_truncation(self):
        from gravityguard.troubleshoot import inspect_history, iso
        with sqlite3.connect(self.ftl) as c:
            c.execute("UPDATE query_storage SET client='192.168.0.124' WHERE id=1")
            c.execute("UPDATE query_storage SET client=NULL WHERE id=3")
            c.execute("INSERT INTO query_storage(timestamp,domain,status,client) VALUES(?,?,?,?)",
                      (self.now-11,"third-party.test",1,"192.168.0.123"))
        collect_history(self.ftl,self.hist,30,self.now,True)
        result=inspect_history(self.hist,"192.168.0.123",self.now-21,self.now-9,1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["recorded_queries"],5)
        self.assertEqual(result["blocked"],3)
        result=inspect_history(self.hist,"192.168.0.123",self.now-21,self.now-9,100,True)
        self.assertEqual(result["returned_queries"],3)
        self.assertIn("third-party.test",{e["domain"] for e in result["events"]})
        self.assertTrue(all(e["disposition"]=="blocked" for e in result["events"]))
        self.assertFalse(inspect_history(self.hist,"192.168.0.123",self.now-1,self.now+1)["range_inside_snapshot"])
        root=Path(__file__).resolve().parents[1]
        p=subprocess.run([sys.executable,str(root/"troubleshoot.py"),"--history",str(self.hist),"--client-ip","192.168.0.123",
                          "--start",iso(self.now-21),"--end",iso(self.now-9),"--blocked-only"],
                         capture_output=True,text=True)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(json.loads(p.stdout)["returned_queries"],3)
        with self.assertRaises(AuditError):
            inspect_history(self.hist,"192.168.0.123",self.now-90000,self.now)
    def test_troubleshooting_requires_detail_mode(self):
        from gravityguard.troubleshoot import inspect_history
        collect_history(self.ftl,self.hist,30,self.now)
        with self.assertRaises(AuditError):
            inspect_history(self.hist,"192.168.0.123",self.now-60,self.now)
    def test_invalid_history_and_window(self):
        for days in (0,367):
            with self.assertRaises(AuditError): collect_history(self.ftl,self.hist,days,self.now)
        with self.assertRaises(AuditError): collect_history(self.ftl,self.hist,30,float("nan"))
        with self.assertRaises(AuditError): read_history(self.left)

if __name__=="__main__": unittest.main()
