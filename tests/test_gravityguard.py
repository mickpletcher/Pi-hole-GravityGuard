import hashlib
import json
import subprocess
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from gravityguard.core import audit, AuditError, exact, main

SCHEMA = """
CREATE TABLE "group"(id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL, name TEXT UNIQUE NOT NULL);
CREATE TABLE adlist(id INTEGER PRIMARY KEY,address TEXT NOT NULL,enabled INTEGER NOT NULL,type INTEGER NOT NULL,status INTEGER);
CREATE TABLE gravity(domain TEXT NOT NULL,adlist_id INTEGER NOT NULL,PRIMARY KEY(domain,adlist_id));
CREATE TABLE adlist_by_group(adlist_id INTEGER NOT NULL,group_id INTEGER NOT NULL,PRIMARY KEY(adlist_id,group_id));
"""
def fixture(path, rows, sources=None, groups=None):
    with sqlite3.connect(path) as con:
        con.executescript(SCHEMA)
        con.executemany('INSERT INTO "group" VALUES(?,?,?)',groups or [(0,1,"Default"),(1,1,"Kids")])
        for id,address,enabled,type,status,group_ids in sources or [(1,"https://sample.invalid/feed?secret=hidden",1,0,1,[0])]:
            con.execute("INSERT INTO adlist VALUES(?,?,?,?,?)",(id,address,enabled,type,status))
            con.executemany("INSERT INTO adlist_by_group VALUES(?,?)",[(id,g) for g in group_ids])
        con.executemany("INSERT INTO gravity VALUES(?,?)",rows)
    return path

class GuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.left=self.root/"current.db"; self.right=self.root/"candidate.db"
    def tearDown(self):
        self.tmp.cleanup()
    def test_exact_delta_and_input_hashes(self):
        fixture(self.left,[("keep.test",1),("gone.test",1)])
        fixture(self.right,[("keep.test",1),("new.test",1)])
        before=[hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.left,self.right)]
        r=audit(self.left,self.right,10,100,2)
        self.assertEqual([r["global"][k] for k in ("current","candidate","added","removed","unchanged")],[2,2,1,1,1])
        self.assertEqual(r["global"]["removed_samples"],["gone.test"])
        self.assertEqual(r["verdict"],"REVIEW_REQUIRED")
        self.assertEqual(before,[hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.left,self.right)])
        self.assertEqual(before,[r["current_sha256"],r["candidate_sha256"]])
        self.assertNotIn("secret=hidden",json.dumps(r))
    def test_group_loss_hidden_by_global_union(self):
        s=[(1,"https://a.invalid",1,0,1,[0]),(2,"https://b.invalid",1,0,1,[1])]
        fixture(self.left,[("covered.test",1),("covered.test",2)],s)
        fixture(self.right,[("covered.test",1)],s)
        r=audit(self.left,self.right)
        self.assertEqual(r["global"]["removed"],0)
        self.assertEqual(r["groups"]["Kids"]["removed"],1)
        self.assertTrue(any(a["scope"]=="group:Kids" for a in r["alerts"]))
    def test_dedup_and_ignored_disabled_and_allow_feed(self):
        s=[(1,"https://a.invalid",1,0,1,[0]),(2,"https://b.invalid",1,0,1,[0]),(3,"https://c.invalid",0,0,1,[0]),(4,"https://d.invalid",1,1,1,[0])]
        rows=[("dup.test",1),("dup.test",2),("disabled.test",3),("allow.test",4)]
        fixture(self.left, rows,s); fixture(self.right,rows,s)
        r=audit(self.left,self.right)
        self.assertEqual(r["global"]["current"],1)
        self.assertEqual(r["verdict"],"NO_THRESHOLD_VIOLATIONS")
    def test_protected_entry_and_group_disabled(self):
        fixture(self.left,[("protected.test",1)])
        fixture(self.right,[("new.test",1)],groups=[(0,0,"Default")])
        r=audit(self.left,self.right,100,100,0,["protected.test"])
        reasons={a["reason"] for a in r["alerts"]}
        self.assertIn("protected_exact_entry_removed",reasons)
        self.assertIn("enabled_group_removed_or_disabled",reasons)
    def test_non_exact_patterns_flagged(self):
        for p in (self.left,self.right):
            fixture(p,[("valid.test",1),("||example.test^",1)])
        r=audit(self.left,self.right)
        self.assertEqual(r["global"]["current_non_exact"],1)
        self.assertEqual(r["verdict"],"REVIEW_REQUIRED")
    def test_source_uses_url_not_ids_and_flags_fetch_failed(self):
        fixture(self.left,[("keep.test",1)])
        fixture(self.right,[("keep.test",99)],[(99,"https://sample.invalid/feed?secret=hidden",1,0,3,[0])])
        r=audit(self.left,self.right)
        self.assertEqual(set(r["sources"]["current"]),set(r["sources"]["candidate"]))
        self.assertEqual(r["global"]["removed"],0)
        self.assertIn("candidate_source_not_confirmed_fresh_or_unchanged",{a["reason"] for a in r["alerts"]})
    def test_empty_baseline(self):
        fixture(self.left,[]); fixture(self.right,[("new.test",1)])
        self.assertIn("empty_current_baseline",{a["reason"] for a in audit(self.left,self.right)["alerts"]})
    def test_reject_wal_sidecar_and_invalid_schema(self):
        fixture(self.left,[("a.test",1)]); fixture(self.right,[("a.test",1)])
        Path(str(self.left)+"-wal").touch()
        with self.assertRaises(AuditError): audit(self.left,self.right)
        Path(str(self.left)+"-wal").unlink()
        self.right.unlink()
        sqlite3.connect(self.right).close()
        with self.assertRaises(AuditError): audit(self.left,self.right)
    def test_limits_and_invalid_protected_domains(self):
        fixture(self.left,[("a.test",1)]); fixture(self.right,[("a.test",1)])
        for kw in ({"max_loss_percent":float("nan")},{"max_loss_count":-1},{"sample_limit":101},{"protected":["||a.test^"]}):
            with self.assertRaises(AuditError): audit(self.left,self.right,**kw)
        self.assertFalse(exact("127.0.0.1"))
        self.assertTrue(exact("xn--example.test"))
        self.assertFalse(exact("Example.test"))
    def test_cli_exit_codes_and_default_redaction(self):
        fixture(self.left,[("a.test",1)]); fixture(self.right,[("b.test",1)])
        cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/"gravityguard.py"),"--current",str(self.left),"--candidate",str(self.right)]
        p=subprocess.run(cmd,capture_output=True,text=True)
        self.assertEqual(p.returncode,1)
        self.assertEqual(json.loads(p.stdout)["global"]["removed_samples"],[])
        p=subprocess.run(cmd+["--max-loss-percent","100","--max-loss-count","1"],capture_output=True,text=True)
        self.assertEqual(p.returncode,0)
        p=subprocess.run(cmd+["--sample-limit","101"],capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
        self.assertFalse(p.stdout)

if __name__=="__main__": unittest.main()
