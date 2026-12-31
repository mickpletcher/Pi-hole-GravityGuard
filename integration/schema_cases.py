"""Use the unmodified, verified upstream template, never a live database."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from gravityguard.schema_match import CORE, SCHEMA_SHA256
from gravityguard.build_candidate import url_hash


class RealSchema(unittest.TestCase):
    def setUp(self):
        sql = Path(os.environ["GRAVITY_SQL"]).read_bytes()
        self.assertEqual(hashlib.sha256(sql).hexdigest(), SCHEMA_SHA256)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root / "snapshot.db"
        self.out = self.root / "candidate.db"
        with closing(sqlite3.connect(self.src)) as db, db:
            db.executescript(sql.decode())
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("INSERT INTO client(ip) VALUES ('192.0.2.8')")
            db.execute("INSERT INTO domainlist(type,domain) VALUES (0,'policy.test')")
            for i, kind, data in [(1,0,'a.test\nb.test'), (2,0,'a.test'), (3,1,'safe.test')]:
                url = f"https://feed.test/{i}"
                db.execute("INSERT INTO adlist(id,address,type) VALUES (?,?,?)", (i,url,kind))
                (self.root / (url_hash(url)+'.txt')).write_text(data)
            db.execute("INSERT INTO gravity VALUES ('old.test',1)")
            db.execute("INSERT INTO info VALUES ('gravity_count','999')")

    def run_builder(self, expected, *extra):
        original = self.src.read_bytes()
        proc = subprocess.run([sys.executable, "-m", "gravityguard.build_candidate",
            "--current", self.src, "--output", self.out, "--pihole-core", CORE,
            *(extra or ("--source-dir", self.root))], text=True, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, expected, proc.stderr)
        self.assertEqual(self.src.read_bytes(), original)
        if expected == 2:
            self.assertFalse(self.out.exists())
            self.assertFalse(list(self.root.glob(".gravityguard-stage-*")))
            return proc.stderr
        report = json.loads(proc.stdout)
        self.assertEqual(report["schema_match"]["gravity_version"], 21)
        self.assertFalse(report["live_activation"])
        self.assertEqual(report["audit"]["verdict"], "REVIEW_REQUIRED")
        with closing(sqlite3.connect(self.out.as_uri()+"?mode=ro",uri=True)) as db:
            self.assertEqual(db.execute("SELECT * FROM vw_gravity ORDER BY 1,2").fetchall(),
                             [('a.test',1,0), ('a.test',2,0), ('b.test',1,0)])
            self.assertEqual(db.execute("SELECT * FROM vw_antigravity").fetchall(), [('safe.test',3,0)])
            self.assertEqual(db.execute("SELECT domain FROM vw_allowlist").fetchall(), [('policy.test',)])
            self.assertEqual(db.execute("SELECT * FROM client_by_group").fetchall(), [(1,0)])
            info = dict(db.execute("SELECT property,value FROM info"))
            self.assertEqual((info["gravity_count"],info["antigravity_count"]), ("2","1"))
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(), [('ok',)])

    def test_unassigned_blocklist_matches_native_view(self):
        with closing(sqlite3.connect(self.src)) as db, db:
            db.execute("DELETE FROM adlist_by_group WHERE adlist_id=1")
            db.execute("UPDATE adlist SET enabled=0 WHERE id IN (2,3)")
            self.assertEqual(db.execute("SELECT * FROM vw_gravity").fetchall(),
                             [("old.test", 1, None)])
        proc = subprocess.run([sys.executable, "-m", "gravityguard.build_candidate",
            "--current", self.src, "--output", self.out, "--pihole-core", CORE,
            "--source-dir", self.root], text=True, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        audit = json.loads(proc.stdout)["audit"]
        stats = audit["global"]
        self.assertEqual((stats["current"], stats["removed"], stats["added"]), (1, 1, 2))
        self.assertEqual(audit["groups"]["Default"]["candidate"], 0)
        with closing(sqlite3.connect(self.out)) as db:
            self.assertEqual(db.execute("SELECT * FROM vw_gravity ORDER BY domain").fetchall(),
                             [("a.test", 1, None), ("b.test", 1, None)])

    def test_template(self):
        self.run_builder(1)

    def test_indexed(self):
        with closing(sqlite3.connect(self.src)) as db:
            for table in ("gravity", "antigravity"):
                db.execute(f"CREATE INDEX idx_{table} ON {table} (domain, adlist_id);")
        self.run_builder(1)

    def test_wrong_version(self):
        with closing(sqlite3.connect(self.src)) as db, db:
            db.execute("UPDATE info SET value='20' WHERE property='version'")
        self.assertIn("version 21", self.run_builder(2))

    def test_drift_despite_version(self):
        with closing(sqlite3.connect(self.src)) as db:
            db.execute("DROP TRIGGER tr_adlist_add")
        self.assertIn("Unrecognized", self.run_builder(2))

    def test_no_network_mode(self):
        self.assertIn("offline", self.run_builder(2, "--allow-host", "feed.test"))
