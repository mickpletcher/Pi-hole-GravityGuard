import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from gravityguard.core import AuditError
from gravityguard.build_candidate import build, url_hash, checked_url, fetch_https, MAX_BYTES
from test_gravityguard import fixture

class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.base=self.root/"base.db"
        self.result=self.root/"candidate.db"
        self.feeds=self.root/"feeds"
        self.feeds.mkdir()
        self.a="https://a.example.test/feed"
        self.b="https://b.example.test/feed"
        self.c="https://disabled.example.test/feed"
        self.d="https://allowed.example.test/feed"
        fixture(self.base,[("old.test",1),("shared.test",1),("shared.test",2),("disabled.test",3)],
                [(1,self.a,1,0,1,[0]),(2,self.b,1,0,1,[1]),(3,self.c,0,0,1,[0]),(4,self.d,1,1,1,[0])])
        with sqlite3.connect(self.base) as db:
            db.executescript("""
            ALTER TABLE adlist ADD COLUMN date_updated INTEGER;
            ALTER TABLE adlist ADD COLUMN number INTEGER;
            ALTER TABLE adlist ADD COLUMN invalid_domains INTEGER;
            ALTER TABLE adlist ADD COLUMN abp_entries INTEGER;
            CREATE TABLE antigravity(domain TEXT NOT NULL,adlist_id INTEGER REFERENCES adlist(id));
            CREATE TABLE info(property TEXT PRIMARY KEY,value TEXT);
            CREATE TABLE domainlist(id INTEGER PRIMARY KEY,type INTEGER,domain TEXT,enabled INTEGER);
            CREATE TABLE domainlist_by_group(domainlist_id INTEGER,group_id INTEGER);
            CREATE TABLE client(id INTEGER PRIMARY KEY,ip TEXT);
            CREATE TABLE client_by_group(client_id INTEGER,group_id INTEGER);
            INSERT INTO info VALUES('version','19');
            INSERT INTO domainlist VALUES(1,0,'manually-allowed.test',1);
            INSERT INTO domainlist_by_group VALUES(1,1);
            INSERT INTO client VALUES(1,'192.0.2.123');
            INSERT INTO client_by_group VALUES(1,1);
            INSERT INTO antigravity VALUES('old-allow.test',4);
            """)
        self.write(self.a,"# source comment\nShared.Test.\nnew.test\nnew.test\n")
        self.write(self.b,"shared.test\nother.test\n")
        self.write(self.d,"new-allow.test\n")
    def tearDown(self):
        self.temp.cleanup()
    def write(self,url,content):
        (self.feeds/(url_hash(url)+".txt")).write_text(content)
    def test_independent_rebuild_preserves_policy_and_source_associations(self):
        before=self.base.read_bytes()
        r=build(self.base,self.result,self.feeds)
        self.assertEqual(before,self.base.read_bytes())
        self.assertEqual(r["state"],"STAGED_FOR_MANUAL_REVIEW")
        self.assertFalse(r["live_activation"])
        self.assertEqual(r["audit"]["global"]["removed"],1)
        self.assertEqual(r["audit"]["global"]["added"],2)
        self.assertEqual(r["audit"]["verdict"],"REVIEW_REQUIRED")
        self.assertEqual(self.result.stat().st_mode & 0o777,0o600)
        self.assertNotIn(self.a,json.dumps(r))
        with sqlite3.connect(self.result) as db:
            self.assertEqual(db.execute("SELECT domain,adlist_id FROM gravity ORDER BY adlist_id,domain").fetchall(),
                             [("new.test",1),("shared.test",1),("other.test",2),("shared.test",2)])
            self.assertEqual(db.execute("SELECT * FROM antigravity").fetchall(),[("new-allow.test",4)])
            self.assertEqual(db.execute("SELECT * FROM domainlist").fetchall(),[(1,0,"manually-allowed.test",1)])
            self.assertEqual(db.execute("SELECT * FROM client_by_group").fetchall(),[(1,1)])
            self.assertEqual(db.execute("SELECT * FROM adlist_by_group ORDER BY adlist_id").fetchall(),[(1,0),(2,1),(3,0),(4,0)])
            self.assertEqual(db.execute("SELECT number,status FROM adlist WHERE id=1").fetchone(),(2,0))
            self.assertEqual(db.execute("SELECT value FROM info WHERE property='version'").fetchone(),("19",))
    def test_fails_closed_missing_empty_or_invalid_feed(self):
        original=self.base.read_bytes()
        for data in (None,"# no content\n","valid.test\n<html>error</html>","||test.example^\n","0.0.0.0 host.test\n"):
            with self.subTest(data=data):
                if data is None:
                    (self.feeds/(url_hash(self.b)+".txt")).unlink()
                else:
                    self.write(self.b,data)
                with self.assertRaises(AuditError):
                    build(self.base,self.result,self.feeds)
                self.assertFalse(self.result.exists())
                self.assertEqual(original,self.base.read_bytes())
    def test_never_overwrite_or_use_live_name(self):
        self.result.write_bytes(b"unchanged")
        with self.assertRaises(AuditError):
            build(self.base,self.result,self.feeds)
        self.assertEqual(self.result.read_bytes(),b"unchanged")
        with self.assertRaises(AuditError):
            build(self.base,self.root/"gravity.db",self.feeds)
    def test_remote_mode_mocked_no_pihole_invocation(self):
        with patch("gravityguard.build_candidate.fetch_https",side_effect=[b"shared.test\nnew.test",b"shared.test\nother.test",b"new-allow.test"]) as mock:
            r=build(self.base,self.result,allowed_hosts=("a.example.test","b.example.test","allowed.example.test"))
        self.assertEqual(mock.call_count,3)
        self.assertEqual(r["sources"][0]["freshness"],"downloaded_https")
        with sqlite3.connect(self.result) as db:
            self.assertEqual(db.execute("SELECT status FROM adlist WHERE id=1").fetchone(),(1,))
    def test_remote_mode_refuses_unapproved_host_before_any_download(self):
        with patch("gravityguard.build_candidate.fetch_https") as mock:
            with self.assertRaises(AuditError):
                build(self.base,self.result,allowed_hosts=("a.example.test",))
        mock.assert_not_called()
        self.assertFalse(self.result.exists())
    def test_remote_failure_publishes_no_candidate(self):
        with patch("gravityguard.build_candidate.fetch_https",side_effect=[b"one.test",OSError("secret")]):
            with self.assertRaisesRegex(AuditError,"OSError"):
                build(self.base,self.result,allowed_hosts=("a.example.test","b.example.test","allowed.example.test"))
        self.assertFalse(self.result.exists())
    def test_url_validation_and_private_ip_rejection(self):
        for url in ("http://a.example.test/feed","https://user:secret@a.example.test/feed",
                    "https://a.example.test:8443/feed","https://a.example.test/feed#frag"):
            with self.assertRaises(AuditError):
                checked_url(url,{"a.example.test"})
        with patch("gravityguard.build_candidate.socket.getaddrinfo",return_value=[(2,1,6,"",("127.0.0.1",443))]):
            with self.assertRaises(AuditError):
                fetch_https(self.a,{"a.example.test"})
    def test_https_response_validation_and_pinned_connection(self):
        for status,media,length,data,ok in [(200,"text/plain","8",[b"one.test",b""],True),
                                             (302,"text/plain","8",[b"one.test",b""],False),
                                             (200,"text/html","8",[b"one.test",b""],False),
                                             (200,"text/plain","9",[b"one.test",b""],False)]:
            with self.subTest(status=status,media=media,length=length):
                response=MagicMock()
                response.status=status
                response.getheader.side_effect=lambda k,default=None: {"Content-Type":media,"Content-Length":length}.get(k,default)
                response.read.side_effect=data
                connection=MagicMock()
                connection.getresponse.return_value=response
                with patch("gravityguard.build_candidate.socket.getaddrinfo",return_value=[(2,1,6,"",("93.184.216.34",443))]), \
                     patch("gravityguard.build_candidate.http.client.HTTPSConnection",return_value=connection), \
                     patch("gravityguard.build_candidate.socket.create_connection") as socket_connect:
                    if ok:
                        self.assertEqual(fetch_https(self.a,{"a.example.test"}),b"one.test")
                        connection._create_connection(("a.example.test",443),30,None)
                        socket_connect.assert_called_once_with(("93.184.216.34",443),30,None)
                    else:
                        with self.assertRaises(AuditError):
                            fetch_https(self.a,{"a.example.test"})
                connection.close.assert_called_once()
    def test_cli_offline_and_errors(self):
        cmd=[sys.executable,str(Path(__file__).resolve().parents[1]/"build_candidate.py"),
             "--current",str(self.base),"--output",str(self.result),"--source-dir",str(self.feeds)]
        out=subprocess.run(cmd,text=True,capture_output=True)
        self.assertEqual(out.returncode,1,out.stderr)
        self.assertEqual(json.loads(out.stdout)["state"],"STAGED_FOR_MANUAL_REVIEW")
        out=subprocess.run(cmd,text=True,capture_output=True)
        self.assertEqual(out.returncode,2,out.stderr)
        self.assertFalse(out.stdout)

if __name__=="__main__": unittest.main()
