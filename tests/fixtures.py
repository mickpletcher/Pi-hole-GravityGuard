"""Shared synthetic gravity databases and staged feed data."""
from pathlib import Path
import sqlite3
import tempfile

from gravityguard.build_candidate import url_hash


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


class CandidateFixture:
    """Mixin for test cases needing a disposable candidate workspace."""

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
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

    def write(self,url,content):
        (self.feeds/(url_hash(url)+".txt")).write_text(content)
