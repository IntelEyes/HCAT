"""Case store: one SQLite database per incident case. Standard library only."""
import json
import os
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS sources(id INTEGER PRIMARY KEY, path TEXT, kind TEXT, sha256 TEXT, size INTEGER,
  ingested TEXT, records INTEGER, note TEXT);
CREATE TABLE IF NOT EXISTS hosts(name TEXT PRIMARY KEY, ips TEXT, os TEXT, role TEXT, domain TEXT, archive TEXT,
  collected TEXT, verdict TEXT, risk INTEGER, ioc INTEGER, high INTEGER, medium INTEGER, info TEXT);
CREATE TABLE IF NOT EXISTS findings(host TEXT, fid TEXT, severity TEXT, basis TEXT, tactic TEXT, technique TEXT,
  category TEXT, chk TEXT, detail TEXT, evidence TEXT, reasoning TEXT, recommendation TEXT);
CREATE TABLE IF NOT EXISTS events(ts TEXT, host TEXT, source TEXT, kind TEXT, src_ip TEXT, dst_ip TEXT,
  dst_port INTEGER, usr TEXT, process TEXT, detail TEXT, severity TEXT);
CREATE TABLE IF NOT EXISTS flows(ts TEXT, te TEXT, src TEXT, dst TEXT, sport INTEGER, dport INTEGER, proto TEXT,
  bytes INTEGER, pkts INTEGER, action TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS dns(ts TEXT, client TEXT, query TEXT, qtype TEXT, answer TEXT, rcode TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS http(ts TEXT, client TEXT, server TEXT, host TEXT, method TEXT, uri TEXT, status TEXT,
  ua TEXT, bytes INTEGER, source TEXT);
CREATE TABLE IF NOT EXISTS alerts(ts TEXT, src TEXT, dst TEXT, dport INTEGER, signature TEXT, severity TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS files(host TEXT, path TEXT, sha256 TEXT, size INTEGER, created TEXT, modified TEXT,
  first_exec TEXT, last_exec TEXT, exec_count INTEGER, exec_evidence TEXT, signer TEXT, ftype TEXT, arch TEXT,
  compiled TEXT, capabilities TEXT, purpose TEXT, confidence TEXT, iocs TEXT, reason TEXT, sample INTEGER, info TEXT);
CREATE TABLE IF NOT EXISTS chains(host TEXT, cid TEXT, product TEXT, vulnerable TEXT, attempts INTEGER, outcome TEXT,
  confidence TEXT, evidence TEXT);
CREATE TABLE IF NOT EXISTS targets(name TEXT PRIMARY KEY, address TEXT, os TEXT, usr TEXT, port INTEGER, zone TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS deployments(id INTEGER PRIMARY KEY, target TEXT, method TEXT, state TEXT, started TEXT, finished TEXT,
  message TEXT, archive TEXT);
CREATE TABLE IF NOT EXISTS enrich(key TEXT, provider TEXT, data TEXT, ts TEXT, PRIMARY KEY(key, provider));
CREATE INDEX IF NOT EXISTS ix_ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_ev_host ON events(host);
CREATE INDEX IF NOT EXISTS ix_fl_src ON flows(src);
CREATE INDEX IF NOT EXISTS ix_fl_dst ON flows(dst);
CREATE INDEX IF NOT EXISTS ix_fi_host ON findings(host);
"""


class Store:
    def __init__(self, case_dir):
        self.case_dir = case_dir
        os.makedirs(case_dir, exist_ok=True)
        for sub in ("incoming", "collected", "reports", "samples", "cache"):
            os.makedirs(os.path.join(case_dir, sub), exist_ok=True)
        self.path = os.path.join(case_dir, "case.db")
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    def meta(self, k, v=None):
        with self.lock:
            if v is None:
                r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
                return r[0] if r else None
            self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, str(v)))
            self.db.commit()

    def insert(self, table, rows):
        rows = list(rows)
        if not rows:
            return 0
        cols = list(rows[0].keys())
        q = "INSERT INTO %s(%s) VALUES(%s)" % (table, ",".join(cols), ",".join("?" * len(cols)))
        with self.lock:
            self.db.executemany(q, [tuple(r.get(c) for c in cols) for r in rows])
            self.db.commit()
        return len(rows)

    def upsert_host(self, row):
        with self.lock:
            self.db.execute("DELETE FROM hosts WHERE name=?", (row["name"],))
            self.db.execute("DELETE FROM findings WHERE host=?", (row["name"],))
            self.db.execute("DELETE FROM files WHERE host=?", (row["name"],))
            self.db.execute("DELETE FROM chains WHERE host=?", (row["name"],))
            self.db.execute("DELETE FROM flows WHERE source LIKE ?", ("host:%s:%%" % row["name"],))
            self.db.execute("DELETE FROM events WHERE host=? AND source LIKE 'host:%'", (row["name"],))
            self.db.commit()
        self.insert("hosts", [row])

    def q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def source_seen(self, sha256):
        return bool(self.q("SELECT 1 FROM sources WHERE sha256=?", (sha256,)))

    def get_enrich(self, key, provider):
        r = self.q("SELECT data FROM enrich WHERE key=? AND provider=?", (key, provider))
        return json.loads(r[0]["data"]) if r else None

    def put_enrich(self, key, provider, data, ts):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO enrich VALUES(?,?,?,?)", (key, provider, json.dumps(data), ts))
            self.db.commit()
