from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS servers (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, hostname TEXT, os TEXT, agent_version TEXT,
  secret_hash TEXT NOT NULL, enrolled_at REAL NOT NULL, last_seen REAL, status TEXT NOT NULL DEFAULT 'offline',
  mode TEXT NOT NULL DEFAULT 'learning', learning_until REAL NOT NULL, baseline_version INTEGER NOT NULL DEFAULT 1,
  maintenance_until REAL, ip TEXT, inventory TEXT, queue_size INTEGER DEFAULT 0, boot_time REAL
);
CREATE TABLE IF NOT EXISTS enrollment_tokens (
  token_hash TEXT PRIMARY KEY, created_at REAL NOT NULL, expires_at REAL NOT NULL, used_at REAL
);
CREATE TABLE IF NOT EXISTS baselines (
  id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, key TEXT NOT NULL, label TEXT, source TEXT NOT NULL DEFAULT 'learned',
  first_seen REAL, last_seen REAL, hits INTEGER DEFAULT 1, UNIQUE(server_id, kind, key)
);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT, server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  title TEXT, what TEXT, why TEXT, severity TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  event_count INTEGER NOT NULL DEFAULT 0, first_seen REAL, last_seen REAL,
  attacker_ip TEXT, process TEXT, baseline_entries TEXT, kinds TEXT
);
CREATE INDEX IF NOT EXISTS idx_inc_server ON incidents(server_id, status, last_seen);
CREATE INDEX IF NOT EXISTS idx_inc_last ON incidents(last_seen);
CREATE TABLE IF NOT EXISTS incident_keys (
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE, key TEXT NOT NULL,
  PRIMARY KEY (incident_id, key)
);
CREATE INDEX IF NOT EXISTS idx_keys_key ON incident_keys(key);
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT UNIQUE, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  server_id TEXT NOT NULL, kind TEXT NOT NULL, severity TEXT NOT NULL, ts REAL NOT NULL, data TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_inc ON events(incident_id, ts);
CREATE TABLE IF NOT EXISTS channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, name TEXT NOT NULL, config TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE, external_ref TEXT, sent_at REAL
);
CREATE TABLE IF NOT EXISTS actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  server_id TEXT NOT NULL, type TEXT NOT NULL, params TEXT, status TEXT NOT NULL DEFAULT 'pending',
  actor TEXT, via TEXT, result TEXT, created_at REAL, sent_at REAL, completed_at REAL
);
CREATE INDEX IF NOT EXISTS idx_actions_srv ON actions(server_id, status);
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS geo_cache (ip TEXT PRIMARY KEY, data TEXT, ts REAL);
"""


def jl(text, default=None):
    try:
        return json.loads(text) if text else default
    except ValueError:
        return default


class Database:
    def __init__(self, path):
        self.path = str(path)
        self._write_lock = threading.Lock()
        c = self._connect()
        try:
            c.executescript(SCHEMA)
        finally:
            c.close()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=20, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA synchronous=NORMAL")
        return c

    @contextmanager
    def read(self):
        c = self._connect()
        try:
            yield c
        finally:
            c.close()

    @contextmanager
    def write(self):
        """Serialised write transaction (commit on success, rollback on error)."""
        with self._write_lock:
            c = self._connect()
            try:
                c.execute("BEGIN IMMEDIATE")
                yield c
                c.execute("COMMIT")
            except BaseException:
                if c.in_transaction:
                    c.execute("ROLLBACK")
                raise
            finally:
                c.close()

    # small key/value helpers --------------------------------------------------
    def get_meta(self, key: str):
        with self.read() as c:
            r = c.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
            return r["v"] if r else None

    def set_meta(self, key: str, value: str) -> None:
        with self.write() as c:
            c.execute("INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (key, value))
