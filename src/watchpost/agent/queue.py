from __future__ import annotations

import json
import sqlite3
import threading

from ..common.constants import SEV_RANK

MAX_ROWS = 20000


class EventQueue:
    """Durable local queue so events survive restarts and network outages."""

    def __init__(self, path: str):
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS q (id INTEGER PRIMARY KEY AUTOINCREMENT, sev INTEGER, payload TEXT)"
        )
        self._lock = threading.Lock()
        self.wake = threading.Event()

    def put(self, event: dict) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO q(sev, payload) VALUES (?, ?)",
                (SEV_RANK.get(event.get("severity", "info"), 0), json.dumps(event)),
            )
            n = self._db.execute("SELECT COUNT(*) FROM q").fetchone()[0]
            if n > MAX_ROWS:  # drop the least important, oldest first
                self._db.execute(
                    "DELETE FROM q WHERE id IN (SELECT id FROM q ORDER BY sev ASC, id ASC LIMIT ?)",
                    (n - MAX_ROWS + 1000,),
                )
        self.wake.set()

    def peek(self, limit: int = 100):
        with self._lock:
            rows = self._db.execute(
                "SELECT id, payload FROM q ORDER BY sev DESC, id ASC LIMIT ?", (limit,)
            ).fetchall()
        return [r[0] for r in rows], [json.loads(r[1]) for r in rows]

    def ack(self, ids) -> None:
        if not ids:
            return
        with self._lock:
            self._db.executemany("DELETE FROM q WHERE id = ?", [(i,) for i in ids])

    def size(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM q").fetchone()[0]
