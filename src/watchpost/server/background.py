"""Periodic server-side work: tamper detection (lost agents), learning→active, housekeeping."""
from __future__ import annotations

import logging
import threading
import time

from . import engine

log = logging.getLogger("watchpost.background")


class Background:
    def __init__(self, svc):
        self.svc = svc
        self._stop = threading.Event()
        self._started = time.time()
        self._last_purge = 0.0

    def start(self) -> None:
        threading.Thread(target=self._loop, name="background", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(5):
            try:
                self.tick()
            except Exception:
                log.exception("background tick failed")

    def tick(self, now: float | None = None) -> None:
        svc, now = self.svc, now or time.time()
        lost = []
        with svc.db.write() as c:
            if now - self._started > 2 * svc.settings.offline_after:  # grace period after our own restart
                lost = [dict(r) for r in c.execute(
                    "SELECT * FROM servers WHERE status='online' AND last_seen < ?", (now - svc.settings.offline_after,))]
                c.execute("UPDATE servers SET status='offline' WHERE status='online' AND last_seen < ?",
                          (now - svc.settings.offline_after,))
            c.execute("UPDATE servers SET mode='active', baseline_version=baseline_version+1 "
                      "WHERE mode='learning' AND learning_until <= ?", (now,))
            c.execute("UPDATE actions SET status='failed', result='the agent did not respond in time', completed_at=? "
                      "WHERE status IN ('pending','sent') AND created_at < ?", (now, now - 600))
        for s in lost:
            if s["maintenance_until"] and s["maintenance_until"] > now:
                continue
            for inc_id, reason in engine.agent_offline(svc, s):
                svc.notifier.dispatch(inc_id, reason)
        if now - self._last_purge > 3600:
            self._purge(now)
            self._last_purge = now

    def _purge(self, now: float) -> None:
        cutoff = now - self.svc.settings.retention_days * 86400
        with self.svc.db.write() as c:
            c.execute("DELETE FROM incidents WHERE last_seen < ? AND status != 'open'", (cutoff,))
            c.execute("DELETE FROM enrollment_tokens WHERE expires_at < ?", (now - 86400,))
            c.execute("DELETE FROM geo_cache WHERE ts < ?", (now - 30 * 86400,))
