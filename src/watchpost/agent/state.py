from __future__ import annotations

import threading
import time
import uuid

from .queue import EventQueue


class AgentState:
    """Shared between collectors: learning mode, learned baseline, event emission with cooldowns."""

    COOLDOWN = 60.0

    def __init__(self, queue: EventQueue):
        self.queue = queue
        self.mode = "learning"
        self.baseline_version = 0
        self._baseline: set[tuple[str, str]] = set()
        self._observed: set[tuple[str, str]] = set()
        self._last_emit: dict[str, float] = {}
        self._lock = threading.Lock()

    # --- baseline -----------------------------------------------------
    @property
    def learning(self) -> bool:
        return self.mode == "learning"

    def known(self, kind: str, key: str) -> bool:
        return (kind, key) in self._baseline

    def known_with_prefix(self, kind: str, prefix: str, suffix: str) -> int:
        return sum(1 for k, v in self._baseline if k == kind and v.startswith(prefix) and v.endswith(suffix))

    def apply_sync(self, mode: str, version: int | None, entries) -> None:
        with self._lock:
            self.mode = mode
            if entries is not None:
                self._baseline = {(k, v) for k, v in entries}
                self.baseline_version = version or 0

    # --- emission -----------------------------------------------------
    def observe(self, kind: str, key: str, label: str) -> None:
        if (kind, key) in self._observed or self.known(kind, key):
            return
        self._observed.add((kind, key))
        self._send("observation", "info", {"category": kind, "key": key, "label": label})

    def emit(self, kind, severity, data, keys=(), fingerprint=None, baseline_entries=(), process=None, ip=None):
        fp = fingerprint or f"{kind}:{sorted(data.items())!r}"
        now = time.time()
        with self._lock:
            if now - self._last_emit.get(fp, 0) < self.COOLDOWN:
                return False
            self._last_emit[fp] = now
            if len(self._last_emit) > 5000:
                self._last_emit = {k: v for k, v in self._last_emit.items() if now - v < self.COOLDOWN}
        self._send(kind, severity, data, list(keys), baseline_entries, process, ip)
        return True

    def _send(self, kind, severity, data, keys=None, baseline_entries=(), process=None, ip=None):
        ev = {"id": uuid.uuid4().hex, "ts": time.time(), "kind": kind, "severity": severity, "data": data}
        if keys:
            ev["keys"] = keys
        if baseline_entries:
            ev["baseline_entries"] = [list(e) for e in baseline_entries]
        if process:
            ev["process"] = process
        if ip:
            ev["ip"] = ip
        self.queue.put(ev)
