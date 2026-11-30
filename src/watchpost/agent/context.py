from __future__ import annotations

import logging
import threading

from . import rules
from .state import AgentState
from ..common.util import redact  # noqa: F401  (re-exported for collectors)


class Context:
    def __init__(self, config, state: AgentState):
        self.config, self.state = config, state
        self.stop = threading.Event()
        self.services: set[str] = set()
        self.watched: list[str] = []

    def is_service(self, name: str) -> bool:
        return rules.is_service_name(name, tuple(self.config.extra_services)) or name.lower() in self.services

    def report_secret_read(self, name, path, proc, lin, command=None, user=None):
        """Shared by the process and file collectors."""
        st = self.state
        if name in self.config.trusted_processes:
            return
        if path.startswith("/etc/") and name in rules.TRUSTED_SYSTEM_READERS:
            return
        key = f"{name}>{path}"
        # A helper process spawned by a service reading secrets is a classic post-exploit step.
        critical = bool(lin.service) and not self.is_service(name)
        if not critical:
            if st.learning:
                st.observe("fileread", key, f"{name} reads {path}")
                return
            if st.known("fileread", key):
                return
        keys = [f"svc:{lin.service}"] if lin.service else []
        if lin.ssh_ip:
            keys.append(f"ip:{lin.ssh_ip}")
        st.emit(
            "sensitive_file_read",
            "critical" if critical else "high",
            {"path": path, "process": name, "command": command, "user": user, "service": lin.service},
            keys=keys or [f"proc:{name}"],
            fingerprint=f"read:{name}:{path}",
            baseline_entries=[("fileread", key)],
            process=proc,
            ip=lin.ssh_ip,
        )


def run_loop(ctx: Context, name: str, interval: float, fn) -> threading.Thread:
    log = logging.getLogger(f"watchpost.{name}")

    def loop():
        while not ctx.stop.wait(interval):
            try:
                fn()
            except Exception:  # a collector must never take the agent down
                log.exception("collector error")

    t = threading.Thread(target=loop, name=name, daemon=True)
    t.start()
    return t
