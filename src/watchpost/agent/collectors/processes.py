"""Detects web apps / databases spawning shells or download tools, and secret-reading commands."""
from __future__ import annotations

import psutil

from .. import procs, rules
from ..context import Context
from ...common.util import redact


class ProcessCollector:
    name = "processes"

    def __init__(self, ctx: Context):
        self.ctx, self.seen, self.first = ctx, set(), True

    def tick(self) -> None:
        current = set()
        for p in psutil.process_iter(["pid", "name", "create_time"]):
            pid, name, ctime = p.info["pid"], p.info["name"], p.info["create_time"]
            if pid is None or ctime is None:
                continue
            k = (pid, ctime)
            current.add(k)
            if k not in self.seen and not self.first:
                self.inspect(pid, name or "?", ctime)
        self.seen, self.first = current, False

    def inspect(self, pid: int, name: str, ctime: float) -> None:
        ctx, st = self.ctx, self.ctx.state
        try:
            p = psutil.Process(pid)
            args, user, tty = p.cmdline(), p.username(), p.terminal()
        except (psutil.Error, OSError):
            return
        if not args:
            return
        kind = rules.classify_child(name, args)
        secrets = rules.sensitive_paths_in(args)
        if not kind and not secrets:
            return
        lin = procs.lineage(pid, ctx.is_service)
        raw = " ".join(args)
        cmd = redact(raw)
        proc = {"pid": pid, "ctime": ctime, "name": name}

        if kind and lin.service:
            key = f"{lin.service}>{name}"
            obvious = rules.suspicious_cmd(raw)
            data = {"service": lin.service, "child": name, "child_kind": kind, "command": cmd,
                    "user": user, "chain": lin.chain[:6], "obvious": obvious}
            if obvious or (not st.learning and not st.known("exec", key)):
                st.emit("rce_child_process", "critical" if obvious else "high", data,
                        keys=[f"svc:{lin.service}"], fingerprint=f"rce:{key}",
                        baseline_entries=[("exec", key)], process=proc)
            elif st.learning:
                st.observe("exec", key, f"{lin.service} runs {name}")

        if secrets and (lin.service or not tty):
            for path in secrets[:3]:
                ctx.report_secret_read(name, path, proc, lin, command=cmd, user=user)
