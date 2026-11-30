"""Outbound connection monitoring: reverse shells, unfamiliar destinations, cloud metadata access."""
from __future__ import annotations

import ipaddress

import psutil

from .. import procs, rules
from ..context import Context
from ...common.constants import METADATA_IPS
from ...common.util import ip_prefix, redact

TMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")
SUSPICIOUS_KINDS = {"shell", "netcat", "inline-interpreter"}
DYNAMIC_FANOUT = 5  # >= this many learned destinations on one port => "talks to the whole internet"


class NetworkCollector:
    name = "network"

    def __init__(self, ctx: Context):
        self.ctx, self.seen = ctx, set()

    def tick(self) -> None:
        conns = psutil.net_connections(kind="inet")
        listening = {c.laddr.port for c in conns if c.status == psutil.CONN_LISTEN and c.laddr}
        current = set()
        for c in conns:
            if not c.raddr:
                continue
            rip, rport = c.raddr.ip, c.raddr.port
            if rip in METADATA_IPS:  # any state: these requests are very short-lived
                k = ("meta", c.pid)
                current.add(k)
                if k not in self.seen:
                    self.metadata(c.pid, rip)
                continue
            if c.status not in (psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT) or not c.pid:
                continue
            if c.laddr and c.laddr.port in listening:  # inbound to one of our services
                continue
            k = (c.pid, rip, rport)
            current.add(k)
            if k not in self.seen:
                self.outbound(c.pid, rip, rport)
        self.seen = current

    # ------------------------------------------------------------------
    def _who(self, pid):
        try:
            p = psutil.Process(pid)
            name, args = p.name(), p.cmdline()
            try:
                exe = p.exe()
            except (psutil.Error, OSError):
                exe = ""
            return name, args, exe, p.create_time()
        except (psutil.Error, OSError):
            return None

    def _suspicious(self, kind, exe):
        return kind in SUSPICIOUS_KINDS or exe.startswith(TMP_DIRS) or exe.endswith(" (deleted)")

    def metadata(self, pid, rip) -> None:
        ctx, st = self.ctx, self.ctx.state
        who = self._who(pid) if pid else None
        name, args, exe, ctime = who if who else ("unknown", [], "", 0)
        kind = rules.classify_child(name, args)
        lin = procs.lineage(pid, ctx.is_service) if pid and who else procs.Lineage()
        suspicious = self._suspicious(kind, exe)
        if st.known("metadata", name):
            return
        if not suspicious and st.learning:
            st.observe("metadata", name, f"{name} reads cloud metadata")
            return
        svc = lin.service or (name if ctx.is_service(name) else None)
        st.emit(
            "metadata_access", "critical" if suspicious else "high",
            {"process": name, "service": svc, "remote_ip": rip, "command": redact(" ".join(args))},
            keys=[f"svc:{svc}"] if svc else [f"proc:{name}"],
            fingerprint=f"meta:{name}", baseline_entries=[("metadata", name)],
            process={"pid": pid, "ctime": ctime, "name": name} if who else None,
        )

    def outbound(self, pid, rip, rport) -> None:
        ctx, st = self.ctx, self.ctx.state
        ip = ipaddress.ip_address(rip) if rip else None
        if ip is None or not ip.is_global:
            return
        who = self._who(pid)
        if not who:
            return
        name, args, exe, ctime = who
        kind = rules.classify_child(name, args)
        lin = procs.lineage(pid, ctx.is_service)
        own_service = ctx.is_service(name)
        suspicious = self._suspicious(kind, exe)
        if not (own_service or lin.service or kind or suspicious):
            return  # ordinary system tooling (apt, chrony ...) is out of scope
        key = f"{name}>{ip_prefix(rip)}:{rport}"
        if st.known("outbound", key):
            return
        if not suspicious:
            if st.learning:
                st.observe("outbound", key, f"{name} connects to {ip_prefix(rip)} port {rport}")
                return
            if st.known_with_prefix("outbound", f"{name}>", f":{rport}") >= DYNAMIC_FANOUT:
                return
        svc = lin.service or (name if own_service else None)
        st.emit(
            "outbound_connection", "critical" if suspicious else "medium",
            {"process": name, "remote_ip": rip, "remote_port": rport, "service": svc,
             "reverse_shell": suspicious, "command": redact(" ".join(args))},
            keys=[f"svc:{svc}"] if svc else [f"proc:{name}"],
            fingerprint=f"out:{name}:{rip}:{rport}", baseline_entries=[("outbound", key)],
            process={"pid": pid, "ctime": ctime, "name": name},
        )
