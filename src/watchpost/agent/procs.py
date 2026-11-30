"""Process-tree helpers used to decide *who* did something."""
from __future__ import annotations

from dataclasses import dataclass, field

import psutil

from .rules import SESSION_BOUNDARY


def info(pid: int):
    try:
        p = psutil.Process(pid)
        return {"pid": pid, "name": p.name(), "ppid": p.ppid(), "ctime": p.create_time()}
    except (psutil.Error, OSError):
        return None


def ancestry(pid: int, limit: int = 15) -> list:
    out, seen, cur = [], {pid}, info(pid)
    while cur and len(out) < limit:
        ppid = cur["ppid"]
        if ppid <= 0 or ppid in seen:
            break
        seen.add(ppid)
        cur = info(ppid)
        if cur:
            out.append(cur)
    return out


def ssh_remote_ip(pid: int):
    try:
        p = psutil.Process(pid)
        conns = p.net_connections(kind="inet") if hasattr(p, "net_connections") else p.connections(kind="inet")
    except (psutil.Error, OSError):
        return None
    for c in conns:
        if c.raddr and c.status == psutil.CONN_ESTABLISHED:
            return c.raddr.ip
    return None


@dataclass
class Lineage:
    service: str | None = None     # nearest service ancestor (e.g. "nginx")
    ssh_ip: str | None = None      # remote IP if the process lives in an SSH session
    chain: list = field(default_factory=list)


def lineage(pid: int, is_service) -> Lineage:
    out = Lineage()
    for a in ancestry(pid):
        out.chain.append(a["name"])
        if a["name"] in SESSION_BOUNDARY:
            out.ssh_ip = ssh_remote_ip(a["pid"]) if a["name"].startswith("sshd") else None
            break
        if is_service(a["name"]):
            out.service = a["name"]
            break
    return out
