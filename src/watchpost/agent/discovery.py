"""Automatic environment discovery: what is running and what is listening."""
from __future__ import annotations

import psutil

from . import rules


def discover(extra=()) -> dict:
    services: dict[str, set] = {}
    public_ports: set[int] = set()
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError):
        conns = []
    for c in conns:
        if c.status != psutil.CONN_LISTEN or not c.pid or not c.laddr:
            continue
        ip = c.laddr.ip
        public = not (ip.startswith("127.") or ip == "::1")
        try:
            name = psutil.Process(c.pid).name()
        except (psutil.Error, OSError):
            continue
        if public:
            public_ports.add(c.laddr.port)
        is_svc = rules.is_service_name(name, extra) or (public and name not in rules.IGNORED_LISTENERS)
        if is_svc:
            services.setdefault(name, set()).add(c.laddr.port)
    return {
        "services": [{"name": n, "ports": sorted(p)} for n, p in sorted(services.items())],
        "ports": sorted(public_ports),
    }
