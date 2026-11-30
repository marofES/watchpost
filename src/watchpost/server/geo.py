from __future__ import annotations

import ipaddress
import json
import logging
import time

log = logging.getLogger("watchpost.geo")
TTL = 30 * 86400


class Geo:
    """IP -> country / ISP. Results are cached; lookups fail soft. Set WATCHPOST_GEO_PROVIDER=none to disable."""

    def __init__(self, db, provider: str = "ipwho"):
        self.db, self.provider = db, provider
        self._bad: dict[str, float] = {}

    def lookup(self, ip: str) -> dict:
        empty = {"country": None, "asn": None, "org": None, "private": False}
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return empty
        if not addr.is_global:
            return {**empty, "private": True}
        if self.provider == "none":
            return empty
        with self.db.read() as c:
            r = c.execute("SELECT data, ts FROM geo_cache WHERE ip=?", (ip,)).fetchone()
        if r and time.time() - r["ts"] < TTL:
            return json.loads(r["data"])
        if time.time() - self._bad.get(ip, 0) < 600:
            return empty
        try:
            import httpx
            resp = httpx.get(f"https://ipwho.is/{ip}", timeout=2.0)
            j = resp.json()
            if not j.get("success"):
                raise ValueError(j.get("message", "lookup failed"))
            conn = j.get("connection") or {}
            out = {"country": j.get("country_code"), "asn": f"AS{conn['asn']}" if conn.get("asn") else None,
                   "org": conn.get("isp") or conn.get("org"), "private": False}
        except Exception as exc:
            log.info("geo lookup failed for %s: %s", ip, exc)
            self._bad[ip] = time.time()
            return empty
        with self.db.write() as c:
            c.execute("INSERT OR REPLACE INTO geo_cache(ip,data,ts) VALUES(?,?,?)", (ip, json.dumps(out), time.time()))
        return out
