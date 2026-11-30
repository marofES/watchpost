"""Ingestion, baseline learning, login-anomaly scoring and incident correlation."""
from __future__ import annotations

import json
import time

from ..common.constants import BASELINE_KINDS, EVENT_KINDS, SEV_RANK, SEVERITIES
from ..common.util import ip_prefix
from .db import jl
from .explain import explain

CORRELATION_WINDOW = 30 * 60   # events sharing an actor/service within 30 minutes form one incident
MAX_STORED_EVENTS = 500        # per incident; beyond this only the counter moves
MAX_BASELINE_ROWS = 5000


def clean_event(raw) -> dict | None:
    """Validate one untrusted event from an agent."""
    if not isinstance(raw, dict):
        return None
    try:
        ev = {
            "id": str(raw["id"])[:64], "ts": float(raw["ts"]), "kind": str(raw["kind"]),
            "severity": str(raw.get("severity", "info")), "data": raw.get("data") or {},
            "keys": [str(k)[:120] for k in (raw.get("keys") or [])[:8]],
            "baseline_entries": [], "process": None, "ip": None,
        }
    except (KeyError, TypeError, ValueError):
        return None
    if ev["kind"] not in EVENT_KINDS or ev["severity"] not in SEVERITIES or not isinstance(ev["data"], dict):
        return None
    if len(json.dumps(ev["data"])) > 8192:
        return None
    for e in (raw.get("baseline_entries") or [])[:10]:
        if isinstance(e, (list, tuple)) and len(e) == 2 and e[0] in BASELINE_KINDS:
            ev["baseline_entries"].append([e[0], str(e[1])[:300]])
    p = raw.get("process")
    if isinstance(p, dict) and isinstance(p.get("pid"), int):
        ev["process"] = {"pid": p["pid"], "ctime": float(p.get("ctime", 0)), "name": str(p.get("name", ""))[:80]}
    if raw.get("ip"):
        ev["ip"] = str(raw["ip"])[:64]
    return ev


def add_baseline(c, server_id: str, kind: str, key: str, label: str, source: str, now: float) -> bool:
    row = c.execute("SELECT id FROM baselines WHERE server_id=? AND kind=? AND key=?", (server_id, kind, key)).fetchone()
    if row:
        c.execute("UPDATE baselines SET last_seen=?, hits=hits+1, source=CASE WHEN ?='whitelist' THEN 'whitelist' ELSE source END "
                  "WHERE id=?", (now, source, row["id"]))
        return False
    if c.execute("SELECT COUNT(*) n FROM baselines WHERE server_id=?", (server_id,)).fetchone()["n"] >= MAX_BASELINE_ROWS:
        return False
    c.execute("INSERT INTO baselines(server_id,kind,key,label,source,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
              (server_id, kind, key, label, source, now, now))
    c.execute("UPDATE servers SET baseline_version=baseline_version+1 WHERE id=?", (server_id,))
    return True


def _login_event(c, server, ev, now):
    """Decide whether a privileged login is unusual. Returns a detection event, or None."""
    d = ev["data"]
    ip = str(d.get("ip", ""))
    geo = d.get("geo") or {}
    keys = []
    if not geo.get("private") and geo.get("country"):
        keys.append(f"country:{geo['country']}")
        if geo.get("asn"):
            keys.append(f"asn:{geo['asn']}")
    else:
        keys.append(f"net:{ip_prefix(ip)}")
    hour = time.gmtime(ev["ts"]).tm_hour
    keys.append(f"hour:{hour}")
    base = {r["key"] for r in c.execute("SELECT key FROM baselines WHERE server_id=? AND kind='login'", (server["id"],))}
    if server["mode"] == "learning" or not base:
        for k in keys:
            add_baseline(c, server["id"], "login", k, f"Admin login {k}", "learned", now)
        return None
    score, reasons = 0, []
    country = next((k for k in keys if k.startswith("country:")), None)
    asn = next((k for k in keys if k.startswith("asn:")), None)
    net = next((k for k in keys if k.startswith("net:")), None)
    if country and country not in base:
        score += 3
        reasons.append(f"first login from {country[8:]}")
    elif asn and asn not in base:
        score += 2
        reasons.append(f"new internet provider ({geo.get('org') or asn[4:]})")
    elif net and net not in base:
        score += 2
        reasons.append(f"new network {net[4:]}")
    hours = {int(k[5:]) for k in base if k.startswith("hour:")}
    if hours and all(min((hour - h) % 24, (h - hour) % 24) > 1 for h in hours):
        score += 1
        reasons.append(f"unusual time ({hour:02d}:00 UTC)")
    if score == 0:
        return None
    sev = {1: "low", 2: "medium", 3: "high"}.get(score, "critical")
    return {**ev, "kind": "admin_login_anomaly", "severity": sev, "data": {**d, "reasons": reasons, "geo": geo},
            "baseline_entries": [["login", k] for k in keys]}


def _correlate(c, server, ev, now):
    keys = ev["keys"] or [f"kind:{ev['kind']}"]
    marks = ",".join("?" * len(keys))
    inc = c.execute(
        f"SELECT i.* FROM incidents i JOIN incident_keys k ON k.incident_id=i.id "
        f"WHERE i.server_id=? AND k.key IN ({marks}) AND i.status IN ('open','mitigated') AND i.last_seen>=? "
        f"ORDER BY i.last_seen DESC LIMIT 1", (server["id"], *keys, now - CORRELATION_WINDOW)).fetchone()
    title, what, why = explain(ev["kind"], ev["data"], server["name"])
    sev, ts = ev["severity"], ev["ts"]
    if inc is None:
        cur = c.execute(
            "INSERT INTO incidents(server_id,title,what,why,severity,status,event_count,first_seen,last_seen,"
            "attacker_ip,process,baseline_entries,kinds) VALUES(?,?,?,?,?,'open',1,?,?,?,?,?,?)",
            (server["id"], title, what, why, sev, ts, ts, ev["ip"],
             json.dumps(ev["process"]) if ev["process"] else None,
             json.dumps(ev["baseline_entries"]), json.dumps([ev["kind"]])))
        inc_id, reason = cur.lastrowid, "new"
    else:
        inc_id = inc["id"]
        reason = "escalated" if SEV_RANK[sev] > SEV_RANK[inc["severity"]] or inc["status"] == "mitigated" else None
        top = SEV_RANK[sev] >= SEV_RANK[inc["severity"]]
        kinds = list(dict.fromkeys(jl(inc["kinds"], []) + [ev["kind"]]))
        entries = jl(inc["baseline_entries"], [])
        for e in ev["baseline_entries"]:
            if e not in entries:
                entries.append(e)
        c.execute(
            "UPDATE incidents SET severity=?, status='open', event_count=event_count+1, last_seen=?, "
            "title=?, what=?, why=?, attacker_ip=?, process=?, baseline_entries=?, kinds=? WHERE id=?",
            (sev if top else inc["severity"], max(ts, inc["last_seen"]),
             title if top else inc["title"], what if top else inc["what"], why if top else inc["why"],
             ev["ip"] or inc["attacker_ip"],
             json.dumps(ev["process"]) if ev["process"] else inc["process"],
             json.dumps(entries[:20]), json.dumps(kinds), inc_id))
    for k in keys:
        c.execute("INSERT OR IGNORE INTO incident_keys(incident_id,key) VALUES(?,?)", (inc_id, k))
    n = c.execute("SELECT event_count FROM incidents WHERE id=?", (inc_id,)).fetchone()["event_count"]
    if n <= MAX_STORED_EVENTS:
        c.execute("INSERT OR IGNORE INTO events(uid,incident_id,server_id,kind,severity,ts,data) VALUES(?,?,?,?,?,?,?)",
                  (ev["id"], inc_id, server["id"], ev["kind"], sev, ts, json.dumps(ev["data"])))
    return inc_id, reason


def ingest(svc, server_id: str, events: list) -> list:
    """Process a batch of validated events. Returns [(incident_id, 'new'|'escalated')] to notify about."""
    now = time.time()
    for ev in events:  # enrichment happens outside the DB transaction (network I/O)
        if ev["ip"] and ev["kind"] in ("admin_login", "brute_force_success"):
            ev["data"]["geo"] = svc.geo.lookup(ev["ip"])
    touched: dict[int, str] = {}
    with svc.db.write() as c:
        server = c.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()
        if not server:
            return []
        for ev in events:
            ev["ts"] = min(max(ev["ts"], now - 7 * 86400), now + 60)
            kind = ev["kind"]
            if kind == "observation":
                d = ev["data"]
                if server["mode"] == "learning" and d.get("category") in BASELINE_KINDS and d.get("key"):
                    add_baseline(c, server_id, d["category"], str(d["key"])[:300],
                                 str(d.get("label") or d["key"])[:200], "learned", now)
                continue
            if kind in ("agent_offline", "agent_online"):
                continue  # only the server itself may create these
            if c.execute("SELECT 1 FROM events WHERE uid=?", (ev["id"],)).fetchone():
                continue  # retry of an already-processed batch
            if kind == "admin_login":
                ev = _login_event(c, server, ev, now)
                if ev is None:
                    continue
            inc_id, reason = _correlate(c, server, ev, now)
            if reason and touched.get(inc_id) != "new":
                touched[inc_id] = reason
    return list(touched.items())


def agent_offline(svc, server: dict) -> list:
    ev = {"id": f"offline-{server['id']}-{int(time.time())}", "ts": time.time(), "kind": "agent_offline",
          "severity": "high", "data": {"last_seen": server["last_seen"]}, "keys": [f"agent:{server['id']}"],
          "baseline_entries": [], "process": None, "ip": None}
    with svc.db.write() as c:
        inc_id, reason = _correlate(c, server, ev, time.time())
    return [(inc_id, reason)] if reason else []


def agent_online(svc, server: dict, rebooted: bool) -> None:
    with svc.db.write() as c:
        inc = c.execute(
            "SELECT i.id FROM incidents i JOIN incident_keys k ON k.incident_id=i.id "
            "WHERE i.server_id=? AND k.key=? AND i.status='open'", (server["id"], f"agent:{server['id']}")).fetchone()
        if inc:
            note = "Agent reconnected after the host rebooted." if rebooted else "Agent reconnected."
            c.execute("INSERT INTO events(uid,incident_id,server_id,kind,severity,ts,data) VALUES(?,?,?,?,?,?,?)",
                      (f"online-{server['id']}-{int(time.time())}", inc["id"], server["id"], "agent_online", "info",
                       time.time(), json.dumps({"note": note})))
            c.execute("UPDATE incidents SET status='resolved', what=what||' '||? WHERE id=?", (note, inc["id"]))
