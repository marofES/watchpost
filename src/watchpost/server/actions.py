"""One-click containment: validation, persistence and completion of actions."""
from __future__ import annotations

import json
import time

from ..common.util import is_public_ip
from . import engine
from .db import jl

LABELS = {"block_ip": "Block attacker IP", "kill_process": "Terminate process",
          "whitelist": "Trust this behavior", "resolve": "Mark resolved"}
CODES = {"b": "block_ip", "k": "kill_process", "w": "whitelist", "r": "resolve"}
SHORT = {v: k for k, v in CODES.items()}
PAST = {"block_ip": "IP blocked", "kill_process": "Process terminated",
        "whitelist": "Behavior trusted", "resolve": "Marked resolved"}


def available(inc: dict, acts: list) -> list:
    """Which actions make sense right now for this incident."""
    taken = {a["type"] for a in acts if a["status"] in ("pending", "sent", "done")}
    out = []
    if inc["attacker_ip"] and is_public_ip(inc["attacker_ip"]) and "block_ip" not in taken:
        out.append("block_ip")
    if inc["process"] and "kill_process" not in taken:
        out.append("kill_process")
    if jl(inc["baseline_entries"], []) and inc["status"] != "whitelisted":
        out.append("whitelist")
    if inc["status"] in ("open", "mitigated"):
        out.append("resolve")
    return out


def bundle(db, incident_id: int):
    with db.read() as c:
        row = c.execute("SELECT i.*, s.name AS server_name FROM incidents i JOIN servers s ON s.id=i.server_id "
                        "WHERE i.id=?", (incident_id,)).fetchone()
        if not row:
            return None
        acts = [dict(r) for r in c.execute("SELECT * FROM actions WHERE incident_id=? ORDER BY id", (incident_id,))]
    inc = dict(row)
    return {"incident": inc, "actions": acts, "available": available(inc, acts)}


def log_line(a: dict) -> str:
    when = time.strftime("%H:%M:%S", time.gmtime(a["completed_at"] or a["created_at"]))
    who = a["actor"] or "someone"
    if a["status"] == "done":
        return f"✅ {PAST.get(a['type'], a['type'])} by {who} at {when} UTC — {a['result'] or 'done'}"
    if a["status"] == "failed":
        return f"❌ {LABELS.get(a['type'], a['type'])} requested by {who} failed — {a['result'] or 'unknown error'}"
    return f"⏳ {LABELS.get(a['type'], a['type'])} requested by {who}, waiting for the server…"


def request(svc, incident_id: int, action: str, actor: str, via: str) -> dict:
    now = time.time()
    with svc.db.write() as c:
        row = c.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            return {"ok": False, "message": "Incident not found."}
        inc = dict(row)
        acts = [dict(r) for r in c.execute("SELECT * FROM actions WHERE incident_id=?", (incident_id,))]
        if action not in available(inc, acts):
            return {"ok": False, "message": f"{LABELS.get(action, action)} is not available (already done or not applicable)."}
        base = (incident_id, inc["server_id"], action, actor, via, now)
        if action == "block_ip":
            params, status, result = {"ip": inc["attacker_ip"]}, "pending", None
        elif action == "kill_process":
            params, status, result = jl(inc["process"], {}), "pending", None
        elif action == "whitelist":
            entries = jl(inc["baseline_entries"], [])
            for kind, key in entries:
                engine.add_baseline(c, inc["server_id"], kind, key, f"Trusted from incident #{incident_id}", "whitelist", now)
            c.execute("UPDATE incidents SET status='whitelisted' WHERE id=?", (incident_id,))
            params, status, result = {}, "done", f"{len(entries)} behavior(s) will no longer trigger alerts"
        else:  # resolve
            c.execute("UPDATE incidents SET status='resolved' WHERE id=?", (incident_id,))
            params, status, result = {}, "done", "closed by an operator"
        cur = c.execute(
            "INSERT INTO actions(incident_id,server_id,type,actor,via,created_at,params,status,result,completed_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (*base[:2], action, actor, via, now, json.dumps(params), status, result,
             now if status == "done" else None))
    if svc.notifier:
        svc.notifier.refresh(incident_id)
    msg = result or "Request sent. The agent will act within a few seconds."
    return {"ok": True, "message": msg, "action_id": cur.lastrowid}


def complete(svc, action_id: int, server_id: str, ok: bool, message: str) -> bool:
    now = time.time()
    with svc.db.write() as c:
        a = c.execute("SELECT * FROM actions WHERE id=? AND server_id=?", (action_id, server_id)).fetchone()
        if not a or a["status"] in ("done", "failed"):
            return False
        c.execute("UPDATE actions SET status=?, result=?, completed_at=? WHERE id=?",
                  ("done" if ok else "failed", (message or "")[:300], now, action_id))
        if ok:
            c.execute("UPDATE incidents SET status='mitigated' WHERE id=? AND status='open'", (a["incident_id"],))
        incident_id = a["incident_id"]
    if svc.notifier:
        svc.notifier.refresh(incident_id)
    return True
