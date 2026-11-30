import hmac
import json
import logging
import re
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from zoneinfo import ZoneInfo

from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .. import __version__
from ..common.constants import SEVERITIES
from . import actions, agentpkg, engine
from .background import Background
from .core import Services
from .db import Database, jl
from .geo import Geo
from .notify import CHANNEL_FIELDS, DEFAULT_PREFS, SECRET_FIELDS, Notifier, get_prefs
from .security import RateLimiter, hash_password, new_token, sha256, sign, unsign, verify_password
from .settings import Settings, load_settings

log = logging.getLogger("watchpost.server")
HERE = Path(__file__).parent
STATUSES = ("open", "mitigated", "whitelisted", "resolved")


def ensure_admin_password(db: Database) -> None:
    import os
    if db.get_meta("admin_password"):
        return
    pw = os.environ.get("WATCHPOST_ADMIN_PASSWORD")
    generated = not pw
    pw = pw or secrets.token_urlsafe(15)
    db.set_meta("admin_password", hash_password(pw))
    if generated:
        banner = f"\n{'=' * 60}\n  Watchpost admin password (shown once): {pw}\n{'=' * 60}\n"
        print(banner, flush=True)


def mask(cfg: dict) -> dict:
    return {k: ("…" + str(v)[-4:] if k in SECRET_FIELDS and v else v) for k, v in cfg.items()}


def create_app(settings: Settings = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.data_dir / "watchpost.db")
    svc = Services(settings, db, Geo(db, settings.geo_provider))
    svc.notifier = Notifier(svc)
    background = Background(svc)
    limiter = RateLimiter()
    ensure_admin_password(db)

    @asynccontextmanager
    async def lifespan(_app):
        svc.notifier.start()
        background.start()
        yield
        background.stop()
        svc.notifier.stop()

    app = FastAPI(title="Watchpost", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.svc, app.state.background = svc, background
    secure_cookie = settings.public_url.startswith("https://")

    # ------------------------------------------------------------------ middleware
    @app.middleware("http")
    async def hardening(request: Request, call_next):
        if int(request.headers.get("content-length") or 0) > 2_000_000:
            return Response("payload too large", status_code=413)
        resp = await call_next(request)
        resp.headers.update({
            "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
        })
        return resp

    def client_ip(request: Request) -> str:
        if settings.trust_proxy:
            fwd = request.headers.get("x-forwarded-for")
            if fwd:
                return fwd.split(",")[0].strip()
        return request.client.host if request.client else "?"

    # ------------------------------------------------------------------ auth dependencies
    def admin(request: Request):
        if not unsign(settings.secret_key, request.cookies.get("wp_session")):
            raise HTTPException(401, "Sign in required")
        if request.method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "watchpost":
            raise HTTPException(403, "Missing X-Requested-With header")

    def agent(request: Request):
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or "." not in auth:
            raise HTTPException(401, "Invalid credentials")
        agent_id, _, secret = auth[7:].partition(".")
        with db.read() as c:
            row = c.execute("SELECT * FROM servers WHERE id=?", (agent_id,)).fetchone()
        if not row or not hmac.compare_digest(row["secret_hash"], sha256(secret)):
            raise HTTPException(401, "Invalid credentials")
        return dict(row)

    # ------------------------------------------------------------------ dashboard login
    @app.post("/api/auth/login")
    def login(request: Request, response: Response, payload: dict = Body(...)):
        if not limiter.allow(f"login:{client_ip(request)}", 8, 300):
            raise HTTPException(429, "Too many attempts. Try again in a few minutes.")
        if not verify_password(str(payload.get("password", "")), db.get_meta("admin_password") or ""):
            raise HTTPException(401, "Wrong password")
        response.set_cookie("wp_session", sign(settings.secret_key, {"sub": "admin"}, 7 * 86400), max_age=7 * 86400,
                            httponly=True, samesite="strict", secure=secure_cookie, path="/")
        return {"ok": True}

    @app.post("/api/auth/logout")
    def logout(response: Response):
        response.delete_cookie("wp_session", path="/")
        return {"ok": True}

    @app.get("/api/auth/me", dependencies=[Depends(admin)])
    def me():
        return {"ok": True, "version": __version__, "public_url": settings.public_url, "learning_hours": settings.learning_hours}

    # ------------------------------------------------------------------ agent API
    @app.post("/api/v1/agent/enroll")
    def enroll(request: Request, payload: dict = Body(...)):
        if not limiter.allow(f"enroll:{client_ip(request)}", 20, 600):
            raise HTTPException(429, "Too many attempts")
        now = time.time()
        with db.write() as c:
            used = c.execute("UPDATE enrollment_tokens SET used_at=? WHERE token_hash=? AND used_at IS NULL AND expires_at>?",
                             (now, sha256(str(payload.get("token", ""))), now))
            if used.rowcount != 1:
                raise HTTPException(403, "Enrollment token is invalid, expired or already used")
            host = re.sub(r"[^\w.\-]", "", str(payload.get("hostname", "server")))[:60] or "server"
            name, n = host, 1
            while c.execute("SELECT 1 FROM servers WHERE name=?", (name,)).fetchone():
                n += 1
                name = f"{host}-{n}"
            sid, secret = "srv_" + secrets.token_hex(6), secrets.token_urlsafe(32)
            c.execute("INSERT INTO servers(id,name,hostname,os,agent_version,secret_hash,enrolled_at,learning_until) VALUES(?,?,?,?,?,?,?,?)",
                      (sid, name, host, str(payload.get("os", ""))[:80], str(payload.get("agent_version", ""))[:20],
                       sha256(secret), now, now + settings.learning_hours * 3600))
        return {"agent_id": sid, "secret": secret, "name": name}

    @app.post("/api/v1/agent/heartbeat")
    def heartbeat(request: Request, payload: dict = Body(...), server: dict = Depends(agent)):
        now = time.time()
        inv = payload.get("inventory")
        boot = payload.get("boot_time") if isinstance(payload.get("boot_time"), (int, float)) else None
        first = server["last_seen"] is None
        with db.write() as c:
            c.execute("UPDATE servers SET last_seen=?, status='online', agent_version=?, ip=?, queue_size=?, boot_time=?, "
                      "inventory=COALESCE(?, inventory) WHERE id=?",
                      (now, str(payload.get("version", ""))[:20], client_ip(request), int(payload.get("queue_size") or 0),
                       boot, json.dumps(inv) if isinstance(inv, dict) and len(json.dumps(inv)) < 60000 else None, server["id"]))
            if server["mode"] == "learning" and now >= server["learning_until"]:
                c.execute("UPDATE servers SET mode='active', baseline_version=baseline_version+1 WHERE id=?", (server["id"],))
            s = dict(c.execute("SELECT * FROM servers WHERE id=?", (server["id"],)).fetchone())
            cmds = []
            for a in c.execute("SELECT * FROM actions WHERE server_id=? AND status='pending' ORDER BY id", (server["id"],)).fetchall():
                cmds.append({"id": a["id"], "type": a["type"], "params": jl(a["params"], {})})
                c.execute("UPDATE actions SET status='sent', sent_at=? WHERE id=?", (now, a["id"]))
            baseline = None
            if int(payload.get("baseline_version") or 0) != s["baseline_version"]:
                entries = [[r["kind"], r["key"]] for r in c.execute("SELECT kind,key FROM baselines WHERE server_id=?", (server["id"],))]
                baseline = {"version": s["baseline_version"], "entries": entries}
        if server["status"] == "offline" and not first:
            rebooted = bool(boot and server["boot_time"] and boot > server["boot_time"] + 5)
            engine.agent_online(svc, server, rebooted)
        if first:
            svc.notifier.announce("Server protected", f"{s['name']} is connected. Watchpost will learn its normal "
                                  f"behavior for {settings.learning_hours:g} hours, then switch to active protection. "
                                  "Obvious attacks are reported immediately, even while learning.")
        return {"mode": s["mode"], "learning_until": s["learning_until"], "baseline": baseline, "commands": cmds}

    @app.post("/api/v1/agent/events")
    def events(payload: dict = Body(...), server: dict = Depends(agent)):
        raw = payload.get("events")
        if not isinstance(raw, list) or len(raw) > 200:
            raise HTTPException(422, "events must be a list of at most 200 items")
        clean = [e for e in (engine.clean_event(r) for r in raw) if e]
        for inc_id, reason in engine.ingest(svc, server["id"], clean):
            svc.notifier.dispatch(inc_id, reason)
        return {"accepted": len(clean)}

    @app.post("/api/v1/agent/commands/{action_id}/result")
    def command_result(action_id: int, payload: dict = Body(...), server: dict = Depends(agent)):
        actions.complete(svc, action_id, server["id"], bool(payload.get("ok")), str(payload.get("message", "")))
        return {"ok": True}

    # ------------------------------------------------------------------ agent distribution
    @app.get("/install.sh", response_class=PlainTextResponse)
    def install_script():
        text = (HERE / "assets" / "install-agent.sh").read_text().replace("__SERVER_URL__", settings.public_url)
        return PlainTextResponse(text, media_type="text/x-shellscript")

    @app.get("/dl/agent.pyz")
    def dl_agent():
        return Response(agentpkg.build()[0], media_type="application/octet-stream")

    @app.get("/dl/agent.pyz.sha256", response_class=PlainTextResponse)
    def dl_agent_sha():
        return agentpkg.build()[1]

    # ------------------------------------------------------------------ dashboard API: servers
    @app.get("/api/servers", dependencies=[Depends(admin)])
    def list_servers():
        with db.read() as c:
            counts = {r["server_id"]: r["n"] for r in c.execute(
                "SELECT server_id, COUNT(*) n FROM incidents WHERE status='open' GROUP BY server_id")}
            out = []
            for r in c.execute("SELECT * FROM servers ORDER BY name"):
                d = {k: r[k] for k in r.keys() if k not in ("secret_hash", "inventory")}
                d["inventory"], d["open_incidents"] = jl(r["inventory"], {}), counts.get(r["id"], 0)
                out.append(d)
        return out

    @app.delete("/api/servers/{sid}", dependencies=[Depends(admin)])
    def delete_server(sid: str):
        with db.write() as c:
            c.execute("DELETE FROM servers WHERE id=?", (sid,))
        return {"ok": True}

    @app.post("/api/servers/{sid}/maintenance", dependencies=[Depends(admin)])
    def maintenance(sid: str, payload: dict = Body(...)):
        minutes = max(0, min(int(payload.get("minutes", 15)), 720))
        with db.write() as c:
            c.execute("UPDATE servers SET maintenance_until=? WHERE id=?", (time.time() + minutes * 60 if minutes else None, sid))
        return {"ok": True}

    @app.post("/api/servers/{sid}/mode", dependencies=[Depends(admin)])
    def set_mode(sid: str, payload: dict = Body(...)):
        mode = payload.get("mode")
        if mode not in ("learning", "active"):
            raise HTTPException(422, "mode must be learning or active")
        until = time.time() + settings.learning_hours * 3600 if mode == "learning" else time.time()
        with db.write() as c:
            c.execute("UPDATE servers SET mode=?, learning_until=?, baseline_version=baseline_version+1 WHERE id=?", (mode, until, sid))
        return {"ok": True}

    @app.post("/api/enrollment", dependencies=[Depends(admin)])
    def create_enrollment():
        token, now = new_token("wpe_"), time.time()
        with db.write() as c:
            c.execute("INSERT INTO enrollment_tokens(token_hash,created_at,expires_at) VALUES(?,?,?)", (sha256(token), now, now + 3600))
        cmd = f"curl -fsSL {settings.public_url}/install.sh | sudo bash -s -- --token {token}"
        return {"token": token, "expires_at": now + 3600, "command": cmd, "secure": settings.public_url.startswith("https://")}

    # ------------------------------------------------------------------ dashboard API: incidents
    @app.get("/api/incidents", dependencies=[Depends(admin)])
    def list_incidents(status: str = "", severity: str = "", server_id: str = "", q: str = "", limit: int = 50, offset: int = 0):
        where, args = ["1=1"], []
        if status in STATUSES:
            where.append("i.status=?")
            args.append(status)
        if severity in SEVERITIES:
            where.append("i.severity=?")
            args.append(severity)
        if server_id:
            where.append("i.server_id=?")
            args.append(server_id)
        if q:
            like = f"%{q[:80]}%"
            where.append("(i.title LIKE ? OR i.what LIKE ? OR i.attacker_ip LIKE ?)")
            args += [like, like, like]
        sql = " AND ".join(where)
        with db.read() as c:
            total = c.execute(f"SELECT COUNT(*) n FROM incidents i WHERE {sql}", args).fetchone()["n"]
            rows = c.execute(
                f"SELECT i.id,i.server_id,s.name server_name,i.title,i.what,i.severity,i.status,i.event_count,i.first_seen,i.last_seen,i.attacker_ip "
                f"FROM incidents i JOIN servers s ON s.id=i.server_id WHERE {sql} ORDER BY i.last_seen DESC LIMIT ? OFFSET ?",
                (*args, max(1, min(limit, 200)), max(0, offset))).fetchall()
        return {"total": total, "items": [dict(r) for r in rows]}

    @app.get("/api/incidents/{iid}", dependencies=[Depends(admin)])
    def get_incident(iid: int):
        b = actions.bundle(db, iid)
        if not b:
            raise HTTPException(404, "Incident not found")
        with db.read() as c:
            evs = [{**dict(r), "data": jl(r["data"], {})} for r in c.execute(
                "SELECT id,kind,severity,ts,data FROM events WHERE incident_id=? ORDER BY ts DESC LIMIT 100", (iid,))]
        inc = b["incident"]
        inc["process"], inc["baseline_entries"], inc["kinds"] = jl(inc["process"]), jl(inc["baseline_entries"], []), jl(inc["kinds"], [])
        return {"incident": inc, "events": evs, "available": b["available"], "labels": actions.LABELS,
                "actions": [{**a, "line": actions.log_line(a)} for a in b["actions"]]}

    @app.post("/api/incidents/{iid}/actions", dependencies=[Depends(admin)])
    def incident_action(iid: int, payload: dict = Body(...)):
        res = actions.request(svc, iid, str(payload.get("action", "")), "dashboard", "dashboard")
        if not res["ok"]:
            raise HTTPException(409, res["message"])
        return res

    # ------------------------------------------------------------------ dashboard API: baselines
    @app.get("/api/servers/{sid}/baselines", dependencies=[Depends(admin)])
    def list_baselines(sid: str):
        with db.read() as c:
            return [dict(r) for r in c.execute("SELECT id,kind,key,label,source,first_seen,last_seen,hits FROM baselines "
                                               "WHERE server_id=? ORDER BY kind, label", (sid,))]

    @app.delete("/api/baselines/{bid}", dependencies=[Depends(admin)])
    def delete_baseline(bid: int):
        with db.write() as c:
            r = c.execute("SELECT server_id FROM baselines WHERE id=?", (bid,)).fetchone()
            if r:
                c.execute("DELETE FROM baselines WHERE id=?", (bid,))
                c.execute("UPDATE servers SET baseline_version=baseline_version+1 WHERE id=?", (r["server_id"],))
        return {"ok": True}

    # ------------------------------------------------------------------ dashboard API: channels + preferences
    @app.get("/api/channels", dependencies=[Depends(admin)])
    def list_channels():
        with db.read() as c:
            return [{"id": r["id"], "type": r["type"], "name": r["name"], "enabled": bool(r["enabled"]),
                     "config": mask(jl(r["config"], {}))} for r in c.execute("SELECT * FROM channels ORDER BY id")]

    @app.get("/api/channel-types", dependencies=[Depends(admin)])
    def channel_types():
        return CHANNEL_FIELDS

    @app.post("/api/channels", dependencies=[Depends(admin)])
    def add_channel(payload: dict = Body(...)):
        ctype, spec = str(payload.get("type", "")), None
        spec = CHANNEL_FIELDS.get(ctype)
        if not spec:
            raise HTTPException(422, "Unknown channel type")
        cfg = {k: str(v).strip() for k, v in (payload.get("config") or {}).items() if k in spec["required"] + spec["optional"] and str(v).strip()}
        missing = [k for k in spec["required"] if k not in cfg]
        if missing:
            raise HTTPException(422, "Missing: " + ", ".join(missing))
        for k in ("webhook_url", "url"):
            if k in cfg and not cfg[k].startswith(("https://", "http://")):
                raise HTTPException(422, f"{k} must be an http(s) URL")
        with db.write() as c:
            cur = c.execute("INSERT INTO channels(type,name,config,created_at) VALUES(?,?,?,?)",
                            (ctype, str(payload.get("name") or ctype.title())[:60], json.dumps(cfg), time.time()))
        return {"id": cur.lastrowid}

    @app.delete("/api/channels/{cid}", dependencies=[Depends(admin)])
    def delete_channel(cid: int):
        with db.write() as c:
            c.execute("DELETE FROM channels WHERE id=?", (cid,))
        return {"ok": True}

    @app.post("/api/channels/{cid}/test", dependencies=[Depends(admin)])
    def test_channel(cid: int):
        with db.read() as c:
            r = c.execute("SELECT * FROM channels WHERE id=?", (cid,)).fetchone()
        if not r:
            raise HTTPException(404, "Channel not found")
        try:
            svc.notifier.test({"type": r["type"], "name": r["name"], "config": jl(r["config"], {})})
        except Exception as exc:
            raise HTTPException(502, f"Delivery failed: {exc}") from exc
        return {"ok": True}

    @app.get("/api/preferences", dependencies=[Depends(admin)])
    def get_preferences():
        return get_prefs(db)

    @app.put("/api/preferences", dependencies=[Depends(admin)])
    def put_preferences(payload: dict = Body(...)):
        vals = {k: str(payload[k]) for k in DEFAULT_PREFS if k in payload}
        if vals.get("min_severity", "medium") not in SEVERITIES:
            raise HTTPException(422, "Invalid severity")
        for k in ("quiet_start", "quiet_end"):
            if k in vals and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", vals[k]):
                raise HTTPException(422, f"{k} must look like 23:00")
        if "timezone" in vals:
            try:
                ZoneInfo(vals["timezone"])
            except Exception:
                raise HTTPException(422, "Unknown timezone (use names like Asia/Dhaka)") from None
        with db.write() as c:
            for k, v in vals.items():
                c.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
        return get_prefs(db)

    # ------------------------------------------------------------------ chat integrations + signed action links
    @app.post("/api/v1/integrations/slack/interact")
    async def slack_interact(request: Request):
        raw = await request.body()
        ok = svc.notifier.slack_interact(raw, request.headers.get("x-slack-signature", ""),
                                         request.headers.get("x-slack-request-timestamp", "0"))
        if not ok:
            raise HTTPException(401, "bad signature")
        return Response(status_code=200)

    def _page(body: str) -> HTMLResponse:
        return HTMLResponse(
            "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>Watchpost</title><style>body{font:16px/1.5 system-ui;max-width:32rem;margin:12vh auto;padding:0 1rem}"
            "button{font:inherit;padding:.7rem 1.2rem;border-radius:.5rem;border:0;background:#0f766e;color:#fff;cursor:pointer}"
            "</style>" + body)

    @app.get("/action/{token}")
    def action_page(token: str):
        d = unsign(settings.secret_key, token)
        b = actions.bundle(db, d["i"]) if d else None
        if not b:
            return _page("<h2>Link expired</h2><p>Open the dashboard to act on this incident.</p>")
        label = actions.LABELS[actions.CODES[d["a"]]]
        inc = b["incident"]
        import html as h
        return _page(f"<h2>{h.escape(inc['title'])}</h2><p>{h.escape(inc['what'])}</p>"
                     f"<form method=post><button>{h.escape(label)}</button></form>")

    @app.post("/action/{token}")
    def action_do(token: str):
        d = unsign(settings.secret_key, token)
        if not d:
            return _page("<h2>Link expired</h2>")
        res = actions.request(svc, d["i"], actions.CODES.get(d["a"], ""), "signed link", "link")
        import html as h
        return _page(f"<h2>{'Done' if res['ok'] else 'Not done'}</h2><p>{h.escape(res['message'])}</p>")

    @app.get("/healthz")
    def healthz():
        with db.read() as c:
            c.execute("SELECT 1")
        return {"status": "ok", "version": __version__}

    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(HERE / "static" / "index.html")

    return app
