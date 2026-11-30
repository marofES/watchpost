"""Delivery to chat channels, and handling of the interactive buttons that come back."""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import smtplib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from urllib.parse import parse_qs
from zoneinfo import ZoneInfo

import httpx

from ..common.constants import SEV_RANK
from . import actions
from .db import jl
from .security import sign

log = logging.getLogger("watchpost.notify")

CHANNEL_FIELDS = {
    "telegram": {"required": ["bot_token", "chat_id"], "optional": ["allowed_user_ids"]},
    "slack": {"required": ["webhook_url"], "optional": ["signing_secret"]},
    "discord": {"required": ["webhook_url"], "optional": []},
    "email": {"required": ["smtp_host", "smtp_port", "from", "to"], "optional": ["smtp_user", "smtp_password", "starttls"]},
    "webhook": {"required": ["url"], "optional": ["secret"]},
}
SECRET_FIELDS = {"bot_token", "webhook_url", "signing_secret", "smtp_password", "secret", "url"}
DEFAULT_PREFS = {"min_severity": "medium", "quiet_enabled": "0", "quiet_start": "23:00", "quiet_end": "07:00", "timezone": "UTC"}
EMOJI = {"critical": "🚨", "high": "🔴", "medium": "🟠", "low": "🟡", "info": "ℹ️"}
COLORS = {"critical": 0xB42318, "high": 0xD92D20, "medium": 0xDC6803, "low": 0xCA8504, "info": 0x2E90FA}


def get_prefs(db) -> dict:
    with db.read() as c:
        stored = {r["k"]: r["v"] for r in c.execute("SELECT k, v FROM settings")}
    return {**DEFAULT_PREFS, **{k: v for k, v in stored.items() if k in DEFAULT_PREFS}}


def in_quiet_hours(prefs: dict, now: float | None = None) -> bool:
    if prefs["quiet_enabled"] != "1":
        return False
    try:
        tz = ZoneInfo(prefs["timezone"])
    except Exception:
        tz = ZoneInfo("UTC")
    from datetime import datetime
    t = datetime.fromtimestamp(now or time.time(), tz).strftime("%H:%M")
    s, e = prefs["quiet_start"], prefs["quiet_end"]
    return (s <= t < e) if s <= e else (t >= s or t < e)


def should_notify(prefs: dict, severity: str, now: float | None = None) -> bool:
    if SEV_RANK[severity] < SEV_RANK[prefs["min_severity"]]:
        return False
    if SEV_RANK[severity] >= SEV_RANK["high"]:
        return True  # high and critical alerts are never silenced
    return not in_quiet_hours(prefs, now)


class Notifier:
    def __init__(self, svc):
        self.svc, self.db = svc, svc.db
        self.pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="notify")
        self.http = httpx.Client(timeout=10)
        self.poll_http = httpx.Client(timeout=40)
        self._stop = threading.Event()
        self._pollers: dict[str, threading.Thread] = {}

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        threading.Thread(target=self._manage_pollers, name="tg-manager", daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        self.pool.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------ helpers
    def channels(self, ctype: str | None = None) -> list:
        with self.db.read() as c:
            rows = c.execute("SELECT * FROM channels WHERE enabled=1" + (" AND type=?" if ctype else ""),
                             (ctype,) if ctype else ()).fetchall()
        return [{**dict(r), "config": jl(r["config"], {})} for r in rows]

    @property
    def public(self) -> str:
        return self.svc.settings.public_url

    def make_parts(self, b: dict) -> dict:
        inc = b["incident"]
        link = f"{self.public}/#incident-{inc['id']}"
        extra = []
        if inc["attacker_ip"]:
            extra.append(f"Source IP: {inc['attacker_ip']}")
        buttons = [(actions.LABELS[a], actions.SHORT[a]) for a in b["available"] if a != "resolve"]
        links = [(lbl, f"{self.public}/action/" + sign(self.svc.settings.secret_key,
                                                      {"i": inc["id"], "a": code}, 86400)) for lbl, code in buttons]
        return {"id": inc["id"], "severity": inc["severity"], "title": f"{EMOJI[inc['severity']]} {inc['title']}",
                "meta": f"{inc['server_name']} · {inc['severity']} · {inc['event_count']} event(s) · {inc['status']}",
                "what": inc["what"], "why": inc["why"], "extra": extra,
                "log": [actions.log_line(a) for a in b["actions"]],
                "buttons": buttons, "links": links, "link": link}

    # ------------------------------------------------------------------ policy + dispatch
    def dispatch(self, incident_id: int, reason: str) -> None:
        b = actions.bundle(self.db, incident_id)
        if not b or not should_notify(get_prefs(self.db), b["incident"]["severity"]):
            return
        for ch in self.channels():
            self.pool.submit(self._send, ch, incident_id)

    def _send(self, ch: dict, incident_id: int) -> None:
        try:
            b = actions.bundle(self.db, incident_id)
            ref = self._deliver(ch, self.make_parts(b)) if b else None
            with self.db.write() as c:
                c.execute("INSERT INTO notifications(incident_id,channel_id,external_ref,sent_at) VALUES(?,?,?,?)",
                          (incident_id, ch["id"], json.dumps(ref or {}), time.time()))
        except Exception:
            log.exception("failed to notify channel %s (%s)", ch["name"], ch["type"])

    def announce(self, title: str, text: str) -> None:
        parts = {"id": None, "severity": "info", "title": f"✅ {title}", "meta": "", "what": text, "why": "",
                 "extra": [], "log": [], "buttons": [], "links": [], "link": self.public}
        for ch in self.channels():
            self.pool.submit(lambda c=ch: self._try(c, parts))

    def _try(self, ch, parts):
        try:
            self._deliver(ch, parts)
        except Exception:
            log.exception("failed to deliver to %s", ch["name"])

    def test(self, ch: dict) -> None:
        self._deliver(ch, {"id": None, "severity": "info", "title": "✅ Watchpost test alert", "meta": "",
                           "what": "If you can read this, this channel is connected.", "why": "", "extra": [],
                           "log": [], "buttons": [], "links": [], "link": self.public})

    def refresh(self, incident_id: int) -> None:
        """Re-render every message already sent for this incident (live audit confirmation)."""
        self.pool.submit(self._refresh, incident_id)

    def _refresh(self, incident_id: int) -> None:
        try:
            b = actions.bundle(self.db, incident_id)
            if not b:
                return
            parts = self.make_parts(b)
            with self.db.read() as c:
                rows = c.execute("SELECT n.id, n.external_ref, ch.type, ch.config FROM notifications n "
                                 "JOIN channels ch ON ch.id=n.channel_id WHERE n.incident_id=?", (incident_id,)).fetchall()
            for r in rows:
                ref, cfg = jl(r["external_ref"], {}), jl(r["config"], {})
                try:
                    if r["type"] == "telegram" and ref.get("message_id"):
                        self._tg(cfg["bot_token"], "editMessageText", chat_id=cfg["chat_id"], message_id=ref["message_id"],
                                 **self._tg_body(parts))
                    elif r["type"] == "slack" and ref.get("response_url"):
                        self.http.post(ref["response_url"], json={"replace_original": True, **self._slack_body(parts)})
                except Exception as exc:
                    if "not modified" not in str(exc):
                        log.warning("could not update %s message: %s", r["type"], exc)
        except Exception:
            log.exception("refresh failed")

    # ------------------------------------------------------------------ per-channel formatting + sending
    def _deliver(self, ch: dict, p: dict) -> dict | None:
        return getattr(self, f"_send_{ch['type']}")(ch["config"], p)

    # Telegram ---------------------------------------------------------------
    def _tg(self, token: str, method: str, client=None, **payload):
        r = (client or self.http).post(f"https://api.telegram.org/bot{token}/{method}", json=payload)
        data = r.json()
        if not data.get("ok"):
            raise RuntimeError(data.get("description", "telegram error"))
        return data["result"]

    def _tg_body(self, p: dict) -> dict:
        e = html.escape
        lines = [f"<b>{e(p['title'])}</b>"]
        if p["meta"]:
            lines.append(e(p["meta"]))
        lines += ["", e(p["what"][:1500])]
        if p["why"]:
            lines += ["", f"<b>Why it matters:</b> {e(p['why'])}"]
        lines += [e(x) for x in p["extra"]]
        if p["log"]:
            lines += [""] + [e(x) for x in p["log"]]
        if p["id"]:
            lines += ["", f'<a href="{e(p["link"])}">Open in dashboard</a>']
        body = {"text": "\n".join(lines), "parse_mode": "HTML", "disable_web_page_preview": True}
        kb = [[{"text": lbl, "callback_data": f"a|{p['id']}|{code}"}] for lbl, code in p["buttons"]] if p["id"] else []
        body["reply_markup"] = {"inline_keyboard": kb}
        return body

    def _send_telegram(self, cfg, p):
        res = self._tg(cfg["bot_token"], "sendMessage", chat_id=cfg["chat_id"], **self._tg_body(p))
        return {"message_id": res["message_id"]}

    # Slack ------------------------------------------------------------------
    def _slack_body(self, p: dict) -> dict:
        esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # noqa: E731
        text = f"*{esc(p['title'])}*\n{esc(p['meta'])}\n\n{esc(p['what'])}"
        if p["why"]:
            text += f"\n*Why it matters:* {esc(p['why'])}"
        text += "".join(f"\n{esc(x)}" for x in p["extra"] + p["log"])
        blocks = [{"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}]
        if p["buttons"]:
            blocks.append({"type": "actions", "elements": [
                {"type": "button", "text": {"type": "plain_text", "text": lbl}, "action_id": code,
                 "value": f"{p['id']}:{code}"} for lbl, code in p["buttons"]]})
        if p["id"]:
            blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"<{p['link']}|Open in dashboard>"}]})
        return {"text": p["title"], "blocks": blocks}

    def _send_slack(self, cfg, p):
        self.http.post(cfg["webhook_url"], json=self._slack_body(p)).raise_for_status()

    def slack_interact(self, raw: bytes, signature: str, timestamp: str) -> bool:
        try:
            if abs(time.time() - int(timestamp)) > 300:
                return False
        except ValueError:
            return False
        base = f"v0:{timestamp}:".encode() + raw
        matched = []
        for ch in self.channels("slack"):
            secret = ch["config"].get("signing_secret")
            if secret and hmac.compare_digest("v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest(), signature or ""):
                matched.append(ch)
        if not matched:
            return False
        payload = json.loads(parse_qs(raw.decode())["payload"][0])
        user = payload.get("user", {})
        actor = "slack:" + (user.get("username") or user.get("name") or user.get("id", "?"))
        for a in payload.get("actions", []):
            try:
                inc_id, code = a["value"].split(":")
                inc_id = int(inc_id)
            except (KeyError, ValueError):
                continue
            with self.db.write() as c:
                for ch in matched:
                    c.execute("UPDATE notifications SET external_ref=? WHERE incident_id=? AND channel_id=?",
                              (json.dumps({"response_url": payload.get("response_url")}), inc_id, ch["id"]))
            actions.request(self.svc, inc_id, actions.CODES.get(code, ""), actor, "slack")
        return True

    # Discord / webhook / email ---------------------------------------------------
    def _plain(self, p: dict) -> str:
        parts = [p["what"]] + ([f"Why it matters: {p['why']}"] if p["why"] else []) + p["extra"] + p["log"]
        return "\n".join(parts)

    def _send_discord(self, cfg, p):
        desc = self._plain(p)
        if p["links"]:
            desc += "\n\n" + "  ".join(f"[{lbl}]({url})" for lbl, url in p["links"])
        embed = {"title": p["title"][:250], "description": desc[:3900], "color": COLORS[p["severity"]],
                 "footer": {"text": p["meta"][:200]}}
        if p["id"]:
            embed["url"] = p["link"]
        self.http.post(cfg["webhook_url"], json={"embeds": [embed]}).raise_for_status()

    def _send_webhook(self, cfg, p):
        body = json.dumps({"event": "incident" if p["id"] else "test", "id": p["id"], "severity": p["severity"],
                           "title": p["title"], "summary": p["what"], "why": p["why"], "meta": p["meta"],
                           "dashboard_url": p["link"], "actions": [{"label": lbl, "url": u} for lbl, u in p["links"]]})
        headers = {"Content-Type": "application/json"}
        if cfg.get("secret"):
            headers["X-Watchpost-Signature"] = "sha256=" + hmac.new(cfg["secret"].encode(), body.encode(), hashlib.sha256).hexdigest()
        self.http.post(cfg["url"], content=body, headers=headers).raise_for_status()

    def _send_email(self, cfg, p):
        text = f"{p['title']}\n{p['meta']}\n\n{self._plain(p)}\n\n" + "\n".join(f"{lbl}: {u}" for lbl, u in p["links"]) + f"\n\nDashboard: {p['link']}"
        e = html.escape
        body = (f"<h3>{e(p['title'])}</h3><p>{e(p['meta'])}</p><p>{e(p['what'])}</p>"
                + (f"<p><b>Why it matters:</b> {e(p['why'])}</p>" if p["why"] else "")
                + "".join(f"<p>{e(x)}</p>" for x in p["extra"] + p["log"])
                + "<p>" + " &nbsp; ".join(f'<a href="{e(u)}">{e(lbl)}</a>' for lbl, u in p["links"]) + "</p>"
                + f'<p><a href="{e(p["link"])}">Open dashboard</a></p>')
        msg = MIMEMultipart("alternative")
        msg["Subject"], msg["From"], msg["To"] = p["title"][:200], cfg["from"], cfg["to"]
        msg.attach(MIMEText(text, "plain"))
        msg.attach(MIMEText(body, "html"))
        port = int(cfg["smtp_port"])
        srv = smtplib.SMTP_SSL(cfg["smtp_host"], port, timeout=15) if port == 465 else smtplib.SMTP(cfg["smtp_host"], port, timeout=15)
        with srv:
            if port != 465 and str(cfg.get("starttls", "true")).lower() not in ("0", "false", "no"):
                srv.starttls()
            if cfg.get("smtp_user"):
                srv.login(cfg["smtp_user"], cfg.get("smtp_password", ""))
            srv.send_message(msg)

    # ------------------------------------------------------------------ Telegram button polling
    def _manage_pollers(self) -> None:
        while not self._stop.is_set():
            tokens = {c["config"]["bot_token"] for c in self.channels("telegram")}
            for t in tokens:
                th = self._pollers.get(t)
                if not th or not th.is_alive():
                    th = threading.Thread(target=self._poll, args=(t,), name="tg-poll", daemon=True)
                    self._pollers[t] = th
                    th.start()
            self._stop.wait(20)

    def _poll(self, token: str) -> None:
        offset = None
        try:
            self._tg(token, "deleteWebhook")  # long-polling and webhooks are mutually exclusive
            last = self._tg(token, "getUpdates", client=self.poll_http, offset=-1, timeout=0)
            offset = last[-1]["update_id"] + 1 if last else None  # ignore clicks made while we were down
        except Exception as exc:
            log.warning("telegram setup failed: %s", exc)
        while not self._stop.is_set():
            if token not in {c["config"]["bot_token"] for c in self.channels("telegram")}:
                return
            try:
                params = {"timeout": 25, "allowed_updates": ["callback_query"]}
                if offset:
                    params["offset"] = offset
                for u in self._tg(token, "getUpdates", client=self.poll_http, **params):
                    offset = u["update_id"] + 1
                    if u.get("callback_query"):
                        self._tg_callback(token, u["callback_query"])
            except Exception as exc:
                log.warning("telegram polling error: %s", exc)
                self._stop.wait(5)

    def _tg_callback(self, token: str, cb: dict) -> None:
        def answer(text):
            try:
                self._tg(token, "answerCallbackQuery", callback_query_id=cb["id"], text=text[:190])
            except Exception:
                pass

        parts = (cb.get("data") or "").split("|")
        chat_id = str(cb.get("message", {}).get("chat", {}).get("id", ""))
        chans = [c for c in self.channels("telegram") if c["config"]["bot_token"] == token and str(c["config"]["chat_id"]) == chat_id]
        if len(parts) != 3 or parts[0] != "a" or not chans:
            return answer("Not authorised.")
        allowed = {x.strip() for x in str(chans[0]["config"].get("allowed_user_ids") or "").split(",") if x.strip()}
        if allowed and str(cb["from"]["id"]) not in allowed:
            return answer("You are not allowed to use these buttons.")
        who = cb["from"].get("username")
        actor = "@" + who if who else cb["from"].get("first_name", "someone")
        try:
            res = actions.request(self.svc, int(parts[1]), actions.CODES.get(parts[2], ""), actor, "telegram")
        except ValueError:
            return answer("Invalid request.")
        answer(res["message"])
