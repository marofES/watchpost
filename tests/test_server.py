import time
import uuid

import pytest
from fastapi.testclient import TestClient

from watchpost.server import engine
from watchpost.server.app import create_app
from watchpost.server.notify import in_quiet_hours, should_notify
from watchpost.server.settings import load_settings

H = {"X-Requested-With": "watchpost"}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("WATCHPOST_ADMIN_PASSWORD", "correct-horse-battery")
    s = load_settings(data_dir=str(tmp_path), geo_provider="none", public_url="http://localhost:8080")
    app = create_app(s)
    sent = []
    app.state.svc.notifier.dispatch = lambda i, r: sent.append((i, r))   # capture instead of sending
    app.state.svc.notifier.announce = lambda *a, **k: None
    app.state.svc.notifier.refresh = lambda i: None
    client = TestClient(app)
    assert client.post("/api/auth/login", json={"password": "correct-horse-battery"}).status_code == 200
    return client, app.state.svc, sent


def enroll(client):
    tok = client.post("/api/enrollment", headers=H).json()["token"]
    r = client.post("/api/v1/agent/enroll", json={"token": tok, "hostname": "web1", "os": "Linux"})
    assert r.status_code == 200
    # token is single-use
    assert client.post("/api/v1/agent/enroll", json={"token": tok, "hostname": "x"}).status_code == 403
    d = r.json()
    return d["agent_id"], {"Authorization": f"Bearer {d['agent_id']}.{d['secret']}"}


def ev(kind, sev="high", data=None, keys=None, **kw):
    return {"id": uuid.uuid4().hex, "ts": time.time(), "kind": kind, "severity": sev, "data": data or {}, "keys": keys or [], **kw}


def test_auth_required_and_csrf_header(env):
    client, _, _ = env
    anon = TestClient(client.app)
    assert anon.get("/api/servers").status_code == 401
    assert client.post("/api/enrollment").status_code == 403          # missing X-Requested-With
    assert client.post("/api/auth/login", json={"password": "nope"}).status_code == 401


def test_agent_credentials_checked(env):
    client, _, _ = env
    assert client.post("/api/v1/agent/heartbeat", json={}, headers={"Authorization": "Bearer srv_x.bad"}).status_code == 401


def test_correlation_cooldown_and_escalation(env):
    client, svc, sent = env
    sid, ah = enroll(client)
    rce = ev("rce_child_process", "high", {"service": "nginx", "child": "sh", "child_kind": "shell", "command": "sh -c id"},
             ["svc:nginx"], process={"pid": 4242, "ctime": 1.0, "name": "sh"}, baseline_entries=[["exec", "nginx>sh"]])
    assert client.post("/api/v1/agent/events", json={"events": [rce]}, headers=ah).json()["accepted"] == 1
    # same incident again: silent
    rce2 = ev("rce_child_process", "high", {"service": "nginx", "child": "sh", "child_kind": "shell", "command": "sh -c id"}, ["svc:nginx"])
    client.post("/api/v1/agent/events", json={"events": [rce2, rce2]}, headers=ah)      # duplicate uid ignored
    assert len(sent) == 1 and sent[0][1] == "new"
    # follow-up outbound reverse shell from the same service escalates the SAME incident
    out = ev("outbound_connection", "critical", {"process": "bash", "remote_ip": "198.51.100.7", "remote_port": 4444, "reverse_shell": True}, ["svc:nginx"])
    client.post("/api/v1/agent/events", json={"events": [out]}, headers=ah)
    assert len(sent) == 2 and sent[1][1] == "escalated" and sent[0][0] == sent[1][0]
    inc = client.get(f"/api/incidents/{sent[0][0]}").json()
    assert inc["incident"]["event_count"] == 3 and inc["incident"]["severity"] == "critical"
    assert "kill_process" in inc["available"] and "whitelist" in inc["available"]


def test_invalid_events_are_dropped(env):
    client, _, sent = env
    _, ah = enroll(client)
    bad = [{"id": "1"}, ev("not_a_kind"), ev("rce_child_process", "weird"), "junk"]
    assert client.post("/api/v1/agent/events", json={"events": bad}, headers=ah).json()["accepted"] == 0
    assert not sent


def test_kill_action_roundtrip_via_heartbeat(env):
    client, svc, sent = env
    sid, ah = enroll(client)
    e = ev("rce_child_process", "critical", {"service": "nginx", "child": "sh", "child_kind": "shell", "command": "x"},
           ["svc:nginx"], process={"pid": 99, "ctime": 5.0, "name": "sh"})
    client.post("/api/v1/agent/events", json={"events": [e]}, headers=ah)
    iid = sent[0][0]
    assert client.post(f"/api/incidents/{iid}/actions", json={"action": "kill_process"}, headers=H).status_code == 200
    assert client.post(f"/api/incidents/{iid}/actions", json={"action": "kill_process"}, headers=H).status_code == 409  # no double-fire
    hb = client.post("/api/v1/agent/heartbeat", json={"baseline_version": 0}, headers=ah).json()
    cmd = hb["commands"][0]
    assert cmd["type"] == "kill_process" and cmd["params"]["pid"] == 99
    assert client.post("/api/v1/agent/heartbeat", json={}, headers=ah).json()["commands"] == []   # delivered once
    client.post(f"/api/v1/agent/commands/{cmd['id']}/result", json={"ok": True, "message": "terminated"}, headers=ah)
    d = client.get(f"/api/incidents/{iid}").json()
    assert d["incident"]["status"] == "mitigated" and "terminated" in d["actions"][0]["line"]


def test_block_ip_only_public_addresses(env):
    client, _, sent = env
    _, ah = enroll(client)
    private = ev("brute_force_success", "critical", {"user": "root", "ip": "10.0.0.8", "failures": 9}, ["ip:10.0.0.8"], ip="10.0.0.8")
    client.post("/api/v1/agent/events", json={"events": [private]}, headers=ah)
    assert "block_ip" not in client.get(f"/api/incidents/{sent[0][0]}").json()["available"]
    public = ev("brute_force_success", "critical", {"user": "root", "ip": "45.33.32.50", "failures": 9}, ["ip:45.33.32.50"], ip="45.33.32.50")
    client.post("/api/v1/agent/events", json={"events": [public]}, headers=ah)
    assert "block_ip" in client.get(f"/api/incidents/{sent[1][0]}").json()["available"]


def test_learning_baseline_whitelist_and_sync(env):
    client, svc, sent = env
    sid, ah = enroll(client)
    obs = ev("observation", "info", {"category": "exec", "key": "postgres>sh", "label": "postgres runs sh"})
    client.post("/api/v1/agent/events", json={"events": [obs]}, headers=ah)
    hb = client.post("/api/v1/agent/heartbeat", json={"baseline_version": 0}, headers=ah).json()
    assert hb["mode"] == "learning" and ["exec", "postgres>sh"] in hb["baseline"]["entries"]
    # trusting an incident adds its behavior to the baseline
    e = ev("outbound_connection", "medium", {"process": "node", "remote_ip": "203.0.113.5", "remote_port": 443}, ["svc:node"],
           baseline_entries=[["outbound", "node>203.0.113.0/24:443"]])
    client.post("/api/v1/agent/events", json={"events": [e]}, headers=ah)
    assert client.post(f"/api/incidents/{sent[0][0]}/actions", json={"action": "whitelist"}, headers=H).status_code == 200
    hb = client.post("/api/v1/agent/heartbeat", json={"baseline_version": hb["baseline"]["version"]}, headers=ah).json()
    assert ["outbound", "node>203.0.113.0/24:443"] in hb["baseline"]["entries"]
    # operator can remove learned behavior again
    bl = client.get(f"/api/servers/{sid}/baselines").json()
    assert client.delete(f"/api/baselines/{bl[0]['id']}", headers=H).status_code == 200


def test_observations_ignored_once_active(env):
    client, svc, _ = env
    sid, ah = enroll(client)
    client.post(f"/api/servers/{sid}/mode", json={"mode": "active"}, headers=H)
    client.post("/api/v1/agent/events", json={"events": [ev("observation", "info", {"category": "exec", "key": "a>b"})]}, headers=ah)
    assert client.get(f"/api/servers/{sid}/baselines").json() == []


def test_admin_login_anomaly_scoring(env):
    client, svc, sent = env
    sid, ah = enroll(client)

    def login(ip, ts):
        e = ev("admin_login", "info", {"user": "root", "ip": ip, "method": "publickey"}, [f"ip:{ip}"], ip=ip)
        e["ts"] = ts
        client.post("/api/v1/agent/events", json={"events": [e]}, headers=ah)

    base = time.time()
    noon = base - (base % 86400) + 12 * 3600
    login("192.168.1.10", noon)                         # learned (learning mode)
    client.post(f"/api/servers/{sid}/mode", json={"mode": "active"}, headers=H)
    login("192.168.1.10", noon + 60)                    # familiar network + hour: silent
    assert not sent
    login("192.168.7.10", noon + 120)                   # new network
    assert len(sent) == 1
    assert client.get(f"/api/incidents/{sent[0][0]}").json()["incident"]["severity"] == "medium"


def test_agent_lost_creates_incident_and_recovers(env):
    client, svc, sent = env
    sid, ah = enroll(client)
    client.post("/api/v1/agent/heartbeat", json={}, headers=ah)
    bg = client.app.state.background
    bg._started = 0
    bg.tick(now=time.time() + 40)
    ids = [i for i, _ in sent]
    assert ids, "offline should dispatch an incident"
    assert client.get("/api/servers").json()[0]["status"] == "offline"
    client.post("/api/v1/agent/heartbeat", json={}, headers=ah)
    assert client.get(f"/api/incidents/{ids[0]}").json()["incident"]["status"] == "resolved"


def test_maintenance_suppresses_offline_alert(env):
    client, svc, sent = env
    sid, ah = enroll(client)
    client.post("/api/v1/agent/heartbeat", json={}, headers=ah)
    client.post(f"/api/servers/{sid}/maintenance", json={"minutes": 10}, headers=H)
    bg = client.app.state.background
    bg._started = 0
    bg.tick(now=time.time() + 40)
    assert not sent


def test_signed_action_link_and_agent_bundle(env):
    client, svc, sent = env
    sid, ah = enroll(client)
    e = ev("brute_force_success", "critical", {"user": "root", "ip": "45.33.32.9", "failures": 7}, ["ip:45.33.32.9"], ip="45.33.32.9")
    client.post("/api/v1/agent/events", json={"events": [e]}, headers=ah)
    from watchpost.server.security import sign
    tok = sign(svc.settings.secret_key, {"i": sent[0][0], "a": "b"}, 60)
    anon = TestClient(client.app)
    assert "Block attacker IP" in anon.get(f"/action/{tok}").text
    assert "Request sent" in anon.post(f"/action/{tok}").text
    assert anon.get("/action/garbage").status_code == 200 and "expired" in anon.get("/action/garbage").text
    pyz = anon.get("/dl/agent.pyz")
    assert pyz.status_code == 200 and pyz.content[:2] == b"PK"
    assert anon.get("/dl/agent.pyz.sha256").text == __import__("hashlib").sha256(pyz.content).hexdigest()
    assert "http://localhost:8080" in anon.get("/install.sh").text


def test_channel_validation_and_masking(env):
    client, _, _ = env
    assert client.post("/api/channels", json={"type": "telegram", "config": {"bot_token": "x"}}, headers=H).status_code == 422
    r = client.post("/api/channels", json={"type": "telegram", "name": "me", "config": {"bot_token": "123456:SECRET", "chat_id": "42"}}, headers=H)
    assert r.status_code == 200
    listed = client.get("/api/channels").json()[0]
    assert "SECRET"[:3] not in listed["config"]["bot_token"] or listed["config"]["bot_token"].startswith("…")


def test_notification_policy():
    prefs = {"min_severity": "medium", "quiet_enabled": "1", "quiet_start": "23:00", "quiet_end": "07:00", "timezone": "UTC"}
    night = time.mktime(time.strptime("2026-01-01 02:00", "%Y-%m-%d %H:%M")) - time.timezone
    assert in_quiet_hours(prefs, night)
    assert not should_notify(prefs, "medium", night)       # quiet hours hold back medium
    assert should_notify(prefs, "critical", night)         # critical always gets through
    assert not should_notify(prefs, "low", night + 12 * 3600)  # below threshold


def test_engine_clean_event_limits():
    assert engine.clean_event({"id": "a", "ts": 1, "kind": "rce_child_process", "data": {"x": "y" * 9000}}) is None
    ok = engine.clean_event({"id": "a", "ts": 1, "kind": "rce_child_process", "severity": "high", "keys": ["k"] * 20,
                             "baseline_entries": [["exec", "a"], ["bogus", "b"]]})
    assert len(ok["keys"]) == 8 and ok["baseline_entries"] == [["exec", "a"]]


def test_dashboard_and_security_headers(env):
    client, _, _ = env
    anon = TestClient(client.app)
    r = anon.get("/")
    assert r.status_code == 200 and "Watchpost" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert anon.get("/static/app.js").status_code == 200
    assert anon.get("/healthz").json()["status"] == "ok"
