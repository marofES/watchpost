from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import platform
import signal
import socket
import sys
import threading
import time

import psutil

from .. import __version__
from . import discovery, response
from .collectors.auth import AuthCollector
from .collectors.files import FileCollector
from .collectors.network import NetworkCollector
from .collectors.processes import ProcessCollector
from .config import DEFAULT_CONFIG, DEFAULT_STATE_DIR, AgentConfig
from .context import Context, run_loop
from .queue import EventQueue
from .state import AgentState
from .transport import Client, TransportError

log = logging.getLogger("watchpost")
HEARTBEAT_SECONDS = 5


def _sender(ctx: Context, queue: EventQueue, client: Client) -> None:
    backoff = 1.0
    while not ctx.stop.is_set():
        ids, events = queue.peek(100)
        if not events:
            if queue.wake.wait(1.0):
                queue.wake.clear()
            continue
        try:
            client.post("/api/v1/agent/events", {"events": events})
            queue.ack(ids)
            backoff = 1.0
        except TransportError as exc:
            if exc.status in (400, 413, 422):  # server will never accept this batch; don't loop forever
                log.error("dropping %d events rejected by server (%s)", len(ids), exc)
                queue.ack(ids)
                continue
            log.warning("cannot deliver events (%s); %d queued", exc, queue.size())
            ctx.stop.wait(backoff)
            backoff = min(backoff * 2, 30.0)


def _run_command(ctx: Context, client: Client, cmd: dict) -> None:
    ok, msg = response.execute(cmd, ctx.config.state_dir, ctx.config.server_url)
    log.info("command %s %s: %s", cmd.get("type"), "ok" if ok else "failed", msg)
    for _ in range(3):
        try:
            client.post(f"/api/v1/agent/commands/{cmd['id']}/result", {"ok": ok, "message": msg})
            return
        except TransportError:
            time.sleep(1)


def run(cfg: AgentConfig) -> int:
    if os.geteuid() != 0:
        log.warning("not running as root: process visibility and active response will be limited")
    os.makedirs(cfg.state_dir, mode=0o700, exist_ok=True)
    queue = EventQueue(os.path.join(cfg.state_dir, "queue.db"))
    state = AgentState(queue)
    ctx = Context(cfg, state)
    client = Client(cfg.server_url, cfg.agent_id, cfg.secret, cfg.allow_insecure)

    def stop(*_):
        ctx.stop.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    response.restore_blocks(cfg.state_dir)
    disc = discovery.discover(cfg.extra_services)
    ctx.services = {s["name"].lower() for s in disc["services"]}

    run_loop(ctx, "processes", cfg.process_interval, ProcessCollector(ctx).tick)
    run_loop(ctx, "network", cfg.network_interval, NetworkCollector(ctx).tick)
    run_loop(ctx, "files", cfg.file_interval, FileCollector(ctx).tick)
    threading.Thread(target=AuthCollector(ctx).run, name="auth", daemon=True).start()
    threading.Thread(target=_sender, args=(ctx, queue, client), name="sender", daemon=True).start()

    log.info("watchpost agent %s started (server %s)", __version__, cfg.server_url)
    last_inventory, last_inv_sent, last_disc, healthy = "", 0.0, time.time(), True
    while not ctx.stop.is_set():
        now = time.time()
        if now - last_disc > 60:
            disc, last_disc = discovery.discover(cfg.extra_services), now
            ctx.services = {s["name"].lower() for s in disc["services"]}
        payload = {
            "version": __version__, "hostname": socket.gethostname(), "baseline_version": state.baseline_version,
            "queue_size": queue.size(), "boot_time": psutil.boot_time(),
        }
        inventory = dict(disc, watched=ctx.watched[:200], watched_count=len(ctx.watched))
        digest = hashlib.sha1(json.dumps(inventory, sort_keys=True).encode()).hexdigest()
        if digest != last_inventory or now - last_inv_sent > 600:
            payload["inventory"] = inventory
        try:
            resp = client.post("/api/v1/agent/heartbeat", payload, timeout=8)
            if "inventory" in payload:
                last_inventory, last_inv_sent = digest, now
            bl = resp.get("baseline")
            state.apply_sync(resp.get("mode", state.mode), bl["version"] if bl else None, bl["entries"] if bl else None)
            for cmd in resp.get("commands", []):
                threading.Thread(target=_run_command, args=(ctx, client, cmd), daemon=True).start()
            if not healthy:
                log.info("connection to server restored")
            healthy = True
        except TransportError as exc:
            if healthy or exc.status == 401:
                log.warning("heartbeat failed: %s", exc)
            healthy = False
            if exc.status == 401:
                ctx.stop.wait(25)  # revoked or deleted on the server; keep retrying slowly
        ctx.stop.wait(HEARTBEAT_SECONDS)
    log.info("agent stopped")
    return 0


def enroll(args) -> int:
    cfg = AgentConfig(server_url=args.server.rstrip("/"), allow_insecure=args.insecure,
                      state_dir=args.state_dir, path=args.config)
    client = Client(cfg.server_url, allow_insecure=args.insecure)
    try:
        resp = client.post("/api/v1/agent/enroll", {
            "token": args.token, "hostname": socket.gethostname(),
            "os": f"{platform.system()} {platform.release()}", "agent_version": __version__,
        })
    except TransportError as exc:
        print(f"Enrollment failed: {exc}. Tokens are single-use and expire after one hour.", file=sys.stderr)
        return 1
    cfg.agent_id, cfg.secret = resp["agent_id"], resp["secret"]
    cfg.save()
    print(f"Enrolled as {resp.get('name', cfg.agent_id)}. Config saved to {cfg.path}")
    return 0


def cli(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="watchpost agent")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run the agent")
    r.add_argument("--config", default=os.environ.get("WATCHPOST_CONFIG", DEFAULT_CONFIG))
    e = sub.add_parser("enroll", help="register this server with a Watchpost server")
    e.add_argument("--server", required=True)
    e.add_argument("--token", required=True)
    e.add_argument("--insecure", action="store_true", help="allow http:// (local testing only)")
    e.add_argument("--config", default=DEFAULT_CONFIG)
    e.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    args = ap.parse_args(argv)
    logging.basicConfig(level=os.environ.get("WATCHPOST_LOG", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if args.cmd == "enroll":
        return enroll(args)
    return run(AgentConfig.load(args.config))
