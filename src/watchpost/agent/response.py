"""Active response: block an IP, terminate a process. Every input is validated; no shell is ever used."""
from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import subprocess
from urllib.parse import urlparse

import psutil

from ..common.util import parse_ip

log = logging.getLogger("watchpost.response")


def _run(args):
    r = subprocess.run(args, capture_output=True, text=True, timeout=15, check=False)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def _own_addresses() -> set:
    out = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            out.add(a.address.split("%")[0])
    return out


def _apply_block(ip: str):
    v6 = ":" in ip
    if shutil.which("nft"):
        _run(["nft", "add", "table", "inet", "watchpost"])
        _run(["nft", "add", "chain", "inet", "watchpost", "input",
              "{ type filter hook input priority -10 ; policy accept ; }"])
        return _run(["nft", "add", "rule", "inet", "watchpost", "input", "ip6" if v6 else "ip", "saddr", ip, "drop"])
    ipt = "ip6tables" if v6 else "iptables"
    if shutil.which(ipt):
        if _run([ipt, "-C", "INPUT", "-s", ip, "-j", "DROP"])[0]:
            return True, "already blocked"
        return _run([ipt, "-I", "INPUT", "1", "-s", ip, "-j", "DROP"])
    return False, "neither nft nor iptables is installed"


def _blocked_path(state_dir: str) -> str:
    return os.path.join(state_dir, "blocked.json")


def _load_blocked(state_dir: str) -> list:
    try:
        with open(_blocked_path(state_dir)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return []


def block_ip(ip: str, state_dir: str, server_url: str = ""):
    addr = parse_ip(ip or "")
    if addr is None or not addr.is_global:
        return False, "refusing to block a non-public address"
    ip = str(addr)
    if ip in _own_addresses():
        return False, "refusing to block this server's own address"
    host = urlparse(server_url).hostname
    if host:
        try:
            if ip in {i[4][0] for i in socket.getaddrinfo(host, None)}:
                return False, "refusing to block the Watchpost server"
        except OSError:
            pass
    blocked = _load_blocked(state_dir)
    if ip in blocked:
        return True, f"{ip} was already blocked"
    ok, msg = _apply_block(ip)
    if ok:
        blocked.append(ip)
        with open(_blocked_path(state_dir), "w") as fh:
            json.dump(blocked, fh)
        return True, f"all traffic from {ip} is now dropped"
    return False, msg or "firewall command failed"


def restore_blocks(state_dir: str) -> None:
    """Firewall rules added by Watchpost do not survive a reboot on their own; re-apply them."""
    for ip in _load_blocked(state_dir):
        ok, msg = _apply_block(ip)
        if not ok:
            log.warning("could not restore block for %s: %s", ip, msg)


def kill_process(pid: int, ctime: float, name: str):
    if not isinstance(pid, int) or pid <= 1 or pid == os.getpid():
        return False, "refusing to terminate this process"
    try:
        p = psutil.Process(pid)
        if abs(p.create_time() - float(ctime)) > 1.0 or p.name() != name:
            return False, "that process has already exited (PID was reused)"
        victims = p.children(recursive=True) + [p]
        for v in victims:
            try:
                v.kill()
            except psutil.NoSuchProcess:
                pass
        _, alive = psutil.wait_procs(victims, timeout=3)
        # A zombie is already dead; its parent just has not reaped it yet.
        alive = [v for v in alive if v.is_running() and v.status() != psutil.STATUS_ZOMBIE]
        if alive:
            return False, "process did not terminate"
        return True, f"terminated {name} (pid {pid}) and {len(victims) - 1} child process(es)"
    except psutil.NoSuchProcess:
        return True, "process had already exited"
    except psutil.AccessDenied:
        return False, "permission denied (is the agent running as root?)"


def execute(cmd: dict, state_dir: str, server_url: str):
    t, p = cmd.get("type"), cmd.get("params") or {}
    try:
        if t == "block_ip":
            return block_ip(p.get("ip", ""), state_dir, server_url)
        if t == "kill_process":
            return kill_process(int(p.get("pid", 0)), float(p.get("ctime", 0)), str(p.get("name", "")))
    except Exception as exc:  # report, never crash
        log.exception("command failed")
        return False, f"error: {exc}"
    return False, f"unknown command {t!r}"
