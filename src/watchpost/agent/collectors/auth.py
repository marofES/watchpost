"""SSH login monitoring. Failures are only counted; a success after many failures is the alert."""
from __future__ import annotations

import grp
import logging
import os
import pwd
import shutil
import subprocess
import threading

from .. import rules
from ..context import Context

log = logging.getLogger("watchpost.auth")
PRIV_GROUPS = ("sudo", "wheel", "admin", "root")


def is_privileged(user: str) -> bool:
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        return False
    if pw.pw_uid == 0:
        return True
    for g in PRIV_GROUPS:
        try:
            gr = grp.getgrnam(g)
        except KeyError:
            continue
        if user in gr.gr_mem or gr.gr_gid == pw.pw_gid:
            return True
    return False


class AuthCollector:
    name = "auth"

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.tracker = rules.BruteForceTracker(ctx.config.brute_force_threshold)

    def handle(self, line: str) -> None:
        ev = rules.parse_auth_line(line)
        if not ev:
            return
        ip, user, st = ev["ip"], ev["user"], self.ctx.state
        if ev["event"] == "failure":
            self.tracker.failure(ip)
            return
        n = self.tracker.success(ip)
        if n:
            st.emit("brute_force_success", "critical",
                    {"user": user, "ip": ip, "failures": n, "method": ev["method"]},
                    keys=[f"ip:{ip}"], fingerprint=f"bf:{ip}", ip=ip)
        if is_privileged(user):
            st.emit("admin_login", "info", {"user": user, "ip": ip, "method": ev["method"]},
                    keys=[f"ip:{ip}"], fingerprint=f"login:{user}:{ip}", ip=ip)

    # ------------------------------------------------------------------ sources
    def _tail(self, path: str):
        fh = open(path, errors="replace")
        fh.seek(0, os.SEEK_END)
        ino = os.fstat(fh.fileno()).st_ino
        while not self.ctx.stop.is_set():
            line = fh.readline()
            if line:
                yield line
                continue
            self.ctx.stop.wait(0.5)
            try:
                st = os.stat(path)
                if st.st_ino != ino or st.st_size < fh.tell():  # rotated or truncated
                    fh.close()
                    fh = open(path, errors="replace")
                    ino = os.fstat(fh.fileno()).st_ino
            except OSError:
                pass
        fh.close()

    def _journal(self):
        cmd = ["journalctl", "-f", "-n", "0", "-o", "cat",
               "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session"]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")
        threading.Thread(target=lambda: (self.ctx.stop.wait(), proc.terminate()), daemon=True).start()
        yield from proc.stdout

    def run(self) -> None:
        while not self.ctx.stop.is_set():
            source = next((p for p in ("/var/log/auth.log", "/var/log/secure") if os.path.exists(p)), None)
            try:
                if source:
                    lines = self._tail(source)
                elif shutil.which("journalctl"):
                    lines = self._journal()
                else:
                    log.warning("no auth log source found; SSH login detection disabled")
                    return
                for line in lines:
                    self.handle(line)
            except Exception:
                log.exception("auth collector error; restarting in 5s")
            self.ctx.stop.wait(5)
