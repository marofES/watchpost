"""Critical-file tamper detection (metadata only - file contents are never read) and secret-read detection."""
from __future__ import annotations

import glob
import os
import re
import time

import psutil

from .. import procs, rules
from ..context import Context

FIXED = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config",
         "/etc/crontab", "/etc/ld.so.preload", "/root/.ssh/authorized_keys"]
GLOBS = ["/etc/sudoers.d/*", "/etc/cron.d/*", "/home/*/.ssh/authorized_keys", "/var/spool/cron/crontabs/*",
         "/var/spool/cron/*", "/root/.ssh/id_*", "/home/*/.ssh/id_*"]
ENV_ROOTS = ["/var/www", "/srv", "/opt", "/home"]
ENV_SKIP = {"node_modules", ".git", "venv", ".venv", "__pycache__", "site-packages", "vendor"}
CRITICAL = re.compile(r"(authorized_keys|/etc/sudoers|ld\.so\.preload|/etc/shadow|/etc/passwd)")


def categorize(path: str) -> str:
    if "authorized_keys" in path or "/.ssh/id_" in path:
        return "SSH access keys"
    if path in ("/etc/passwd", "/etc/shadow", "/etc/group"):
        return "system user accounts"
    if "sudoers" in path:
        return "sudo permissions"
    if "cron" in path or "ld.so.preload" in path:
        return "startup / persistence settings"
    if "sshd_config" in path:
        return "SSH server settings"
    return "application secrets (.env)"


def signature(path: str):
    try:
        s = os.stat(path)
    except OSError:
        return None
    return (s.st_mtime_ns, s.st_ctime_ns, s.st_size, s.st_ino, s.st_mode)


class FileCollector:
    name = "files"

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.sigs: dict[str, tuple | None] = {}
        self.last_refresh = 0.0
        self.last_env_scan = 0.0
        self.env_paths: set[str] = set()
        self.read_checked: set = set()
        self.first = True

    # ------------------------------------------------------------------ watch list
    def _scan_env(self) -> None:
        found = set()
        roots = list(ENV_ROOTS)
        for p in psutil.process_iter(["name"]):  # plus the working dir of every running service
            if self.ctx.is_service(p.info["name"] or ""):
                try:
                    roots.append(p.cwd())
                except (psutil.Error, OSError):
                    continue
        for root in set(roots):
            base_depth = root.rstrip("/").count("/")
            for dirpath, dirs, files in os.walk(root):
                if dirpath.count("/") - base_depth >= 3:
                    dirs[:] = []
                dirs[:] = [d for d in dirs if d not in ENV_SKIP]
                for f in files:
                    full = os.path.join(dirpath, f)
                    if f.startswith(".env") and rules.is_secret_file(full):
                        found.add(full)
        self.env_paths = found
        self.last_env_scan = time.time()

    def refresh(self) -> None:
        now = time.time()
        if now - self.last_env_scan > 300:
            self._scan_env()
        paths = set(FIXED) | self.env_paths
        for pattern in GLOBS:
            paths.update(p for p in glob.glob(pattern) if not p.endswith(".pub"))
        for p in paths:
            if p not in self.sigs:
                sig = signature(p)
                self.sigs[p] = sig
                if sig and not self.first and sig[1] / 1e9 >= self.last_refresh - 1:
                    self.report(p, None, sig)  # appeared since the last scan
        for p in [p for p in self.sigs if p not in paths and signature(p) is None and self.sigs[p] is None]:
            del self.sigs[p]
        self.ctx.watched = sorted(p for p in self.sigs if self.sigs[p] is not None)
        self.last_refresh, self.first = now, False

    # ------------------------------------------------------------------ detection
    def _admin_active(self) -> bool:
        for p in psutil.process_iter(["name"]):
            if (p.info["name"] or "") in rules.ADMIN_TOOLS:
                return True
        return False

    def report(self, path, old, new) -> None:
        change = "created" if old is None else "deleted" if new is None else "modified"
        expected = self._admin_active()
        sev = "low" if expected else ("critical" if CRITICAL.search(path) else "high")
        self.ctx.state.emit(
            "sensitive_file_change", sev,
            {"path": path, "change": change, "category": categorize(path), "expected": expected},
            keys=["tamper"], fingerprint=f"change:{path}",
        )

    def check_changes(self) -> None:
        for path, old in list(self.sigs.items()):
            new = signature(path)
            if new != old:
                self.sigs[path] = new
                self.report(path, old, new)

    def scan_reads(self) -> None:
        me = os.getpid()
        ctx = self.ctx
        for entry in os.scandir("/proc"):
            if not entry.name.isdigit() or int(entry.name) == me:
                continue
            try:
                fds = os.scandir(f"/proc/{entry.name}/fd")
            except OSError:
                continue
            paths = set()
            with fds:
                for fd in fds:
                    try:
                        t = os.readlink(fd.path)
                    except OSError:
                        continue
                    if (".env" in t or "shadow" in t or "/.ssh/id_" in t or "ssh_host_" in t) and rules.is_secret_file(t):
                        paths.add(t)
            pid = int(entry.name)
            for path in paths:
                if (pid, path) in self.read_checked:
                    continue
                self.read_checked.add((pid, path))
                try:
                    p = psutil.Process(pid)
                    name, tty, ctime = p.name(), p.terminal(), p.create_time()
                except (psutil.Error, OSError):
                    continue
                if tty and not ctx.is_service(name):
                    continue  # interactive admin session
                lin = procs.lineage(pid, ctx.is_service)
                ctx.report_secret_read(name, path, {"pid": pid, "ctime": ctime, "name": name}, lin)
        if len(self.read_checked) > 5000:
            self.read_checked.clear()

    def tick(self) -> None:
        if time.time() - self.last_refresh > 60 or self.first:
            self.refresh()
        self.check_changes()
        self.scan_reads()
