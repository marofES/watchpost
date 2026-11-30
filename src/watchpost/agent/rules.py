"""Pure detection rules. No I/O here so everything is easy to unit-test."""
from __future__ import annotations

import ipaddress
import os
import re
import time
from collections import defaultdict, deque

SHELLS = {"sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "fish", "busybox"}
DOWNLOADERS = {"curl", "wget", "fetch", "aria2c", "tftp", "ftp"}
NETCATS = {"nc", "ncat", "netcat", "socat", "telnet"}
INTERPRETERS = {"python", "perl", "ruby", "php", "node", "lua"}
INLINE_FLAGS = {"-c", "-e", "-r", "-E", "--eval"}

SERVICE_PREFIXES = (
    "nginx", "apache2", "httpd", "php-fpm", "php", "caddy", "traefik", "haproxy", "gunicorn", "uvicorn",
    "uwsgi", "puma", "unicorn", "lighttpd", "mysqld", "mariadbd", "postgres", "redis-server", "mongod",
    "memcached", "tomcat", "gitea", "grafana",
)
# Interpreters are only a "service" if they listen on a public port (see discovery.py).
LISTEN_ONLY = {"node", "python", "python3", "java", "ruby", "dotnet", "deno", "bun"}
IGNORED_LISTENERS = {
    "sshd", "systemd", "systemd-resolve", "systemd-resolved", "chronyd", "ntpd", "dnsmasq", "cupsd",
    "avahi-daemon", "rpcbind", "dhclient", "docker-proxy", "containerd", "dockerd", "watchpost", "agent.pyz",
}

SESSION_BOUNDARY = {"sshd", "sshd-session", "login"}

# System readers that legitimately touch /etc/shadow and friends.
TRUSTED_SYSTEM_READERS = {
    "sshd", "sshd-session", "sudo", "su", "login", "passwd", "chage", "useradd", "usermod", "userdel",
    "groupadd", "unix_chkpwd", "systemd", "systemd-logind", "cron", "crond", "polkitd", "dbus-daemon",
    "pwck", "grpck", "vipw", "visudo", "apt", "dpkg", "nscd", "sssd", "accounts-daemon", "lightdm", "gdm",
    "fail2ban-server", "adduser", "deluser", "chpasswd", "newusers",
}

# Processes that make "sensitive file changed" expected rather than suspicious.
ADMIN_TOOLS = {
    "passwd", "useradd", "usermod", "userdel", "groupadd", "groupmod", "chpasswd", "chage", "vipw", "vigr",
    "visudo", "adduser", "deluser", "ssh-copy-id", "apt", "apt-get", "dpkg", "yum", "dnf", "rpm", "cloud-init",
    "puppet", "chef-client", "salt-minion", "unattended-upgr", "systemd-sysusers", "newusers",
    "ansible-playbook", "ansible", "scp", "sftp-server", "rsync", "git", "docker", "vim", "vi", "nano", "nvim",
    "emacs",
}

_OBVIOUS = [
    re.compile(p, re.I)
    for p in (
        r"\b(curl|wget)\b[^|;]*\|\s*(ba|z|da)?sh\b",
        r"/dev/tcp/",
        r"\bbash\s+-i\b",
        r"\bnc(at)?\b.*\s-e\b",
        r"\bbase64\s+(-d|--decode)\b",
        r"\bmkfifo\b",
        r"socket\.socket\(.*connect",
        r"\b(curl|wget)\b.*(-o|-O|>)\s*/(tmp|dev/shm|var/tmp)/",
    )
]

_ENV_RE = re.compile(r"(^|/)\.env(\.[A-Za-z0-9_-]+)?$")
_ENV_EXCLUDE = (".example", ".sample", ".dist", ".template", ".tpl")
_KEY_RE = re.compile(r"/\.ssh/id_[a-z0-9]+$")
_HOSTKEY_RE = re.compile(r"^/etc/ssh/ssh_host_\w+_key$")


def is_service_name(name: str, extra=()) -> bool:
    n = name.lower()
    return n.startswith(SERVICE_PREFIXES) or n in extra


def classify_child(name: str, args) -> str | None:
    n = os.path.basename(name).lower()
    if n in SHELLS:
        return "shell"
    if n in DOWNLOADERS:
        return "downloader"
    if n in NETCATS:
        return "netcat"
    base = re.sub(r"[\d.]+$", "", n)
    if base in INTERPRETERS and any(a in INLINE_FLAGS for a in args[1:]):
        if any("multiprocessing" in a for a in args):  # python worker spawn, not an attack
            return None
        return "inline-interpreter"
    return None


def suspicious_cmd(cmdline: str) -> bool:
    return any(p.search(cmdline) for p in _OBVIOUS)


def is_secret_file(path: str) -> bool:
    if path in {"/etc/shadow", "/etc/gshadow"}:
        return True
    if _ENV_RE.search(path) and not path.endswith(_ENV_EXCLUDE):
        return True
    return bool(_KEY_RE.search(path) or _HOSTKEY_RE.match(path)) and not path.endswith(".pub")


def sensitive_paths_in(args) -> list[str]:
    found = []
    for a in args[1:]:
        for token in (a, a.split("=", 1)[-1]):
            t = token.strip("'\"")
            if t.startswith("~"):
                t = os.path.expanduser(t)
            if is_secret_file(t) and t not in found:
                found.append(t)
    return found


# --------------------------------------------------------------------- auth log
_FAILED = re.compile(r"Failed (\S+) for (?:invalid user )?(\S+) from (\S+) port \d+")
_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port \d+")


def parse_auth_line(line: str):
    m = _ACCEPTED.search(line)
    if m:
        ev = "success"
    else:
        m = _FAILED.search(line)
        ev = "failure"
    if not m:
        return None
    method, user, ip = m.groups()
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        return None
    return {"event": ev, "method": method, "user": user, "ip": ip}


class BruteForceTracker:
    """Failures alone are noise. Only a success after many failures is a breach."""

    def __init__(self, threshold: int = 5, window: float = 600.0):
        self.threshold, self.window = threshold, window
        self._fails: dict[str, deque] = defaultdict(deque)

    def _prune(self, dq: deque, now: float) -> None:
        while dq and now - dq[0] > self.window:
            dq.popleft()

    def failure(self, ip: str, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        dq = self._fails[ip]
        dq.append(now)
        self._prune(dq, now)
        if len(self._fails) > 20000:  # bound memory under a distributed scan
            for k in [k for k, v in self._fails.items() if not v or now - v[-1] > self.window]:
                self._fails.pop(k, None)

    def success(self, ip: str, now: float | None = None) -> int:
        """Return number of recent failures if this success looks like a brute-force win, else 0."""
        now = now if now is not None else time.time()
        dq = self._fails.pop(ip, None)
        if not dq:
            return 0
        self._prune(dq, now)
        return len(dq) if len(dq) >= self.threshold else 0
