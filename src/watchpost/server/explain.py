"""Turns structured agent events into plain-English explanations (title, what happened, why it matters)."""
from __future__ import annotations


def _geo(d: dict) -> str:
    g = d.get("geo") or {}
    bits = [b for b in (g.get("country"), g.get("org")) if b]
    return f" ({', '.join(bits)})" if bits else ""


def _child(d: dict) -> str:
    return {"shell": "command shell", "downloader": "download tool", "netcat": "network tool",
            "inline-interpreter": "script interpreter"}.get(d.get("child_kind"), "program")


def explain(kind: str, d: dict, server: str):
    """Return (title, what, why)."""
    if kind == "rce_child_process":
        return (
            f"Possible web-app compromise on {server}",
            f"Your {d.get('service')} service started a {_child(d)}: {d.get('command', '')}",
            "Web servers and databases almost never launch shells or download tools on their own. "
            "This is how attackers take control after exploiting a vulnerability.",
        )
    if kind == "outbound_connection":
        if d.get("reverse_shell"):
            return (
                f"Possible reverse shell on {server}",
                f"A {d.get('process')} process connected out to {d.get('remote_ip')}:{d.get('remote_port')}.",
                "Shells and network tools calling out to the internet are how attackers keep remote control of a server.",
            )
        return (
            f"Unfamiliar outbound connection from {server}",
            f"{d.get('process')} connected to {d.get('remote_ip')}:{d.get('remote_port')}, "
            "a destination it had never used during the learning period.",
            "Data theft and command-and-control traffic look like this. If you just deployed something new, trust it.",
        )
    if kind == "metadata_access":
        return (
            f"Cloud credentials may be at risk on {server}",
            f"{d.get('process')} contacted the cloud metadata service ({d.get('remote_ip')}).",
            "Attackers abuse this address to steal the temporary cloud keys attached to your server.",
        )
    if kind == "sensitive_file_read":
        return (
            f"Sensitive file accessed on {server}",
            f"{d.get('process')} read {d.get('path')}"
            + (f" (started by {d['service']})" if d.get("service") else "") + ".",
            "Password hashes, private keys and .env files are the first things an intruder goes after.",
        )
    if kind == "sensitive_file_change":
        what = f"{d.get('path')} was {d.get('change')} ({d.get('category')})."
        if d.get("expected"):
            return (f"Expected change on {server}", what + " An admin tool was running at the time.",
                    "Recorded for your audit trail. No action needed unless you did not do this.")
        return (
            f"Critical file changed on {server}",
            what,
            "Attackers add SSH keys, accounts or startup entries to keep access after you fix the original hole.",
        )
    if kind == "brute_force_success":
        return (
            f"Attacker likely logged in to {server}",
            f"{d.get('ip')}{_geo(d)} failed to log in {d.get('failures')} times, then succeeded as {d.get('user')}.",
            "A password-guessing attack just worked. Treat the account as compromised.",
        )
    if kind == "admin_login_anomaly":
        return (
            f"Unusual admin login on {server}",
            f"{d.get('user')} logged in from {d.get('ip')}{_geo(d)}. Why this is unusual: "
            + "; ".join(d.get("reasons", [])) + ".",
            "Privileged access from somewhere new or at an odd time is a common sign of stolen credentials.",
        )
    if kind == "agent_offline":
        return (
            f"Protection on {server} stopped responding",
            "The Watchpost agent on this server has not checked in for more than 25 seconds.",
            "An attacker may have disabled monitoring, or the server may be down or rebooting.",
        )
    return (f"Security event on {server}", kind.replace("_", " "), "Review this event.")
