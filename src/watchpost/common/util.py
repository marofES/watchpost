from __future__ import annotations

import ipaddress
import re

_FLAG_SECRET = re.compile(r"(?i)(--?(?:password|passwd|pass|pwd|secret|token|api[-_]?key|auth)[=\s]+)(\S+)")
_KV_SECRET = re.compile(r"(?i)\b((?:password|passwd|secret|token|api[-_]?key|access[-_]?key)\s*=\s*)([^\s&;]+)")
_AUTH_HDR = re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)(\S+)")
_URL_CRED = re.compile(r"(://[^/\s:@]+:)([^@\s/]+)(@)")


def redact(text: str, limit: int = 500) -> str:
    """Strip obvious secrets from a command line before it leaves the host."""
    text = _FLAG_SECRET.sub(r"\1[redacted]", text)
    text = _KV_SECRET.sub(r"\1[redacted]", text)
    text = _AUTH_HDR.sub(r"\1[redacted]", text)
    text = _URL_CRED.sub(r"\1[redacted]\3", text)
    return text[:limit]


def parse_ip(value: str):
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def is_public_ip(value: str) -> bool:
    ip = parse_ip(value)
    return bool(ip and ip.is_global)


def ip_prefix(value: str) -> str:
    """/24 for IPv4, /48 for IPv6 - the granularity used for 'familiar destination'."""
    ip = parse_ip(value)
    if ip is None:
        return value
    bits = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))
