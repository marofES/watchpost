from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .. import __version__


class TransportError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class Client:
    """Tiny HTTPS client (stdlib only). Refuses plain http unless explicitly allowed."""

    def __init__(self, server_url: str, agent_id: str = "", secret: str = "", allow_insecure: bool = False):
        u = urlparse(server_url)
        local = (u.hostname or "") in ("localhost", "127.0.0.1", "::1")
        if u.scheme != "https" and not (allow_insecure or local):
            raise ValueError("Server URL must use https:// (use --insecure only for local testing).")
        self.base = server_url.rstrip("/")
        self.auth = f"Bearer {agent_id}.{secret}" if agent_id else ""

    def post(self, path: str, payload: dict, timeout: float = 10.0) -> dict:
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode(),
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": f"watchpost-agent/{__version__}"},
        )
        if self.auth:
            req.add_header("Authorization", self.auth)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            raise TransportError(f"HTTP {exc.code}", exc.code) from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise TransportError(str(exc)) from exc
