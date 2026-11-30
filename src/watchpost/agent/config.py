from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

DEFAULT_CONFIG = "/etc/watchpost/agent.json"
DEFAULT_STATE_DIR = "/var/lib/watchpost"


@dataclass
class AgentConfig:
    server_url: str = ""
    agent_id: str = ""
    secret: str = ""
    state_dir: str = DEFAULT_STATE_DIR
    allow_insecure: bool = False        # permit plain http (local testing only)
    extra_services: list = field(default_factory=list)
    trusted_processes: list = field(default_factory=list)
    process_interval: float = 1.0
    network_interval: float = 2.0
    file_interval: float = 3.0
    brute_force_threshold: int = 5
    path: str = DEFAULT_CONFIG

    def save(self) -> None:
        p = Path(self.path)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        data.pop("path")
        tmp = p.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, p)

    @classmethod
    def load(cls, path: str | None = None) -> AgentConfig:
        path = path or os.environ.get("WATCHPOST_CONFIG", DEFAULT_CONFIG)
        with open(path) as fh:
            raw = json.load(fh)
        known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__ and k != "path"}
        return cls(path=path, **known)
