from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Settings:
    data_dir: Path
    secret_key: str
    public_url: str = "http://localhost:8080"
    learning_hours: float = 24.0
    retention_days: int = 90
    geo_provider: str = "ipwho"  # "ipwho" (HTTPS lookup) or "none"
    trust_proxy: bool = False
    host: str = "127.0.0.1"
    port: int = 8080
    offline_after: float = 25.0  # seconds without a heartbeat before the agent counts as lost


def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(int(default))).lower() in ("1", "true", "yes", "on")


def load_settings(**overrides) -> Settings:
    data_dir = Path(overrides.pop("data_dir", None) or os.environ.get("WATCHPOST_DATA_DIR", "./data")).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    key = overrides.pop("secret_key", None) or os.environ.get("WATCHPOST_SECRET_KEY")
    if not key:
        kf = data_dir / "secret.key"
        if kf.exists():
            key = kf.read_text().strip()
        else:
            key = secrets.token_urlsafe(48)
            fd = os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(key)
    s = Settings(
        data_dir=data_dir,
        secret_key=key,
        public_url=os.environ.get("WATCHPOST_PUBLIC_URL", "http://localhost:8080").rstrip("/"),
        learning_hours=float(os.environ.get("WATCHPOST_LEARNING_HOURS", "24")),
        retention_days=int(os.environ.get("WATCHPOST_RETENTION_DAYS", "90")),
        geo_provider=os.environ.get("WATCHPOST_GEO_PROVIDER", "ipwho").lower(),
        trust_proxy=_env_bool("WATCHPOST_TRUST_PROXY"),
        host=os.environ.get("WATCHPOST_HOST", "127.0.0.1"),
        port=int(os.environ.get("WATCHPOST_PORT", "8080")),
    )
    for k, v in overrides.items():
        setattr(s, k, v)
    return s
