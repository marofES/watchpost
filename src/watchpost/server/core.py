from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .db import Database
from .settings import Settings


@dataclass
class Services:
    settings: Settings
    db: Database
    geo: Any
    notifier: Any = None
