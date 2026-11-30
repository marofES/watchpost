"""Builds the self-contained agent bundle (a .pyz zipapp) that the server hands out."""
from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

import watchpost

_cache: tuple[bytes, str] | None = None


def build() -> tuple[bytes, str]:
    global _cache
    if _cache:
        return _cache
    root = Path(watchpost.__file__).parent
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("__main__.py", "import sys\nfrom watchpost.agent.main import cli\nsys.exit(cli(sys.argv[1:]))\n")
        for path in sorted(root.rglob("*.py")):
            rel = path.relative_to(root)
            if rel.parts[0] == "server" or rel.name == "cli.py":
                continue
            info = zipfile.ZipInfo(f"watchpost/{rel.as_posix()}", date_time=(2024, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, path.read_bytes())
    data = buf.getvalue()
    _cache = (data, hashlib.sha256(data).hexdigest())
    return _cache
