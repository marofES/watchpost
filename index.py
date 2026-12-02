"""Vercel entrypoint. NOTE: Vercel's filesystem is ephemeral, so the SQLite DB lives in /tmp
and is lost on cold starts. Background threads/Telegram polling are not reliable here."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))
os.environ.setdefault("WATCHPOST_DATA_DIR", "/tmp/watchpost")
os.environ.setdefault("WATCHPOST_TRUST_PROXY", "1")
if "WATCHPOST_PUBLIC_URL" not in os.environ and os.environ.get("VERCEL_PROJECT_PRODUCTION_URL"):
    os.environ["WATCHPOST_PUBLIC_URL"] = "https://" + os.environ["VERCEL_PROJECT_PRODUCTION_URL"]

from watchpost.server.app import create_app  # noqa: E402

app = create_app()


# --- public landing page at "/", dashboard moved to "/dashboard" ---
from pathlib import Path  # noqa: E402
from fastapi.responses import HTMLResponse  # noqa: E402

_root = Path(__file__).resolve().parent


@app.get("/dashboard", include_in_schema=False)
def _dashboard():
    # public read-only demo: same dashboard UI, API calls answered client-side with sample data
    return HTMLResponse((_root / "demo.html").read_text(encoding="utf-8"))


@app.get("/", include_in_schema=False)
def _landing():
    return HTMLResponse((_root / "landing.html").read_text(encoding="utf-8"))


# the app's own "/" route was registered first; move ours ahead of it
app.router.routes.insert(0, app.router.routes.pop())
