from __future__ import annotations

import argparse
import getpass
import logging
import os

from .security import hash_password
from .settings import load_settings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="watchpost server")
    sub = ap.add_subparsers(dest="cmd")
    run = sub.add_parser("run", help="start the server (default)")
    run.add_argument("--host")
    run.add_argument("--port", type=int)
    sub.add_parser("set-password", help="reset the dashboard password")
    args = ap.parse_args(argv)
    logging.basicConfig(level=os.environ.get("WATCHPOST_LOG", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = load_settings()
    if args.cmd == "set-password":
        from .db import Database
        pw = getpass.getpass("New password: ")
        if len(pw) < 10 or pw != getpass.getpass("Repeat: "):
            print("Passwords must match and be at least 10 characters.")
            return 1
        Database(settings.data_dir / "watchpost.db").set_meta("admin_password", hash_password(pw))
        print("Password updated.")
        return 0
    import uvicorn
    from .app import create_app
    uvicorn.run(create_app(settings), host=getattr(args, "host", None) or settings.host,
                port=getattr(args, "port", None) or settings.port, proxy_headers=settings.trust_proxy,
                forwarded_allow_ips="*" if settings.trust_proxy else "127.0.0.1", log_level="info")
    return 0
