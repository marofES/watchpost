from __future__ import annotations

import sys

from . import __version__

USAGE = """usage: watchpost <command>

  server [run|set-password]   run the dashboard and API server
  agent  [run|enroll]         run the monitoring agent on a protected host
  version
"""


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "agent":
        from .agent.main import cli
        return cli(argv[1:])
    if argv and argv[0] == "server":
        from .server.cli import main as server_main
        return server_main(argv[1:])
    if argv and argv[0] in ("version", "--version"):
        print(__version__)
        return 0
    print(USAGE)
    return 0 if not argv or argv[0] in ("-h", "--help") else 2


if __name__ == "__main__":
    sys.exit(main())
