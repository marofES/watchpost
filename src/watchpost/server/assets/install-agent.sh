#!/usr/bin/env bash
# Watchpost agent installer.
#   curl -fsSL __SERVER_URL__/install.sh | sudo bash -s -- --token <ENROLLMENT_TOKEN>
# Re-run without --token to update an already-enrolled agent.
#   ... | sudo bash -s -- --uninstall
set -euo pipefail

SERVER="__SERVER_URL__"
TOKEN=""
INSECURE=""
UNINSTALL=0
PREFIX=/opt/watchpost
CONF=/etc/watchpost/agent.json
STATE=/var/lib/watchpost

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --token)     TOKEN="${2:-}"; shift 2 ;;
    --insecure)  INSECURE="--insecure"; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    *) die "unknown option: $1" ;;
  esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (prefix the command with sudo)"
[ "$(uname -s)" = "Linux" ] || die "Watchpost agents support Linux only"
command -v systemctl >/dev/null || die "systemd is required"

if [ "$UNINSTALL" -eq 1 ]; then
  say "Removing Watchpost agent"
  systemctl disable --now watchpost-agent 2>/dev/null || true
  rm -f /etc/systemd/system/watchpost-agent.service
  systemctl daemon-reload
  rm -rf "$PREFIX" /etc/watchpost "$STATE"
  echo "Removed. Firewall blocks added by Watchpost (nft table 'watchpost') are left in place; remove with: nft delete table inet watchpost"
  exit 0
fi

command -v python3 >/dev/null || die "python3 (3.9+) is required"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "python 3.9 or newer is required"
command -v curl >/dev/null || die "curl is required"

say "Installing into $PREFIX"
mkdir -p "$PREFIX" "$STATE"
chmod 700 "$STATE"
if [ ! -x "$PREFIX/venv/bin/python" ]; then
  python3 -m venv "$PREFIX/venv" || die "could not create a virtualenv (Debian/Ubuntu: apt install python3-venv)"
fi
"$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check "psutil>=5.9" \
  || die "could not install psutil (if no wheel is available, install gcc and python3-dev, then retry)"

say "Downloading agent from $SERVER"
curl -fsSL "$SERVER/dl/agent.pyz" -o "$PREFIX/agent.pyz.new"
EXPECT="$(curl -fsSL "$SERVER/dl/agent.pyz.sha256")"
ACTUAL="$(sha256sum "$PREFIX/agent.pyz.new" | cut -d' ' -f1)"
[ "$EXPECT" = "$ACTUAL" ] || { rm -f "$PREFIX/agent.pyz.new"; die "checksum mismatch"; }
mv "$PREFIX/agent.pyz.new" "$PREFIX/agent.pyz"

if [ ! -f "$CONF" ]; then
  [ -n "$TOKEN" ] || die "this server is not enrolled yet: pass --token (create one in the dashboard)"
  say "Enrolling this server"
  "$PREFIX/venv/bin/python" "$PREFIX/agent.pyz" enroll --server "$SERVER" --token "$TOKEN" \
    --config "$CONF" --state-dir "$STATE" $INSECURE
fi

cat > /etc/systemd/system/watchpost-agent.service <<UNIT
[Unit]
Description=Watchpost intrusion detection agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$PREFIX/venv/bin/python $PREFIX/agent.pyz run --config $CONF
Restart=always
RestartSec=2
Nice=10
CPUQuota=25%
MemoryMax=200M
NoNewPrivileges=yes
ProtectSystem=full
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now watchpost-agent
systemctl restart watchpost-agent
sleep 2
systemctl is-active --quiet watchpost-agent || die "agent failed to start: journalctl -u watchpost-agent -n 50"
say "Done. This server should appear in your dashboard within seconds."
