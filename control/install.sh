#!/usr/bin/env bash
# Lynx Control as a service: starts with the machine, restarts if it stops.
# Run as your normal user, on the machine Lynx-Edge runs on. Running it again
# brings it up to date. It never touches ~/.lynx-control (the keys and who is
# signed in), nor Lynx-Edge.
#
#   curl -fsSL https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/control-page/control/install.sh | bash -s G8YTZ
#
# G8YTZ is the callsign that sees everyone's receivers; the second argument,
# if any, is the UDP port (9920).
main() {
set -euo pipefail
ADMIN=$(printf %s "${1:-}" | tr a-z A-Z) PORT=${2:-9920} REF=${LYNX_REF:-control-page}
DIR="$HOME/lynx-control" PY="$HOME/lynx-control/venv/bin/python3" KEEP="$HOME/.lynx-control"
die() { echo "Stopped: $*" >&2; exit 1; }
[ "$(id -u)" -ne 0 ] || die "run this as your normal user, not root."
[[ "$ADMIN" =~ ^[A-Z0-9]{1,4}[0-9][A-Z0-9]{0,8}$ ]] || die "give the admin's callsign, such as: bash -s G8YTZ"
[[ "$PORT" =~ ^[0-9]{4,5}$ ]] || die "the port must be a number, such as 9920."
command -v systemctl >/dev/null || die "this machine has no systemd."

echo "Fetching the program..."
mkdir -p "$DIR/control"
NEW=$(mktemp "$DIR/control/gate.XXXXXX.py")
trap 'rm -f "$NEW"' EXIT
curl -fsSL "https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/$REF/control/gate.py" -o "$NEW" || die "couldn't fetch it."
if [ ! -x "$PY" ]; then
    python3 -m venv "$DIR/venv" || die "couldn't make its Python: sudo apt-get install -y python3-venv, then run this again."
fi
"$PY" -c "import aioquic" 2>/dev/null || "$DIR/venv/bin/pip" install -q aioquic
"$PY" "$NEW" --help >/dev/null || die "the new program doesn't run here; nothing has been changed."
chmod 644 "$NEW"; mv "$NEW" "$DIR/control/gate.py"; trap - EXIT

echo "Setting it to start with the machine (your password may be needed)..."
sudo tee /etc/systemd/system/lynx-control.service >/dev/null <<EOF
[Unit]
Description=Lynx Control: members' page for their remote receivers
Wants=network-online.target
After=network-online.target lynx-edge.service
# Lynx-Edge may take a while to answer: keep trying, for ever.
StartLimitIntervalSec=0

[Service]
User=$USER
ExecStart=$PY -u $DIR/control/gate.py --admin $ADMIN --port $PORT --keep $KEEP
Restart=always
RestartSec=5
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
# One started by hand would be holding the port.
sudo systemctl stop lynx-control 2>/dev/null || true
pkill -u "$USER" -f "control/gate\.py" 2>/dev/null || true
sleep 1
sudo systemctl enable lynx-control >/dev/null 2>&1
sudo systemctl restart lynx-control
sleep 4
echo
if systemctl is-active --quiet lynx-control && ss -lunH "sport = :$PORT" | grep -q .; then
    echo "Lynx Control is running on UDP $PORT, and will start with the machine:"
else
    echo "It isn't running yet. What it says:"
fi
sudo journalctl -u lynx-control -n 6 --no-pager -o cat
}
main "$@"
