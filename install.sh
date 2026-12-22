#!/usr/bin/env bash
# Lynx-Edge installer for Debian 12/13 and Ubuntu (Intel mini PCs such as a
# NUC, and ARM boards such as the ROCK 5C or a Pi).
#
#   curl -fsSL https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/main/install.sh | bash
#
# A second Lynx-Edge on the same box (one input each, for example a second
# repeater's feed on a distribution box), in ~/lynx-edge-gb3oo as the
# lynx-edge-gb3oo service, web page on 8082, SRT input on 9000:
#
#   curl -fsSL .../install.sh | LYNX_EDGE_INSTANCE=gb3oo LYNX_EDGE_GUI_PORT=8082 LYNX_EDGE_SRT_PORT=9000 bash
#
# LYNX_EDGE_BRANCH=NAME installs a test branch instead of main.
#
# Run it as your normal user (it uses sudo where it must). Running it again
# updates the files and keeps your settings. It:
#   - installs Python with FastAPI and uvicorn, ffmpeg (with SRT) and TSDuck
#   - on Intel, the VA-API driver so "Quick Sync" outputs use the GPU
#   - copies Lynx-Edge to ~/lynx-edge (or $LYNX_EDGE_DIR)
#   - runs it as the lynx-edge systemd service: starts at boot, restarts
#   - opens the firewall (if ufw is on) for the GUI, SRT and SNMP
set -euo pipefail

BRANCH="${LYNX_EDGE_BRANCH:-main}"     # a test branch, for example remote-rx-hub
case "$BRANCH" in *[!A-Za-z0-9._-]*) echo "LYNX_EDGE_BRANCH: letters, digits, . _ and - only"; exit 1;; esac
REPO="https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/$BRANCH"
INSTANCE="${LYNX_EDGE_INSTANCE:-}"
if [ -n "$INSTANCE" ]; then
    case "$INSTANCE" in *[!a-z0-9-]*) echo "LYNX_EDGE_INSTANCE: lower case letters, digits and - only"; exit 1;; esac
    SERVICE="lynx-edge-$INSTANCE"
else
    SERVICE="lynx-edge"
fi
DIR="${LYNX_EDGE_DIR:-$HOME/$SERVICE}"
FILES="lynx_edge.py index.html lynx_edge_config.example.json README.md install.sh install.ps1 start_lynx_edge.bat"
WARN=()

step() { printf '\n\033[1m==> %s\033[0m\n' "$1"; }
ok()   { printf '    %s\n' "$1"; }
warn() { printf '    \033[33m%s\033[0m\n' "$1"; WARN+=("$1"); }

echo "Lynx-Edge installer (Linux)"
[ "$(id -u)" -eq 0 ] && { echo "Run this as your normal user, not root: it uses sudo where needed."; exit 1; }
. /etc/os-release
ARCH="$(dpkg --print-architecture)"

# ------------------------------------------------------------------ packages
step "Packages"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    python3 python3-fastapi python3-uvicorn ffmpeg curl ca-certificates unzip snmp >/dev/null
PY=/usr/bin/python3
# FastAPI's lifespan needs 0.93 or later (Debian 12 has 0.92): use a venv then
if ! python3 -c 'import fastapi,sys;v=tuple(int(x) for x in fastapi.__version__.split(".")[:2]);sys.exit(v<(0,93))' 2>/dev/null; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv >/dev/null
    mkdir -p "$DIR"
    python3 -m venv "$DIR/venv"
    "$DIR/venv/bin/pip" install -q --upgrade fastapi uvicorn
    PY="$DIR/venv/bin/python3"
    ok "Python $(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])') with FastAPI and uvicorn in $DIR/venv"
else
    ok "Python $(python3 -c 'import sys;print("%d.%d"%sys.version_info[:2])'), FastAPI and uvicorn"
fi
if ffmpeg -hide_banner -protocols 2>/dev/null | grep -qx '  srt'; then
    ok "ffmpeg $(ffmpeg -version | head -1 | awk '{print $3}') with SRT"
else
    warn "This ffmpeg has no SRT support: re-encoding SRT outputs will not work."
fi

# ------------------------------------------------------------------ TSDuck
step "TSDuck"
if ! command -v tsp >/dev/null; then
    # The official .deb from GitHub, as Lynx-Tx's installer does: the newest
    # of the last 30 releases built for this system (Debian 12 builds stopped
    # at 3.39; Debian 13 and Ubuntu continue), else the last known one.
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq jq >/dev/null
    if [ "$ID" = "ubuntu" ]; then SUF="ubuntu${VERSION_ID%%.*}_${ARCH}.deb"; else SUF="debian${VERSION_ID%%.*}_${ARCH}.deb"; fi
    URL=$(curl -sSL "https://api.github.com/repos/tsduck/tsduck/releases?per_page=30" 2>/dev/null |
          jq -r --arg v "$SUF" '[.[]?.assets[]? | select(.name | startswith("tsduck_") and endswith($v)) | .browser_download_url][0] // empty' \
          2>/dev/null || true)
    [ -z "$URL" ] && [ "$ID" = "debian" ] && [ "${VERSION_ID%%.*}" = "12" ] &&
        URL="https://github.com/tsduck/tsduck/releases/download/v3.39-3956/tsduck_3.39-3956.debian12_${ARCH}.deb"
    if [ -n "$URL" ]; then
        TMP=$(mktemp -d); chmod 755 "$TMP"        # apt reads it as user _apt
        if curl -fsSL -o "$TMP/tsduck.deb" "$URL"; then
            sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$TMP/tsduck.deb" >/dev/null
        fi
        rm -rf "$TMP"
    fi
fi
if command -v tsp >/dev/null; then
    ok "$(tsp --version 2>&1 | head -1)"
else
    warn "TSDuck could not be installed: SRT copies will be repackaged by ffmpeg (one programme, no EPG). Install it from https://tsduck.io and run this again."
fi

# ------------------------------------------------------------------ Intel GPU
step "GPU"
if [ "$ARCH" = "amd64" ] && grep -qi 'GenuineIntel' /proc/cpuinfo; then
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vainfo i965-va-driver >/dev/null 2>&1 || true
    # the iHD driver with encoding: non-free on Debian, plain on Ubuntu
    sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq intel-media-va-driver-non-free >/dev/null 2>&1 \
      || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq intel-media-va-driver >/dev/null 2>&1 || true
    sudo usermod -aG render,video "$USER" || true
    if vainfo --display drm 2>/dev/null | grep -q 'VAEntrypointEnc'; then
        ok "Intel VA-API encoding available: Quick Sync outputs use the GPU"
        { vainfo --display drm 2>/dev/null | grep -E 'H264|HEVC' | grep -E 'Enc' | sed 's/^/      /' | head -6; } || true
    else
        warn "No VA-API encoder found. Copy outputs are unaffected; for Quick Sync re-encoding on Debian, enable the non-free component in /etc/apt/sources.list.d and run this again."
    fi
else
    ok "Not an Intel PC: copy outputs need no GPU (use H.264 software for any re-encode)"
fi

# ------------------------------------------------------------------ public viewing hub
step "Public viewing (SRT hub)"
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc pkg-config libsrt-openssl-dev >/dev/null 2>&1 \
  || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq gcc pkg-config libsrt-gnutls-dev >/dev/null 2>&1 || true
# The hub builds its own copy of SRT (a pinned release with security fixes
# that the distributions' public archives may not have yet): that needs these.
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cmake g++ libssl-dev >/dev/null 2>&1 \
  || warn "cmake, g++ or libssl-dev could not be installed: the hub will use the system SRT library"
if pkg-config --exists srt; then
    ok "SRT library $(pkg-config --modversion srt) and a C compiler: Lynx-Edge builds its hub, with its own SRT, when it starts"
else
    warn "The SRT library could not be installed: public viewing won't be available."
fi

# ------------------------------------------------------------------ files
step "Program files"
mkdir -p "$DIR"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
if [ -n "$SRC" ] && [ -f "$SRC/lynx_edge.py" ] && [ "$SRC" != "$DIR" ]; then
    for f in $FILES; do [ -f "$SRC/$f" ] && cp "$SRC/$f" "$DIR/"; done
    cp -r "$SRC/mibs" "$SRC/docs" "$DIR/" 2>/dev/null || true
    mkdir -p "$DIR/hub"; cp "$SRC/hub/lynx_srt_hub.c" "$DIR/hub/" 2>/dev/null || true
    ok "Copied from $SRC"
elif [ -n "$SRC" ] && [ "$SRC" = "$DIR" ]; then
    ok "Running in $DIR"
else
    for f in $FILES; do curl -fsSL -o "$DIR/$f" "$REPO/$f"; done
    mkdir -p "$DIR/mibs"; curl -fsSL -o "$DIR/mibs/LYNX-MIB.txt" "$REPO/mibs/LYNX-MIB.txt"
    mkdir -p "$DIR/hub"; curl -fsSL -o "$DIR/hub/lynx_srt_hub.c" "$REPO/hub/lynx_srt_hub.c"
    ok "Downloaded the latest Lynx-Edge from GitHub"
fi
chmod +x "$DIR/install.sh"
# The branch the page's Update follows from now on.
if [ -n "${LYNX_EDGE_BRANCH:-}" ] || [ ! -f "$DIR/BRANCH" ]; then
    echo "$BRANCH" > "$DIR/BRANCH"
fi
NEWCFG=""
if [ ! -f "$DIR/lynx_edge_config.json" ]; then
    cp "$DIR/lynx_edge_config.example.json" "$DIR/lynx_edge_config.json"
    ok "New config from the example (all outputs off)"
    NEWCFG=1
else
    ok "Kept your settings"
fi
# A second instance still on the first one's web port (a new config, or one
# left by an installer that stopped half way) gets its own ports.
if [ -n "$INSTANCE" ] && { [ -n "$NEWCFG" ] || [ "$(python3 -c "import json;print(json.load(open('$DIR/lynx_edge_config.json')).get('http_port',8081))")" = "8081" ]; }; then
    {
        # A second instance: its own web page, SRT input and internal ports;
        # SNMP and public viewing stay with the first one.
        # Other second instances already here (none is fine: with pipefail a
        # bare ls of an unmatched glob stopped the installer here, 6 Dec 2026).
        N=$({ find /etc/systemd/system -maxdepth 1 -name 'lynx-edge-*.service' ! -name "$SERVICE.service" 2>/dev/null || true; } | wc -l)
        GUIP="${LYNX_EDGE_GUI_PORT:-$((8082 + N))}"
        SRTP="${LYNX_EDGE_SRT_PORT:-$((9000 + N))}"
        BASE="$((10200 + 200 * N))"
        python3 - "$DIR/lynx_edge_config.json" "$GUIP" "$SRTP" "$BASE" "$INSTANCE" <<'PY'
import json, sys
p, gui, srt, base, name = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
c = json.load(open(p))
c["http_port"] = gui
c["internal_port_base"] = base
c["input"]["port"] = srt
c["input"]["name"] = f"Lynx-Edge-{name.upper()}"
c.setdefault("snmp", {})["enabled"] = False
c.setdefault("hub", {})["enabled"] = False
json.dump(c, open(p, "w"), indent=2)
PY
        ok "Second instance '$INSTANCE': web page on $GUIP, SRT input on $SRTP, internal ports from $BASE"
    }
fi
GUI_PORT=$(python3 -c "import json;print(json.load(open('$DIR/lynx_edge_config.json')).get('http_port',8081))")
SRT_PORT=$(python3 -c "import json;print(json.load(open('$DIR/lynx_edge_config.json'))['input'].get('port',9000))")
ok "Config: GUI port $GUI_PORT, SRT tap port $SRT_PORT"

# ------------------------------------------------------------------ UDP buffers
# Every copy and re-encode reads the stream from a local UDP port, asking for
# a 4 MB socket buffer; Linux quietly caps that at net.core.rmem_max (about
# 200 kB as shipped), and while a re-encode keeps the CPU busy the buffer
# overflows and packets are lost: glitches on the SRT copies (Honywood,
# 7 Dec 2026: UdpRcvbufErrors climbing once BATC moved onto the box).
sudo tee /etc/sysctl.d/90-lynx-edge.conf >/dev/null <<'SYSCTL'
# Lynx-Edge: room for 4 MB UDP socket buffers (TSDuck, ffmpeg, SRT)
net.core.rmem_max = 16777216
net.core.rmem_default = 4194304
net.core.wmem_max = 16777216
SYSCTL
sudo sysctl -q -p /etc/sysctl.d/90-lynx-edge.conf 2>/dev/null || true
# Check what took, not what sysctl said: in a container (LXC, Docker) these
# belong to the host and are refused, yet sysctl -p can still return 0.
RMEM=$(cat /proc/sys/net/core/rmem_max 2>/dev/null || echo 0)
if [ "$RMEM" -ge 16777216 ]; then
    ok "UDP buffers: up to 16 MB"
else
    warn "UDP buffers stay at $((RMEM / 1024)) kB: this looks like a container, where the host sets them. Fine for a hub taking receivers and serving viewers; a box that re-encodes needs the host's net.core.rmem_max raised to 16777216."
fi

# ------------------------------------------------------------------ service
step "Service"
G=""; for g in render video; do getent group "$g" >/dev/null && G="$G $g"; done
GROUPS_LINE=""; [ -n "$G" ] && GROUPS_LINE="SupplementaryGroups=${G# }"
sudo tee "/etc/systemd/system/$SERVICE.service" >/dev/null <<EOF
[Unit]
Description=Lynx-Edge${INSTANCE:+ ($INSTANCE)}: one SRT feed in, several independent streams out
Wants=network-online.target
After=network-online.target

[Service]
User=$USER
WorkingDirectory=$DIR
ExecStart=$PY $DIR/lynx_edge.py
Restart=always
RestartSec=3
# SNMP on UDP 161 without running as root
AmbientCapabilities=CAP_NET_BIND_SERVICE
$GROUPS_LINE
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable "$SERVICE" >/dev/null 2>&1
sudo systemctl restart "$SERVICE"
ok "$SERVICE service enabled and started"

# ------------------------------------------------------------------ firewall
step "Firewall"
# ufw lives in /usr/sbin, which a normal user's PATH on Debian leaves out.
UFW=$(command -v ufw || ls /usr/sbin/ufw /sbin/ufw 2>/dev/null | head -1 || true)
if [ -n "$UFW" ] && sudo "$UFW" status | grep -q 'Status: active'; then
    # The web page, the SRT input and SNMP from private networks only; only
    # public viewing faces the world. Rules you've added yourself are kept.
    for NET in 192.168.0.0/16 10.0.0.0/8 172.16.0.0/12; do
        sudo ufw allow from "$NET" to any port "$GUI_PORT" proto tcp >/dev/null
        sudo ufw allow from "$NET" to any port "$SRT_PORT" proto udp >/dev/null
        sudo ufw allow from "$NET" to any port 161 proto udp >/dev/null
    done
    HUB_ON=$(python3 -c "import json;h=json.load(open('$DIR/lynx_edge_config.json')).get('hub') or {};print(h.get('port',8890) if h.get('enabled') else '')")
    [ -n "$HUB_ON" ] && sudo ufw allow "$HUB_ON/udp" >/dev/null
    ok "ufw: TCP $GUI_PORT, UDP $SRT_PORT and 161 from private networks${HUB_ON:+; UDP $HUB_ON (public viewing) from anywhere}"
    ok "An SRT feed from a public address needs its own rule: sudo ufw allow from ADDRESS to any port $SRT_PORT proto udp"
else
    ok "No host firewall active (use your router's for anything facing the internet)"
fi

# ------------------------------------------------------------------ check
step "Checking"
for i in $(seq 1 15); do
    if V=$(curl -fsS "http://127.0.0.1:$GUI_PORT/api/status" 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["version"])' 2>/dev/null); then
        ok "Lynx-Edge v$V is running"
        break
    fi
    sleep 1
done
[ -z "${V:-}" ] && warn "Lynx-Edge did not answer: see  journalctl -u $SERVICE -n 50"

IP=$(hostname -I 2>/dev/null | awk '{print $1}')
echo
echo "Open http://$IP:$GUI_PORT to configure it."
echo "Point the Lynx-Tx SRT tap at $IP:$SRT_PORT (caller)."
if [ ${#WARN[@]} -gt 0 ]; then
    echo; echo "Warnings:"; for w in "${WARN[@]}"; do echo "  - $w"; done
fi
