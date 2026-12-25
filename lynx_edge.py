#!/usr/bin/env python3
"""
Lynx-Edge: receives the Lynx-Tx SRT tap and fans it out to independent outputs.

  Lynx-Tx tap --SRT--> ingest (TSDuck) --> udp :10000 --> fan-out (Python, untouched copies)
                --> udp :10001.. --> one process per output: TSDuck for SRT copies (bit for bit,
                    both programmes, EPG, NIT and time), ffmpeg for re-encodes (RTMP H.264 etc.)

Without TSDuck it falls back to ffmpeg for the ingest and copies, which repackage the stream
(one programme, no EPG): the footer says so.

Public viewing: the built-in SRT hub (hub/lynx_srt_hub.c, Linux) serves many viewers on one
port, packets untouched, and takes other repeaters' streams as publishers:
  srt://HOST:8890?streamid=read:gb3jt

Each output runs in its own ffmpeg process with automatic restart, so one failing
destination never disturbs the others. Web GUI and API on http_port (default 8081; VLC has 8080).
A read-only SNMP agent is built in (off by default): lynxEdge in mibs/LYNX-MIB.txt.
"""
import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import subprocess
import threading
import time
import io
import ipaddress
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import Body, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, Response

VERSION = "0.40.0"
BASE = Path(__file__).resolve().parent
CONFIG_PATH = BASE / "lynx_edge_config.json"
EXAMPLE_PATH = BASE / "lynx_edge_config.example.json"
FANOUT_BASE_PORT = 10001
METER_PORT = 10000              # ingest also feeds this port so Lynx-Edge can measure the input rate
NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
# The branch this copy follows for Update: written by install.sh (and by each
# Update) as BRANCH beside this file. Without one, the branch this code was
# released on, so a box installed from a test branch before BRANCH existed
# isn't told the main line is "newest" (BATC hub, 22 Dec 2026). Set
# RELEASE_BRANCH to "main" when this is merged there.
RELEASE_BRANCH = "remote-rx-hub"
BRANCH_FILE = Path(__file__).resolve().parent / "BRANCH"


def update_branch() -> str:
    try:
        b = BRANCH_FILE.read_text().strip()
        if re.match(r"^[A-Za-z0-9._-]{1,100}$", b):
            return b
    except OSError:
        pass
    return RELEASE_BRANCH


def _raw(name: str) -> str:
    return f"https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/{update_branch()}/{name}"


UPDATE_FILES = ["lynx_edge.py", "index.html", "lynx_edge_config.example.json",
                "README.md", "install.ps1", "install.sh", "start_lynx_edge.bat",
                "hub/lynx_srt_hub.c"]
HUB_UDP_PORT = FANOUT_BASE_PORT + 99    # the fan-out feeds the hub's local stream here
HUB_DIR = BASE / "hub"
HUB_SRC = HUB_DIR / "lynx_srt_hub.c"
HUB_BIN = HUB_DIR / "lynx-srt-hub"
HUB_CONF = HUB_DIR / "hub.conf"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

lock = threading.RLock()
cfg: dict = {}
STARTED = time.time()


# ---------------------------------------------------------------- config

def load_config() -> dict:
    path = CONFIG_PATH if CONFIG_PATH.exists() else EXAMPLE_PATH
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    validate(data)
    if wifi_secrets_off_disk(data) or not CONFIG_PATH.exists() or os.stat(CONFIG_PATH).st_mode & 0o077:
        save_config(data)               # the last: one from before 0.39.0, which others on this machine could read
    return data


def save_config(data: dict) -> None:
    # For this user only: it holds every key, passphrase and Enigma code.
    tmp = CONFIG_PATH.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)         # an old one would keep its own permissions
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, CONFIG_PATH)


# ---------------------------------------------------------------- Wi-Fi passwords
# Wi-Fi passwords live only on the receiver (Justin, 22 Dec 2026: "Wi-Fi
# passwords must only be stored on the box, never the portal"). One typed on
# the page is held here in memory until the receiver confirms the settings
# that carried it, then dropped; it is never written to disk, never sent back
# to the page, and a network sent without one keeps the password the receiver
# already has. A password lost before delivery (this box restarted) is shown
# as "not delivered: type it again".
WIFI_PSK_TTL = 3600
_psk_mem = {}            # (receiver, ssid) -> {"psk", "v", "until"}


def check_join_code(old: dict, new: dict) -> None:
    """A changed Enigma code must be a real one. Checked on Save only, so an
    old code in a saved config can't stop the hub starting."""
    jc = str(new.get("join_code", "") or "").strip()
    if jc and jc != str(old.get("join_code", "") or "").strip() and not read_join_code(jc):
        raise ValueError("Enigma code: press New code to make one (it carries this hub's address)")
    pip = str(new.get("public_ip", "") or "").strip()
    if pip and not_public(pip):
        raise ValueError(f"Public address for Enigma codes: {pip} is {not_public(pip)}; give this hub's public IPv4 address")
    new["public_ip"] = pip
    had = {norm_join_code(e.get("code")) for e in old.get("member_codes") or []}
    seen = set()
    for e in new.get("member_codes") or []:
        call, code = str(e.get("call", "") or "").strip().upper(), norm_join_code(e.get("code"))
        if not CALL_RE.match(call):
            raise ValueError(f"Enigma codes: '{call}' isn't a callsign")
        if code not in had and not read_join_code(code):
            raise ValueError(f"Enigma code for {call}: press Issue code to make one")
        if code not in had and not_public(read_join_code(code)[0]):
            raise ValueError(f"Enigma code for {call} points at a private address: issue it again")
        if code in seen:
            raise ValueError(f"Enigma codes: {call}'s code is listed twice")
        seen.add(code)
        e["call"] = call
    # Admin codes sign in to Lynx Control (control/gate.py) with an admin's
    # powers, and do nothing else: member_codes() leaves them out, so no
    # receiver can join with one, and a member's code gives no powers.
    had = {norm_join_code(e.get("code")) for e in old.get("admin_codes") or []}
    for e in new.get("admin_codes") or []:
        call, code = str(e.get("call", "") or "").strip().upper(), norm_join_code(e.get("code"))
        if not CALL_RE.match(call):
            raise ValueError(f"Admin codes: '{call}' isn't a callsign")
        if code in seen or (code not in had and not read_join_code(code)):
            raise ValueError(f"Admin code for {call}: press Issue admin code to make one")
        seen.add(code)
        e["call"] = call


def check_fresh(old: dict, new: dict) -> None:
    """A dashboard opened before an admin approved a receiver, or issued or
    cancelled a code, on Lynx Control doesn't have it, and saving would undo
    it: the new receiver would be deleted. codes_v counts those changes."""
    if int(new.get("codes_v", 0) or 0) < int(old.get("codes_v", 0) or 0):
        raise ValueError("Not saved: a receiver or an Enigma code was changed from Lynx Control since this page was opened. "
                         "Reload the page, then make your change again")


def set_member_code(do: str, call: str, by: str) -> str:
    """Issue a member's Enigma code, in place of any they have, or cancel it,
    for an admin on Lynx Control. The new code, or ""."""
    call = str(call or "").strip().upper()
    if not CALL_RE.match(call):
        raise ValueError("That isn’t a callsign, such as G4XYZ.")
    h, code = cfg.get("hub") or {}, ""
    if do == "issue":
        try:
            code = api_new_join_code({"host": h.get("public_host"), "ip": h.get("public_ip"), "port": h.get("control_port")})["code"]
        except HTTPException as e:
            raise ValueError(str(e.detail)) from None
    elif do != "cancel":
        raise ValueError("Issue or cancel?")
    with lock:
        h = cfg.setdefault("hub", {})
        had = h.get("member_codes") or []
        rest = [e for e in had if str(e.get("call", "")).upper() != call]
        if not code and len(rest) == len(had):
            raise LookupError(f"{call} has no code.")
        v, e = int(h.get("codes_v", 0) or 0) + 1, {"call": call, "code": code, "at": int(time.time())} if code else None
        was = (had, h.get("codes_v", 0))
        h["member_codes"], h["codes_v"] = rest + ([e] if e else []), v
        try:
            save_config(cfg)
        except OSError:
            h["member_codes"], h["codes_v"] = was
            raise ValueError("The hub couldn’t save that.") from None
    hub.add_log(f"{by} {'issued ' + call + ' a new' if code else 'cancelled ' + call + chr(8217) + 's'} Enigma code")
    return code


_correcting = set()     # hub keys (or names) whose owner and name Correct callsign is changing


def keep_owners(old: dict, new: dict) -> None:
    """A receiver's owner can't be changed on the page: only set once, where
    none was set (one approved before owners were kept)."""
    before = {r.get("name"): r.get("owner") for r in old.get("receivers", [])}
    by_key = {r.get("hub_key"): r.get("owner") for r in old.get("receivers", []) if r.get("hub_key")}
    # A member's receiver keeps the name the hub gave it (rx-CALL, rx-CALL-2...):
    # only its town and locator are the member's to change.
    named = {r["hub_key"]: r["name"] for r in old.get("receivers", []) if r.get("hub_key") and r.get("owner")}
    for rx in new.get("receivers", []):
        if (rx.get("hub_key") or rx.get("name")) in _correcting:
            continue                    # Correct callsign: the admin is putting owner and name right
        if rx.get("hub_key") in named and rx.get("name") != named[rx["hub_key"]]:
            raise ValueError(f"{named[rx['hub_key']]}: a member's receiver keeps the name the hub gave it")
        # Checked on saving, not on loading: a config from before must still start.
        m = rx.get("manage") or {}
        loc = str(m.get("locator", "") or "").strip().upper()
        if loc and not LOC_RE.match(loc):
            raise ValueError(f"Remote receiver {rx.get('name')}: locator must be 6 characters, such as IO91XK")
        if loc:
            m["locator"] = loc
        was = before.get(rx.get("name")) or by_key.get(rx.get("hub_key"))   # renamed: same receiver
        o = str(rx.get("owner", "") or "").strip().upper()
        if was:
            rx["owner"] = was
        elif o:
            if not re.match(r"^[A-Z0-9]{1,4}[0-9][A-Z0-9/]{0,8}$", o):
                raise ValueError(f"Remote receiver {rx.get('name')}: owner must be a callsign, such as G8YTZ")
            rx["owner"] = o
        else:
            rx.pop("owner", None)


def wifi_secrets_off_disk(data: dict) -> bool:
    """At start: passwords an older version saved go to memory, to be
    dropped once the receiver is known to have them; any still marked as
    on their way are lost (memory doesn't survive a restart). True if the
    config changed and must be saved."""
    changed = False
    for rx in (data.get("hub") or {}).get("receivers", []):
        m = rx.get("manage") or {}
        for w in m.get("wifi") or []:
            psk = w.pop("psk", None)
            if psk:
                changed = True
                _psk_mem[(rx.get("name"), w.get("ssid"))] = {"psk": psk, "v": int(m.get("v", 0) or 0),
                                                            "until": time.time() + WIFI_PSK_TTL, "legacy": True}
                w["psk_state"] = "sending"
            elif psk == "" and "open" not in w and w.get("psk_state") is None:
                w["open"] = True
                changed = True
            elif w.get("psk_state") == "sending" and (rx.get("name"), w.get("ssid")) not in _psk_mem:
                w["psk_state"] = "lost"
                changed = True
    return changed


def wifi_secrets_in(old: dict, new: dict) -> list:
    """A saved config from the page: take any password typed into memory and
    out of the config. Returns [(receiver, ssid, psk)] to file once the new
    settings version is known."""
    typed = []
    before = {(r.get("name"), w.get("ssid")): w for r in old.get("receivers", [])
              for w in ((r.get("manage") or {}).get("wifi") or [])}
    for rx in new.get("receivers", []):
        for w in ((rx.get("manage") or {}).get("wifi") or []):
            psk = str(w.pop("psk", "") or "")
            prev = before.get((rx.get("name"), w.get("ssid")))
            w.pop("psk_state", None)
            w.pop("psk_at", None)
            if psk:
                typed.append((rx.get("name"), w["ssid"], psk))
                w["psk_state"], w["psk_at"] = "sending", int(time.time())
                w.pop("open", None)
            elif prev is not None:
                for k in ("psk_state", "psk_at", "open"):
                    if k in prev:
                        w[k] = prev[k]
                    else:
                        w.pop(k, None)
            elif w.get("open") is not False:
                w["open"] = True                    # a new network with no password: an open one
    return typed


def wifi_delivered(rx: dict, have) -> bool:
    """The receiver has the settings that carried a password, or (one saved
    by an older version) already lists the network: drop it. Also drops
    ones kept too long. True if the config needs saving."""
    changed = False
    m = rx.get("manage") or {}
    for w in m.get("wifi") or []:
        k = (rx.get("name"), w.get("ssid"))
        e = _psk_mem.get(k)
        if not e:
            continue
        if have is not None and have >= e["v"] and (not e.get("legacy") or have > 0):
            _psk_mem.pop(k)
            w["psk_state"] = "delivered"
            changed = True
        elif time.time() > e["until"]:
            _psk_mem.pop(k)
            w["psk_state"] = "lost"
            changed = True
    return changed


def _check_passphrase(p: str, where: str) -> None:
    if p and not (10 <= len(p) <= 79):
        raise ValueError(f"{where}: SRT passphrase must be 10 to 79 characters")


def validate(data: dict) -> None:
    inp = data.get("input")
    if not isinstance(inp, dict):
        raise ValueError("input section missing")
    if inp.get("mode") not in ("listener", "caller"):
        raise ValueError("input.mode must be listener or caller")
    int(inp.get("port", 0))
    _check_passphrase(inp.get("passphrase", ""), "Input")
    ids = set()
    for o in data.get("outputs", []):
        oid = o.get("id", "")
        if not ID_RE.match(oid):
            raise ValueError(f"Output id '{oid}' must be lower case letters, digits, - or _")
        if oid in ids or oid == "ingest":
            raise ValueError(f"Output id '{oid}' is used twice or reserved")
        ids.add(oid)
        if o.get("type") == "rtmp":
            if not str(o.get("url", "")).startswith(("rtmp://", "rtmps://")):
                raise ValueError(f"{o.get('name', oid)}: RTMP URL must start with rtmp://")
            if o.get("video") not in ("h264_qsv", "libx264", "copy"):
                raise ValueError(f"{o.get('name', oid)}: video must be h264_qsv, libx264 or copy")
            if str(o.get("scale", "source")) not in ("source", "2160", "1080", "720"):
                raise ValueError(f"{o.get('name', oid)}: resolution must be source, 2160, 1080 or 720")
        elif o.get("type") == "srt":
            if o.get("mode", "caller") not in ("caller", "listener"):
                raise ValueError(f"{o.get('name', oid)}: mode must be caller or listener")
            if o.get("mode", "caller") == "caller" and o.get("enabled") and not o.get("host"):
                raise ValueError(f"{o.get('name', oid)}: SRT host is empty")
            int(o.get("port", 0))
            _check_passphrase(o.get("passphrase", ""), o.get("name", oid))
            if o.get("video", "copy") not in ("copy", "h264_qsv", "hevc_qsv", "libx264"):
                raise ValueError(f"{o.get('name', oid)}: video must be copy, h264_qsv, hevc_qsv or libx264")
            if str(o.get("scale", "source")) not in ("source", "2160", "1080", "720"):
                raise ValueError(f"{o.get('name', oid)}: resolution must be source, 2160, 1080 or 720")
        else:
            raise ValueError(f"{o.get('name', oid)}: type must be rtmp or srt")
        if not 0 <= int(o.get("programme", 0) or 0) <= 65535:
            raise ValueError(f"{o.get('name', oid)}: programme must be 0 (automatic) to 65535")
    validate_hub(data.get("hub") or {})
    sn = data.get("snmp") or {}
    if sn:
        if not 1 <= int(sn.get("port", 161)) <= 65535:
            raise ValueError("SNMP port must be 1 to 65535")
        com = str(sn.get("community", "public"))
        if not com or not com.isascii() or len(com) > 64:
            raise ValueError("SNMP community must be 1 to 64 plain characters")
    check_listen_ports(data)


def validate_hub(h: dict) -> None:
    if not h:
        return
    if not 1 <= int(h.get("port", 8890)) <= 65535:
        raise ValueError("Public viewing: port must be 1 to 65535")
    if not 20 <= int(h.get("latency_ms", 500)) <= 8000:
        raise ValueError("Public viewing: latency must be 20 to 8000 ms")
    if int(h.get("max_viewers", 0) or 0) < 0:
        raise ValueError("Public viewing: viewer limit can't be negative")
    names = []
    local = str(h.get("local_stream", "") or "")
    if local:
        names.append(local)
    for st in h.get("streams", []):
        names.append(str(st.get("name", "")))
        if int(st.get("max", 0) or 0) < 0:
            raise ValueError(f"Public viewing: viewer limit for {st.get('name')} can't be negative")
    for a in h.get("alt_hosts") or []:
        if not HOST_RE.match(str(a)):
            raise ValueError(f"Remote receivers: '{a}' is not a host name or address")
    rx_ports = {}
    rxp = int(h.get("rx_port", 0) or 0)
    if rxp:
        if not 1 <= rxp <= 65535:
            raise ValueError("Remote receivers: the receivers' port must be 1 to 65535")
        if rxp == int(h.get("port", 8890)):
            raise ValueError("Remote receivers: the receivers' port can't be the viewing port")
        rx_ports[rxp] = "the receivers' port"
    ctl = int(h.get("control_port", 0) or 0)
    if ctl:
        if not 1 <= ctl <= 65535:
            raise ValueError("Remote receivers: control port must be 1 to 65535")
        if ctl == int(h.get("port", 8890)):
            raise ValueError("Remote receivers: the control port can't be the viewing port")
        if ctl in rx_ports:
            raise ValueError("Remote receivers: the control port can't be the receivers' port")
        rx_ports[ctl] = "the control port"
    for rx in h.get("receivers", []):
        n = str(rx.get("name", ""))
        names.append(n)
        port = rx_own_port(h, rx)
        if not port and not rxp:
            raise ValueError(f"Remote receiver {n}: set the receivers' port")
        if port:
            if not 1 <= port <= 65535:
                raise ValueError(f"Remote receiver {n}: port must be 1 to 65535")
            if port == int(h.get("port", 8890)):
                raise ValueError(f"Remote receiver {n}: port {port} is the shared viewing port")
            if port in rx_ports:
                raise ValueError(f"Remote receiver {n}: port {port} is already {rx_ports[port]}"
                                 + ("" if rx_ports[port].startswith("the ") else "'s"))
            rx_ports[port] = n
        hk = str(rx.get("hub_key", "") or "")
        if hk and (len(hk) < 16 or len(hk) > 128 or not hk.isascii() or any(c.isspace() for c in hk)):
            raise ValueError(f"Remote receiver {n}: hub key must be 16 to 128 plain characters, no spaces")
        m = rx.get("manage") or {}
        if hk and m.get("freq_khz"):
            if not (0 < int(m.get("freq_khz") or 0) < 100_000_000 and 0 < int(m.get("sr") or 0) < 100_000):
                raise ValueError(f"Remote receiver {n}: frequency and symbol rate (or bandwidth) must both be set")
            wifi = m.get("wifi")
            if wifi is not None:
                if not isinstance(wifi, list) or len(wifi) > 8:
                    raise ValueError(f"Remote receiver {n}: at most 8 Wi-Fi networks")
                for w in wifi:
                    ssid, psk = str(w.get("ssid", "")), str(w.get("psk", "") or "")
                    if not 1 <= len(ssid.encode()) <= 32:
                        raise ValueError(f"Remote receiver {n}: a Wi-Fi network name must be 1 to 32 characters")
                    if psk and not (8 <= len(psk) <= 63 and psk.isascii()):
                        raise ValueError(f"Remote receiver {n}: Wi-Fi password for {ssid} must be 8 to 63 characters")
            lat = m.get("srt_latency")
            if lat not in (None, "") and not 20 <= int(lat) <= 8000:
                raise ValueError(f"Remote receiver {n}: SRT latency must be 20 to 8000 ms, or blank")
        pw = str(rx.get("passphrase", ""))
        if not 10 <= len(pw) <= 79 or not pw.isascii() or any(c.isspace() for c in pw):
            raise ValueError(f"Remote receiver {n}: passphrase must be 10 to 79 plain characters, no spaces")
        if int(rx.get("max", 0) or 0) < 0:
            raise ValueError(f"Remote receiver {n}: viewer limit can't be negative")
    for n in names:
        if not ID_RE.match(n):
            raise ValueError(f"Public viewing: stream name '{n}' must be lower case letters, digits, - or _")
    if len(names) != len(set(names)):
        raise ValueError("Public viewing: a stream name is used twice")
    for net in h.get("publish_allow", []):
        try:
            ipaddress.IPv4Network(str(net), strict=False)
        except ValueError:
            raise ValueError(f"Public viewing: '{net}' is not a network such as 192.168.0.0/16")


def rx_own_port(h: dict, rx: dict) -> int:
    """A receiver's own port, or 0 when it calls the receivers' shared port
    (an older config gave each its own; the one equal to the shared port is
    simply on it)."""
    p = int(rx.get("port", 0) or 0)
    return 0 if p == int(h.get("rx_port", 0) or 0) else p


def check_listen_ports(data: dict) -> None:
    used = {int(data["input"].get("port", 0)): data["input"].get("name") or "the input"}
    for o in data.get("outputs", []):
        if o.get("type") == "srt" and o.get("mode") == "listener" and o.get("enabled"):
            port = int(o.get("port", 0))
            if port in used:
                raise ValueError(f"{o.get('name')}: port {port} is already used by {used[port]}")
            if METER_PORT <= port < FANOUT_BASE_PORT + 100:
                raise ValueError(f"{o.get('name')}: ports {METER_PORT}-{FANOUT_BASE_PORT + 99} are used internally")
            used[port] = o.get("name")
    h = data.get("hub") or {}
    if h.get("enabled"):
        port = int(h.get("port", 8890))
        if port in used:
            raise ValueError(f"Public viewing: port {port} is already used by {used[port]}")
        if METER_PORT <= port < FANOUT_BASE_PORT + 100:
            raise ValueError(f"Public viewing: ports {METER_PORT}-{FANOUT_BASE_PORT + 99} are used internally")
        used[port] = "Public viewing"
        for rx in h.get("receivers", []):
            rp = rx_own_port(h, rx)
            if not rp:
                continue
            if rp in used:
                raise ValueError(f"Remote receiver {rx.get('name')}: port {rp} is already used by {used[rp]}")
            if METER_PORT <= rp < FANOUT_BASE_PORT + 100:
                raise ValueError(f"Remote receiver {rx.get('name')}: ports {METER_PORT}-{FANOUT_BASE_PORT + 99} are used internally")
            used[rp] = f"remote receiver {rx.get('name')}"


def ffmpeg_bin() -> str:
    return cfg.get("ffmpeg") or shutil.which("ffmpeg") or "ffmpeg"


TSP_WINDOWS = r"C:\Program Files\TSDuck\bin\tsp.exe"


def tsp_bin():
    """TSDuck's tsp, or None. Without it the copy path falls back to ffmpeg,
    which repackages the stream (one programme, no EPG)."""
    p = cfg.get("tsp") if cfg.get("tsp") and os.path.exists(cfg["tsp"]) else shutil.which("tsp")
    if not p and os.name == "nt" and os.path.exists(TSP_WINDOWS):
        p = TSP_WINDOWS
    return p or None


TSP_RATE = ["-P", "bitrate_monitor", "--periodic-bitrate", "1", "--time-interval", "1", "--min", "0"]


def tsp_srt_args(mode, host, port, latency_ms, passphrase="", streamid="",
                 multiple=True) -> list:
    """multiple: a listener takes caller after caller in one tsp. Right for an
    output that viewers dial into; not for the ingest. There, a session that
    ended stayed counted for up to 40 s, so the sender's redials were refused
    ("too many client connections already established") and GB3OO's feed to
    Honywood clocked up 98 restarts (9 Dec 2026). Without it, the ingest's tsp
    ends with the session and the supervisor brings back a clean listener in 1 s."""
    if mode == "listener":
        a = ["--listener", f"{host}:{int(port)}" if host and host != "0.0.0.0" else str(int(port))]
        if multiple:
            a.append("--multiple")
    else:
        a = ["--caller", f"{host}:{int(port)}"]
    a += ["--latency", str(int(latency_ms))]
    if passphrase:
        a += ["--passphrase", passphrase]
    if streamid:
        a += ["--streamid", streamid]
    return a


def fan_port(oid: str) -> int:
    ids = [o["id"] for o in cfg["outputs"]]
    return FANOUT_BASE_PORT + ids.index(oid)


def find_output(oid: str) -> dict:
    for o in cfg["outputs"]:
        if o["id"] == oid:
            return o
    raise KeyError(oid)


# ---------------------------------------------------------------- commands

def srt_url(host, port, mode, latency_ms, passphrase="", streamid="") -> str:
    q = [f"mode={mode}", f"latency={int(latency_ms) * 1000}", "pkt_size=1316"]
    if passphrase:
        q.append(f"passphrase={urllib.parse.quote(passphrase, safe='')}")
    if streamid:
        q.append(f"streamid={urllib.parse.quote(streamid, safe='')}")
    return f"srt://{host}:{int(port)}?{'&'.join(q)}"


def base_cmd() -> list:
    return [ffmpeg_bin(), "-hide_banner", "-nostdin", "-loglevel", "info", "-stats"]


def ingest_cmd() -> list:
    """The SRT tap to udp://127.0.0.1:METER_PORT, untouched (TSDuck) or
    repackaged (ffmpeg, when TSDuck is missing). The fan-out copies it on."""
    i = cfg["input"]
    tsp = tsp_bin()
    if tsp:
        host = i.get("host") or ("0.0.0.0" if i["mode"] == "listener" else "")
        return ([tsp, "-I", "srt"] + tsp_srt_args(i["mode"], host, i["port"], i.get("latency_ms", 200),
                                                   i.get("passphrase", ""), i.get("streamid", ""),
                                                   multiple=False)
                + TSP_RATE + ["-O", "ip", f"127.0.0.1:{METER_PORT}"])
    host = i.get("host") or ("0.0.0.0" if i["mode"] == "listener" else "")
    url = srt_url(host, i["port"], i["mode"], i.get("latency_ms", 200),
                  i.get("passphrase", ""), i.get("streamid", ""))
    return base_cmd() + ["-i", url, "-map", "0:v?", "-map", "0:a?", "-c", "copy",
                         "-f", "mpegts", f"udp://127.0.0.1:{METER_PORT}?pkt_size=1316"]


QSV_SIZES = {"2160": (3840, 2160), "1080": (1920, 1080), "720": (1280, 720)}


def intel_route() -> str:
    """How the "Quick Sync" choices reach the Intel GPU: ffmpeg's QSV on
    Windows, VA-API on Linux (the same hardware, through the iHD or i965
    driver). The config keeps the names h264_qsv and hevc_qsv either way."""
    return "qsv" if os.name == "nt" else "vaapi"


def vaapi_device() -> str:
    return cfg.get("vaapi_device") or "/dev/dri/renderD128"


def video_args(o: dict, v: str) -> list:
    if v == "copy":
        return ["-c:v", "copy"]
    args = []
    scale = str(o.get("scale", "source"))
    if scale in QSV_SIZES:
        w, h = QSV_SIZES[scale]
        if v.endswith("_qsv") and intel_route() == "vaapi":
            args += ["-vf", f"scale_vaapi=w={w}:h={h}"]
        elif v.endswith("_qsv"):
            args += ["-vf", f"vpp_qsv=w={w}:h={h}"]
        else:
            args += ["-vf", f"scale=-2:'min({h},ih)'"]
    br = int(o.get("video_bitrate_k", 4000))
    enc = v.replace("_qsv", "_vaapi") if v.endswith("_qsv") and intel_route() == "vaapi" else v
    # Constant bit rate with a one-second buffer unless a higher peak is set:
    # the rate set is the rate sent, second by second. VBR on VA-API with a
    # two-second buffer peaked at 7 Mb/s for 4000 k set (Honywood to BATC,
    # 8 Dec 2026), and BATC pays for every bit it sends on to each viewer.
    # With a peak (BATC were happy with the ATEM's 2 Mb/s VBR): the average
    # is the rate set, and no second goes above the peak.
    peak = int(o.get("video_peak_k", 0) or 0)
    vbr = peak > br
    top = peak if vbr else br
    args += ["-c:v", enc, "-b:v", f"{br}k", "-maxrate", f"{top}k",
             "-bufsize", f"{top}k", "-g", str(int(o.get("gop", 50)))]
    if v == "libx264":
        args += ["-preset", "veryfast", "-tune", "zerolatency", "-pix_fmt", "yuv420p"]
    elif enc.endswith("_vaapi"):
        args += ["-rc_mode", "VBR" if vbr else "CBR"]
    else:
        args += ["-preset", o.get("qsv_preset", "slower")]
    return args


def effective_video(o: dict) -> str:
    """SRT re-encoding H.265 to H.265 at the source size only loses quality: copy instead."""
    v = o.get("video", "h264_qsv" if o["type"] == "rtmp" else "copy")
    if (o["type"] == "srt" and v == "hevc_qsv"
            and str(o.get("scale", "source")) == "source"):
        return "copy"
    return v


def tsp_copy(o: dict) -> bool:
    """An SRT output sent bit for bit by TSDuck."""
    return o["type"] == "srt" and effective_video(o) == "copy" and tsp_bin() is not None


def chosen_programme(o: dict):
    """The programme number a re-encoding output takes: the one chosen in
    Config if the stream carries it, else the first (lowest) in the PAT.
    None before the stream's tables have been read."""
    progs = meter.programs if meter else {}
    want = int(o.get("programme", 0) or 0)
    if want and want in progs:
        return want
    if want and progs and o["id"] in outputs:
        outputs[o["id"]].add_log(f"programme {want} is not in the stream: taking programme {min(progs)}")
    return min(progs) if progs else None


def output_cmd(oid: str) -> list:
    o = find_output(oid)
    if tsp_copy(o):
        listen = o.get("mode", "caller") == "listener"
        # A programme chosen: that one alone, with its PAT, PMT, SDT, guide
        # (EIT now/next and schedule) and the time, so a simple player or an
        # Enigma2 box gets the right picture and sound (Justin, 6 Dec 2026:
        # gb3jt-1 and gb3jt-2 on the public viewing hub). 0: every programme.
        prog = int(o.get("programme", 0) or 0)
        zap = ["-P", "zap", str(prog), "--eit", "--ignore-absent"] if prog else []
        return ([tsp_bin(), "-I", "ip", str(fan_port(oid)), "--local-address", "127.0.0.1",
                 "--buffer-size", "4000000"] + zap + TSP_RATE + ["-O", "srt"]
                + tsp_srt_args("listener" if listen else "caller", "" if listen else o["host"],
                               o["port"], o.get("latency_ms", 500),
                               o.get("passphrase", ""), o.get("streamid", "")))
    # timeout (µs): exit when the ingest goes quiet, so a fresh stream is probed cleanly
    src = (f"udp://127.0.0.1:{fan_port(oid)}?fifo_size=1000000"
           f"&overrun_nonfatal=1&timeout=10000000&buffer_size=4194304")
    cmd = base_cmd()
    v = effective_video(o)
    if v in ("h264_qsv", "hevc_qsv"):
        # whole path on the GPU: QSV decode, vpp_qsv scale, QSV encode
        # (the recipe proven on the GB3JT N95's old batc-stream.bat)
        if intel_route() == "vaapi":
            cmd += ["-hwaccel", "vaapi", "-hwaccel_output_format", "vaapi",
                    "-vaapi_device", vaapi_device()]
        else:
            cmd += ["-hwaccel", "qsv", "-hwaccel_output_format", "qsv"]
    cmd += ["-i", src]
    if v == "copy" and o["type"] == "srt":
        cmd += ["-map", "0:v?", "-map", "0:a?", "-c", "copy"]   # as transmitted
    else:
        # The FIRST programme's picture and sound. With two programmes, "0:v:0"
        # is whichever video ffmpeg happens to list first, and that can be
        # programme 2 (Lynx-Tx's carousel of stills): BATC then got the
        # stills' picture size and almost nothing else, and showed nothing.
        prog = chosen_programme(o)
        if prog:
            cmd += ["-map", f"0:p:{prog}:v:0", "-map", f"0:p:{prog}:a:0?"]
        else:
            cmd += ["-map", "0:v:0", "-map", "0:a:0?"]
        cmd += video_args(o, v)
        if o["type"] == "rtmp":
            cmd += ["-c:a", "aac", "-b:a", f"{int(o.get('audio_bitrate_k', 128))}k",
                    "-ac", "2", "-ar", "48000"]
        else:
            cmd += ["-c:a", "copy"]
    if o.get("extra_args"):
        cmd += shlex.split(o["extra_args"], posix=True)
    if o["type"] == "rtmp":
        cmd += ["-f", "flv", o["url"]]
    else:
        listen = o.get("mode", "caller") == "listener"
        cmd += ["-f", "mpegts", srt_url("0.0.0.0" if listen else o["host"], o["port"],
                                        "listener" if listen else "caller",
                                        o.get("latency_ms", 500),
                                        o.get("passphrase", ""), o.get("streamid", ""))]
    return cmd


STREAM_RE = re.compile(r"Stream #\d+:\d+.*?: (Video|Audio): (.*)")
TSP_RATE_RE = re.compile(r"TS bitrate:\s*([\d,]+)\s*bits/s")


def parse_stream(kind: str, rest: str) -> dict:
    codec = rest.split()[0].rstrip(",")
    if kind == "Video":
        res = re.search(r"\b(\d{2,5})x(\d{2,5})\b", rest)
        fps = re.search(r"([\d.]+) fps", rest)
        return {"codec": codec,
                "width": int(res.group(1)) if res else None,
                "height": int(res.group(2)) if res else None,
                "fps": fps.group(1) if fps else None}
    aud = re.search(r"(\d+) Hz, ([^,]+)", rest)
    return {"codec": codec,
            "rate": int(aud.group(1)) if aud else None,
            "layout": aud.group(2).strip() if aud else None}


def media_signature(m: dict) -> tuple:
    v, a = m.get("video", {}), m.get("audio", {})
    return (v.get("codec"), v.get("width"), v.get("height"), v.get("fps"),
            a.get("codec"), a.get("layout"))


def redact(text: str) -> str:
    text = re.sub(r"(passphrase=)[^&\s\"']+", r"\1***", text)
    text = re.sub(r"(--passphrase\s+)(?:'[^']*'|\"[^\"]*\"|\S+)", r"\1***", text)
    return re.sub(r"(rtmps?://[^\s/]+/[^\s/]+/)[^\s\"']+", r"\1***", text)


# ---------------------------------------------------------------- supervisor

class Supervised:
    def __init__(self, key: str, name: str, cmd_fn):
        self.key, self.name, self.cmd_fn = key, name, cmd_fn
        self.proc = None
        self.want = False
        self.manual = False
        self.started = None
        self.restarts = 0
        self.last_exit = None
        self.stats = {}
        self.media = {"in": {}, "out": {}}
        self._section = None
        self.log = deque(maxlen=300)
        self.thread = None
        self.on_media = None        # callback(signature) when stream summary is complete
        self.media_sig = None
        self.stdin_pipe = False     # True: keep a pipe to the process for commands
        self.on_line = None         # callback(line) -> True if it consumed the line

    def add_log(self, line: str) -> None:
        self.log.append(time.strftime("%H:%M:%S ") + redact(line))

    def start(self) -> None:
        self.want = True
        if self.thread and self.thread.is_alive():
            return
        self.thread = threading.Thread(target=self._loop, name=self.key, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.want = False
        self._kill()
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(8)

    def restart(self) -> None:
        if not self.want:
            self.start()
            return
        self.manual = True
        self._kill()

    def _kill(self) -> None:
        p = self.proc
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()

    def _loop(self) -> None:
        backoff = 1
        while self.want:
            try:
                with lock:
                    cmd = self.cmd_fn()
            except Exception as e:  # config vanished under us
                self.add_log(f"cannot build command: {e}")
                break
            self.add_log("$ " + " ".join(shlex.quote(c) for c in cmd))
            try:
                self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE if self.stdin_pipe
                                             else subprocess.DEVNULL,
                                             stdout=subprocess.DEVNULL,
                                             stderr=subprocess.PIPE,
                                             creationflags=NO_WINDOW)
            except OSError as e:
                self.add_log(f"cannot start ffmpeg ({cmd[0]}): {e}. "
                             "Set the full ffmpeg path in Config, e.g. C:\\ffmpeg\\bin\\ffmpeg.exe")
                self.manual = False
                self.restarts += 1
                self._sleep(10)
                continue
            self.started = time.time()
            self.media, self._section = {"in": {}, "out": {}}, None
            self._read(self.proc.stderr)
            rc = self.proc.wait()
            ran = time.time() - self.started
            self.started, self.stats, self.last_exit = None, {}, rc
            self.media = {"in": {}, "out": {}}
            if not self.want:
                self.add_log("stopped")
                break
            if self.manual:
                self.manual, backoff = False, 0
                self.add_log("restarting")
            else:
                self.restarts += 1
                # A link that ran for a few seconds goes straight back: every
                # second waiting is a second of dead picture downstream. Only
                # one that fails at once backs off, to 10 s at most.
                backoff = 1 if ran > 5 else min(max(backoff, 1) * 2, 10)
                # A server refusing the connection outright (BATC's RTMP,
                # 13 Dec 2026: 450 tries a few seconds apart) is not
                # helped by asking again at once, and hammering it can get
                # the address blocked: back off to two minutes.
                # "Already publishing": the server still holds a session on
                # that stream key (a stale one, or another sender using it,
                # GB3JT on BATC, 14 Dec 2026). Asking every second won't free
                # it either.
                if ran <= 5 and any(("Connection refused" in x or "Already publishing" in x)
                                    for x in list(self.log)[-8:]):
                    backoff = min(max(backoff, 15) * 2, 120)
                self.add_log(f"exited (code {rc}), retry in {backoff} s")
            self._sleep(backoff)

    def _sleep(self, seconds: float) -> None:
        end = time.time() + seconds
        while self.want and time.time() < end and not self.manual:
            time.sleep(0.1)

    def _read(self, stream) -> None:
        buf = b""
        while True:
            chunk = stream.read1(4096)
            if not chunk:
                break
            buf += chunk
            parts = re.split(rb"[\r\n]", buf)
            buf = parts.pop()
            for raw in parts:
                line = raw.decode("utf-8", "replace").strip()
                if not line:
                    continue
                if self.on_line and self.on_line(line):
                    continue
                if line.startswith("Input #"):
                    self._section = "in"
                elif line.startswith("Output #"):
                    self._section = "out"
                elif line.startswith("Stream mapping"):
                    self._section = None
                    if self.on_media:
                        self.on_media(media_signature(self.media["in"]))
                m = STREAM_RE.search(line)
                if m and self._section:
                    key = m.group(1).lower()
                    if key not in self.media[self._section]:
                        self.media[self._section][key] = parse_stream(m.group(1), m.group(2))
                t = TSP_RATE_RE.search(line)
                if t:
                    bps = int(t.group(1).replace(",", ""))
                    if bps:                          # 0: running, but nothing flowing (no viewer yet)
                        self.stats = {"bitrate": f"{bps / 1000:.1f}kbits/s", "updated": time.time()}
                    continue
                if "speed=" in line and ("bitrate=" in line or "time=" in line):
                    st = dict(re.findall(r"(\w+)=\s*(\S+)", line))
                    st["updated"] = time.time()
                    self.stats = st
                else:
                    self.add_log(line)

    def send(self, command: str) -> bool:
        p = self.proc
        if not (p and p.poll() is None and p.stdin):
            return False
        try:
            p.stdin.write((command + "\n").encode())
            p.stdin.flush()
            return True
        except OSError:
            return False

    def status(self) -> dict:
        alive = self.proc is not None and self.proc.poll() is None and self.started is not None
        age = time.time() - self.stats["updated"] if self.stats else None
        if not self.want:
            state = "stopped"
        elif alive and age is not None and age < 5:
            state = "live"
        elif alive:
            state = "waiting"
        else:
            state = "retrying"
        return {
            "key": self.key, "name": self.name, "state": state,
            "uptime": int(time.time() - self.started) if alive else 0,
            "restarts": self.restarts, "last_exit": self.last_exit,
            "bitrate": self.stats.get("bitrate"), "speed": self.stats.get("speed"),
            "fps": self.stats.get("fps"), "media": self.media,
            "last_log": self.log[-1] if self.log else "",
        }


VIDEO_TYPES = {0x01: "mpeg1video", 0x02: "mpeg2video", 0x1B: "h264", 0x24: "hevc"}
AUDIO_TYPES = {0x03: "mp2", 0x04: "mp2", 0x0F: "aac", 0x11: "aac", 0x81: "ac3", 0x87: "eac3"}
AUDIO_DESCRIPTORS = {0x6A: "ac3", 0x7A: "eac3", 0x7C: "aac"}    # DVB, in a private (0x06) stream


class Fanout:
    """Receives the ingest's packets on METER_PORT and copies each datagram,
    untouched, to every output's port; measures the incoming rate; and reads
    the PAT and PMTs to know what the stream carries (programmes, codecs).
    A change of programmes or codecs restarts the re-encoding outputs, which
    can't follow one mid-stream (the TSDuck copies don't care)."""

    SETTLE_S = 5.0          # after the stream (re)starts, while the PMTs arrive

    def __init__(self, port: int):
        self.port, self.kbps, self.last = port, 0.0, 0.0
        self.targets = []
        self.on_change = None
        self.known = None       # the settled layout, kept across gaps in the feed
        self._reset()
        threading.Thread(target=self._run, name="fanout", daemon=True).start()

    def _reset(self) -> None:
        """Relearn the PAT and PMTs (after a gap), but remember what we had."""
        self.pmt_pids, self.programs, self.signature = {}, {}, None
        self.names = {}
        self.settle_until = time.time() + self.SETTLE_S

    def set_targets(self, ports) -> None:
        self.targets = list(ports)

    def _run(self) -> None:
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for sk in (rx, tx):
            try:
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF if sk is rx else socket.SO_SNDBUF,
                              4 * 1024 * 1024)
            except OSError:
                pass
        rx.bind(("127.0.0.1", self.port))
        rx.settimeout(1.0)
        count, t0 = 0, time.time()
        while True:
            try:
                data = rx.recv(65536)
                if time.time() - self.last > 3:
                    self._reset()                   # a new stream: learn it afresh
                self.last = time.time()
                count += len(data)
                for port in self.targets:
                    try:
                        tx.sendto(data, ("127.0.0.1", port))
                    except OSError:
                        pass                         # nobody on that port (Windows reports it)
                try:
                    self._psi(data)
                except Exception:
                    pass
            except socket.timeout:
                pass
            except OSError:
                time.sleep(0.5)
            now = time.time()
            if now - t0 >= 1.0:
                rate = count * 8 / 1000 / (now - t0)
                self.kbps = rate if self.kbps == 0 else self.kbps * 0.7 + rate * 0.3   # smooth over a few seconds
                if now - self.last > 3:
                    self.kbps = 0.0
                count, t0 = 0, now
                self._check(now)

    def _check(self, now: float) -> None:
        """Once the layout has settled, compare it with the last one we knew."""
        if self.signature is None or now < self.settle_until or now - self.last > 3:
            return
        if self.signature != self.known:
            old, self.known = self.known, self.signature
            if old is not None and self.on_change:
                self.on_change(old, self.signature)

    def _psi(self, data: bytes) -> None:
        """PAT and PMT sections that start and end in one packet (Lynx-Tx's do)."""
        for off in range(0, len(data) - 187, 188):
            pkt = data[off:off + 188]
            if pkt[0] != 0x47 or not pkt[1] & 0x40:
                continue
            pid = ((pkt[1] & 0x1F) << 8) | pkt[2]
            if pid not in (0, 0x11) and pid not in self.pmt_pids:
                continue
            afc = (pkt[3] >> 4) & 3
            if not afc & 1:
                continue
            i = 4 + (1 + pkt[4] if afc & 2 else 0)
            if i >= 188:
                continue
            i += 1 + pkt[i]                          # pointer field
            if i + 3 > 188:
                continue
            tid = pkt[i]
            slen = ((pkt[i + 1] & 0x0F) << 8) | pkt[i + 2]
            sec = pkt[i:i + 3 + slen]
            if len(sec) < 3 + slen or slen < 9:
                continue
            end = 3 + slen - 4                       # before the CRC
            if pid == 0 and tid == 0x00:
                pmts = {}
                for j in range(8, end - 3, 4):
                    prog = (sec[j] << 8) | sec[j + 1]
                    if prog:
                        pmts[((sec[j + 2] & 0x1F) << 8) | sec[j + 3]] = prog
                if pmts != self.pmt_pids:
                    self.pmt_pids = pmts
                    self.programs = {p: v for p, v in self.programs.items() if p in pmts.values()}
                    self._update()
            elif pid == 0x11 and tid == 0x42:
                self._sdt(sec, end)
            elif tid == 0x02:
                prog = (sec[3] << 8) | sec[4]
                j = 12 + (((sec[10] & 0x0F) << 8) | sec[11])
                streams = []
                while j + 5 <= end:
                    st = sec[j]
                    epid = ((sec[j + 1] & 0x1F) << 8) | sec[j + 2]
                    esl = ((sec[j + 3] & 0x0F) << 8) | sec[j + 4]
                    codec = VIDEO_TYPES.get(st) or AUDIO_TYPES.get(st)
                    if st == 0x06:
                        d, k = sec[j + 5:j + 5 + esl], 0
                        while k + 2 <= len(d):
                            codec = codec or AUDIO_DESCRIPTORS.get(d[k])
                            k += 2 + d[k + 1]
                    streams.append((st, epid, codec))
                    j += 5 + esl
                if self.programs.get(prog) != tuple(streams):
                    self.programs[prog] = tuple(streams)
                    self._update()

    def _sdt(self, sec: bytes, end: int) -> None:
        """Service names from the SDT (actual TS), for the Programme menus."""
        j = 11
        while j + 5 <= end:
            sid = (sec[j] << 8) | sec[j + 1]
            dl = ((sec[j + 3] & 0x0F) << 8) | sec[j + 4]
            d, k = sec[j + 5:min(j + 5 + dl, end)], 0
            while k + 2 <= len(d):
                tag, ln = d[k], d[k + 1]
                if tag == 0x48 and k + 4 <= len(d):
                    pl = d[k + 3]
                    q = k + 4 + pl
                    if q < len(d):
                        raw = d[q + 1:q + 1 + d[q]]
                        if raw[:1] and raw[0] < 0x20:
                            raw = raw[1:]           # character-table byte
                        self.names[sid] = raw.decode("latin-1", "replace").strip()
                k += 2 + ln
            j += 5 + dl

    def program_list(self) -> list:
        """Each programme: number, service name and codecs, lowest first."""
        out = []
        for p in sorted(self.programs):
            v = next((c for st, _, c in self.programs[p] if c in VIDEO_TYPES.values()), None)
            a = next((c for st, _, c in self.programs[p]
                      if c in AUDIO_TYPES.values() or c in AUDIO_DESCRIPTORS.values()), None)
            out.append({"number": p, "name": self.names.get(p, ""), "video": v, "audio": a})
        return out

    def _update(self) -> None:
        self.signature = tuple(sorted((p, tuple((st, pid) for st, pid, _ in v))
                                      for p, v in self.programs.items()))

    def media(self) -> dict:
        """The first programme's codecs, as ffmpeg names them, and how many programmes."""
        if not self.programs:
            return {}
        first = self.programs[min(self.programs)]
        v = next((c for st, _, c in first if c in VIDEO_TYPES.values()), None)
        a = next((c for st, _, c in first if c in AUDIO_TYPES.values() or c in AUDIO_DESCRIPTORS.values()), None)
        m = {"programmes": len(self.programs)}
        if v:
            m["video"] = {"codec": v}
        if a:
            m["audio"] = {"codec": a}
        return m


meter = None


def copy_media(o: dict, sm: dict) -> dict:
    """What a TSDuck copy sends: the whole stream, or with a programme
    chosen only that one, with its own codecs (the card said "2 programmes"
    and the first programme's sound on a copy of programme 2)."""
    try:
        n = int(o.get("programme") or 0)
    except (TypeError, ValueError):
        n = 0
    progs = meter.program_list() if meter else []
    if not n or not sm or not progs:
        return sm
    p = next((x for x in progs if x["number"] == n), None)
    if p is None:
        return sm
    if n == progs[0]["number"]:                 # the one sm describes, sizes and all
        return {k: v for k, v in sm.items() if k != "programmes"}
    m = {}
    if p["video"]:
        m["video"] = {"codec": p["video"]}
    if p["audio"]:
        m["audio"] = {"codec": p["audio"]}
    else:
        m["no_sound"] = True
    return m


def kbps_of(bitrate) -> float:
    m = re.match(r"([\d.]+)\s*kbits/s", str(bitrate or ""))
    return float(m.group(1)) if m else 0.0


ingest = Supervised("ingest", "Input", ingest_cmd)
outputs: dict = {}


def _stream_changed(old: tuple, new: tuple) -> None:
    """Programmes or codecs changed (AAC to AC-3, a second programme...): the
    re-encoding outputs restart to pick it up, and so do the copies of one
    programme. Those rebuild the tables (TSDuck zap), and zap keeps the PMT it
    first saw while the version number stays the same, which it does when
    Lynx-Tx restarts (version 0 again): GB3JT's AC-3 went on being announced
    as AAC on gb3jt-1, silent on the Apple TV (8 Dec 2026). Copies of the
    whole stream pass the new tables on as they are and carry on."""
    ingest.add_log(f"stream changed {old} -> {new}: restarting re-encoding outputs "
                   "and single-programme copies")
    with lock:
        redo = [outputs[o["id"]] for o in cfg["outputs"]
                if o["id"] in outputs
                and (not tsp_copy(o) or int(o.get("programme", 0) or 0))]
    for p in redo:
        if p.want:
            p.restart()


def update_targets() -> None:
    if meter:
        with lock:
            ports = [fan_port(o["id"]) for o in cfg["outputs"]]
            h = cfg.get("hub") or {}
            if h.get("enabled") and h.get("local_stream"):
                ports.append(HUB_UDP_PORT)
            meter.set_targets(ports)


# ---------------------------------------------------------------- public viewing (SRT hub)

_hub_build = {"error": None, "tried": 0.0}


# The SRT library the hub is built against. Distributions are slow with
# SRT's security fixes: CVE-2026-55869 (a malformed key message crashes any
# listener, no passphrase needed) and CVE-2026-55868 (a forged one can turn a
# passphrase-protected listener's encryption off) are fixed upstream in 1.5.6,
# but Ubuntu 26.04's public archive still has 1.5.4-3 (the fix is in Ubuntu
# Pro only). So on Linux the hub is built against its own copy of SRT, at a
# pinned release whose download is checked against a known checksum.
SRT_PIN = {"version": "1.5.7",
           "url": "https://codeload.github.com/Haivision/srt/tar.gz/refs/tags/v1.5.7",
           "sha256": "017cd1e437ef2073a4dd10ddf7b55e86bc3d6ebac0393d13bd22f6a57055d32b"}
SRT_FIXED = (1, 5, 6)
SRT_DIR = HUB_DIR / "srt"                   # its own SRT: lib/libsrt.a, include/, VERSION
HUB_SRT_STAMP = HUB_DIR / "lynx-srt-hub.srt"   # what the hub binary was built against
_srt_build = {"error": None, "tried": 0.0, "busy": False}


def _vt(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def srt_own_ready() -> bool:
    try:
        return (SRT_DIR / "VERSION").read_text().strip() == SRT_PIN["version"] and \
            (SRT_DIR / "lib" / "pkgconfig" / "srt.pc").exists()
    except OSError:
        return False


def _build_srt() -> None:
    """Download the pinned SRT release, check it, build it (static, OpenSSL)
    into hub/srt. Takes a minute or two; runs in the background."""
    work = HUB_DIR / "srt-build"
    try:
        for tool in ("cmake", "c++"):
            if not shutil.which(tool):
                raise RuntimeError(f"building SRT {SRT_PIN['version']} needs {tool}: "
                                   "sudo apt install cmake g++ libssl-dev (or run install.sh again)")
        with urllib.request.urlopen(SRT_PIN["url"], timeout=60) as r:
            data = r.read()
        if hashlib.sha256(data).hexdigest() != SRT_PIN["sha256"]:
            raise RuntimeError(f"the SRT {SRT_PIN['version']} download didn't match its checksum: not used")
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        import tarfile
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
            try:
                t.extractall(work, filter="data")
            except TypeError:          # Python without extraction filters
                t.extractall(work)
        src = next(work.iterdir())
        tmp_prefix = HUB_DIR / "srt.new"
        shutil.rmtree(tmp_prefix, ignore_errors=True)
        b = src / "build"
        b.mkdir()
        for cmd in (["cmake", "..", "-DENABLE_APPS=OFF", "-DENABLE_SHARED=OFF", "-DENABLE_STATIC=ON",
                     "-DUSE_ENCLIB=openssl", "-DCMAKE_BUILD_TYPE=Release", f"-DCMAKE_INSTALL_PREFIX={tmp_prefix}"],
                    ["cmake", "--build", ".", "-j", str(max(1, min(4, os.cpu_count() or 1)))],
                    ["cmake", "--install", "."]):
            r = subprocess.run(cmd, cwd=b, capture_output=True, text=True, timeout=1800)
            if r.returncode:
                last = (r.stderr.strip() or r.stdout.strip()).splitlines() or ["?"]
                raise RuntimeError(f"building SRT {SRT_PIN['version']} failed ({cmd[1]}): {last[-1][:200]}"
                                   + (" (is libssl-dev installed?)" if "OpenSSL" in "".join(last) else ""))
        (tmp_prefix / "VERSION").write_text(SRT_PIN["version"] + "\n")
        shutil.rmtree(SRT_DIR, ignore_errors=True)
        os.replace(tmp_prefix, SRT_DIR)
        _srt_build["error"] = None
        _hub_build["tried"] = 0.0     # rebuild now, even if the hub was built a moment ago
        hub.add_log(f"SRT {SRT_PIN['version']} built: restarting public viewing to use it")
        if hub.want:
            hub.restart()      # receivers and viewers reconnect within seconds
    except Exception as e:
        _srt_build["error"] = str(e)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _srt_build["busy"] = False


def srt_ensure() -> None:
    """Start building the pinned SRT if it isn't there (once an hour at most
    after a failure)."""
    if os.name == "nt" or srt_own_ready() or _srt_build["busy"] or time.time() - _srt_build["tried"] < 3600:
        return
    _srt_build.update(busy=True, tried=time.time())
    threading.Thread(target=_build_srt, daemon=True).start()


_sys_srt = {"at": 0.0, "v": None}


def _system_srt() -> dict:
    """The distribution's SRT package, if the hub would use that: version,
    and whether it is known to carry the fix. Looked up every 10 minutes."""
    if _sys_srt["v"] is not None and time.time() - _sys_srt["at"] < 600:
        return _sys_srt["v"]
    _sys_srt.update(at=time.time(), v=_system_srt_now())
    return _sys_srt["v"]


def _system_srt_now() -> dict:
    ver = ""
    for pkg in ("libsrt1.5-openssl", "libsrt1.5-gnutls"):
        try:
            r = subprocess.run(["dpkg-query", "-W", "-f=${Version}", pkg], capture_output=True, text=True, timeout=10)
            if r.returncode == 0 and r.stdout.strip():
                ver = r.stdout.strip()
                break
        except (OSError, subprocess.SubprocessError):
            break
    if not ver:
        try:
            ver = subprocess.run(["pkg-config", "--modversion", "srt"], capture_output=True, text=True,
                                 timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            ver = ""
    # Packages known to carry the fix without 1.5.6: Debian 13's security
    # update, and Ubuntu Pro's (esm).
    fixed = bool(ver) and (_vt(ver) >= SRT_FIXED or "+deb13u" in ver or "esm" in ver)
    return {"version": ver, "fixed": fixed}


def srt_status() -> dict:
    """What the hub's SRT is, for the page."""
    try:
        built = HUB_SRT_STAMP.read_text().strip()
    except OSError:
        # Built before this version: against the system library.
        built = f"system {_system_srt()['version'] or '?'}" if HUB_BIN.exists() else ""
    own = built.startswith("own ")
    ver = built.split(" ", 1)[1] if built else ""
    fixed = (own and _vt(ver) >= SRT_FIXED) or (built.startswith("system ") and _system_srt()["fixed"])
    return {"in_use": ("SRT " + ver + (" (its own build)" if own else " (system package)")) if built else "",
            "fixed": bool(fixed) if built else None,
            "ready": srt_own_ready(), "pinned": SRT_PIN["version"],
            "restart_to_use": srt_own_ready() and not own and bool(built),
            "building": _srt_build["busy"], "error": _srt_build["error"]}


def hub_bin():
    """The hub, built from its source when that is newer (after an update),
    or when a better SRT is ready than the one it was built against.
    None where it can't run (Windows) or can't be built; _hub_build says why."""
    if os.name == "nt":
        _hub_build["error"] = "public viewing runs on Linux only for now"
        return None
    srt_ensure()
    try:
        built = HUB_SRT_STAMP.read_text().strip()
    except OSError:
        built = ""
    want_own = srt_own_ready()
    fresh = HUB_BIN.exists() and (not HUB_SRC.exists() or HUB_BIN.stat().st_mtime >= HUB_SRC.stat().st_mtime) \
        and (not want_own or built == f"own {SRT_PIN['version']}")
    if fresh:
        return str(HUB_BIN)
    if not HUB_SRC.exists():
        # An update from v0.12 or earlier doesn't know about this file: fetch it.
        try:
            url = _raw("hub/lynx_srt_hub.c")
            with urllib.request.urlopen(url, timeout=20) as r:
                src = r.read()
            HUB_DIR.mkdir(exist_ok=True)
            HUB_SRC.write_bytes(src)
        except Exception as e:
            _hub_build["error"] = f"hub/lynx_srt_hub.c is missing and couldn't be fetched ({e})"
            return None
    if time.time() - _hub_build["tried"] < 60:
        return str(HUB_BIN) if HUB_BIN.exists() else None
    _hub_build["tried"] = time.time()
    try:
        env = dict(os.environ)
        args = ["pkg-config", "--cflags", "--libs", "srt"]
        if want_own:
            env["PKG_CONFIG_PATH"] = str(SRT_DIR / "lib" / "pkgconfig")
            env["PKG_CONFIG_LIBDIR"] = str(SRT_DIR / "lib" / "pkgconfig")
            args.insert(1, "--static")
        flags = subprocess.run(args, capture_output=True, text=True, timeout=20, env=env)
        if flags.returncode and want_own:
            # Its own SRT's pkg-config file names a package (openssl) not
            # described here: link it by hand.
            flags = subprocess.CompletedProcess(args, 0, f"-I{SRT_DIR / 'include'} {SRT_DIR / 'lib' / 'libsrt.a'} "
                                                         "-lssl -lcrypto -lstdc++ -lm", "")
        if flags.returncode:
            raise RuntimeError("the SRT library isn't installed: sudo apt install libsrt-openssl-dev "
                               "pkg-config gcc, or run install.sh again")
        tmp = HUB_DIR / "lynx-srt-hub.new"
        r = subprocess.run(["cc", "-O2", "-o", str(tmp), str(HUB_SRC)] + flags.stdout.split() + ["-lpthread"],
                           capture_output=True, text=True, timeout=120)
        if r.returncode:
            raise RuntimeError("building the hub failed: " + (r.stderr.strip().splitlines() or ["?"])[-1])
        os.replace(tmp, HUB_BIN)
        HUB_SRT_STAMP.write_text(f"own {SRT_PIN['version']}\n" if want_own else
                                 f"system {_system_srt()['version'] or '?'}\n")
        _hub_build["error"] = None
        return str(HUB_BIN)
    except FileNotFoundError:
        _hub_build["error"] = "no C compiler: sudo apt install gcc pkg-config libsrt-openssl-dev"
    except Exception as e:
        _hub_build["error"] = str(e)
    return str(HUB_BIN) if HUB_BIN.exists() else None


def write_hub_conf(h: dict) -> None:
    lines = [f"port {int(h.get('port', 8890))}",
             f"latency {int(h.get('latency_ms', 500))}",
             f"max_viewers {int(h.get('max_viewers', 0) or 0)}"]
    local = h.get("local_stream") or ""
    if h.get("default_stream") or local:
        lines.append(f"default {h.get('default_stream') or local}")
    for net in h.get("publish_allow", []):
        lines.append(f"allow {ipaddress.IPv4Network(str(net), strict=False)}")
    if local:
        lines.append(f"path {local} udp {HUB_UDP_PORT} max {int(h.get('local_max', 0) or 0)}")
    for st in h.get("streams", []):
        lines.append(f"path {st['name']} max {int(st.get('max', 0) or 0)}")
    if int(h.get("control_port", 0) or 0):
        lines.append(f"control {int(h['control_port'])}")
    if int(h.get("control_port_old", 0) or 0):
        lines.append(f"control_old {int(h['control_port_old'])}")
    if int(h.get("rx_port", 0) or 0):
        lines.append(f"rxport {int(h['rx_port'])}")
    for rx in h.get("receivers", []):
        own = rx_own_port(h, rx)
        lines.append(f"receiver {rx['name']}" + (f" port {own}" if own else "") +
                     f" passphrase {rx['passphrase']} max {int(rx.get('max', 0) or 0)}")
        # Where it is, for the list of receivers the hub gives viewers (Lynx on
        # a satellite box). %-encoded, so the town is one word of the line.
        m = rx.get("manage") or {}
        town = urllib.parse.quote(str(m.get("name", "") or "")[:40], safe="")
        loc = str(m.get("locator", "") or "").strip().upper()
        place = (f" town {town}" if town and len(town) < 128 else "") + (f" locator {loc}" if LOC_RE.match(loc) else "")
        place += f" tuner {rx['tuner']}" if rx.get("tuner") in TUNERS else ""
        if place:
            lines.append(f"place {rx['name']}{place}")
    HUB_DIR.mkdir(exist_ok=True)
    tmp = HUB_CONF.with_suffix(".tmp")
    # Receivers' passphrases are in it: readable by this user only.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, HUB_CONF)


def hub_cmd() -> list:
    b = hub_bin()
    if not b:
        raise RuntimeError(_hub_build["error"] or "the hub isn't available")
    write_hub_conf(cfg.get("hub") or {})
    return [b, str(HUB_CONF)]


class Hub(Supervised):
    """The SRT hub process: its statistics arrive once a second as '@stats {json}'."""

    def __init__(self):
        super().__init__("hub", "Public viewing", hub_cmd)
        self.stdin_pipe = True
        self.on_line = self._line
        self.snapshot = {}
        self._prev = {}            # path -> (time, bytes_in)
        self.in_kbps = {}
        self._cprev = {}           # connection id -> (time, bytes relayed)
        self._ckbps = {}

    def _line(self, line: str) -> bool:
        if line.startswith("@join "):
            try:
                handle_join(json.loads(line[6:]))
            except Exception as e:      # a stranger's packet must never stop the figures
                self.add_log(f"a request to join: {e}")
            return True
        if not line.startswith("@stats "):
            if "cannot use port" in line:
                line += " (is MediaMTX or another server still using it?)"
            self.add_log(line)
            return True
        try:
            snap = json.loads(line[7:])
        except ValueError:
            return True
        # The hub's own clock: lines can arrive in bunches, and timing them on
        # arrival made a rate out of a second's bytes over a few milliseconds.
        now = snap["t_ms"] / 1000 if "t_ms" in snap else time.time()
        for p in snap.get("paths", []):
            t0, b0 = self._prev.get(p["name"], (now, p["bytes_in"]))
            dt = now - t0
            if dt > 0:
                k = (p["bytes_in"] - b0) * 8 / 1000 / dt
                old = self.in_kbps.get(p["name"], 0.0)
                self.in_kbps[p["name"]] = k if not old else old * 0.7 + k * 0.3   # as the input meter
            if p.get("idle_s", -1) < 0 or p["idle_s"] > 3:
                self.in_kbps[p["name"]] = 0.0
            self._prev[p["name"]] = (now, p["bytes_in"])
            # Each connection's rate from the bytes the hub really relayed: the
            # SRT library's own "sending rate" is an estimate, and read high.
            for c in p["conns"]:
                t0, b0 = self._cprev.get(c["id"], (now, c.get("bytes", 0)))
                dt = now - t0
                if dt > 0:
                    k = (c.get("bytes", 0) - b0) * 8 / 1000 / dt
                    old = self._ckbps.get(c["id"])
                    self._ckbps[c["id"]] = k if old is None else old * 0.7 + k * 0.3
                self._cprev[c["id"]] = (now, c.get("bytes", 0))
                c["mbps"] = self._ckbps.get(c["id"], 0.0) / 1000
        live_ids = {c["id"] for p in snap.get("paths", []) for c in p["conns"]}
        for d in (self._cprev, self._ckbps):
            for i in [i for i in d if i not in live_ids]:
                d.pop(i)
        self.snapshot = snap
        try:
            manage_receivers(snap)
        except Exception as e:          # never let managing stop the figures
            self.add_log(f"managing receivers: {e}")
        out = sum(c["mbps"] for p in snap.get("paths", []) for c in p["conns"] if c["role"] == "read")
        self.stats = {"bitrate": f"{out * 1000:.1f}kbits/s", "updated": time.time()}
        return True

    def view(self) -> dict:
        h = cfg.get("hub") or {}
        st = self.status()
        host = h.get("public_host") or "THIS-ADDRESS"
        port = int(h.get("port", 8890))
        live = st["state"] == "live"
        snap = self.snapshot if live else {}
        by_name = {p["name"]: p for p in snap.get("paths", [])}
        local = h.get("local_stream") or ""
        receivers = {x["name"]: x for x in h.get("receivers", [])}
        names = ([local] if local else []) + [x["name"] for x in h.get("streams", [])] + list(receivers)
        streams, viewers_total, out_mbps = [], 0, 0.0
        for n in names:
            rx = receivers.get(n)
            p = by_name.get(n, {"conns": [], "idle_s": -1, "max": 0})
            pub = next((c for c in p["conns"] if c["role"] == "publish"), None)
            views = [c for c in p["conns"] if c["role"] == "read"]
            viewers_total += len(views)
            out_mbps += sum(c["mbps"] for c in views)
            on_air = 0 <= p.get("idle_s", -1) <= 3
            streams.append({
                "name": n, "local": n == local,
                "url": f"srt://{host}:{port}?streamid=read:{n}",
                "publish_id": f"publish:{n}",
                "source": ("this Lynx-Edge's input" if n == local else
                           (pub["addr"] if pub else
                            f"waiting for the receiver to call port {rx_own_port(h, rx) or h.get('rx_port')}" if rx else "no source connected")),
                "rx": {"port": rx_own_port(h, rx) or int(h.get("rx_port", 0) or 0),
                       "own_port": bool(rx_own_port(h, rx)), "label": rx.get("label", ""),
                       "since": pub["since"] if pub else None,
                       "heard_s": p.get("rx_heard_s", -1), "status": p.get("rx_status", ""),
                       "site": p.get("rx_site", ""), "managers": p.get("rx_managers", 0),
                       "version": p.get("rx_ver", "")[4:], "tuner": p.get("rx_tun", "")[4:],
                       # Heartbeats with its name from an address its SRT isn't
                       # on: an old receiver behind carrier NAT (no token yet).
                       "upd": rx_upd_view(p.get("rx_upd", "")) if 0 <= p.get("rx_heard_s", -1) <= 30 else None,
                       "stray_s": p.get("rx_stray_s", -1), "stray_ver": p.get("rx_stray_ver", "")[4:],
                       "latest": rx_latest((p.get("rx_ver") or p.get("rx_stray_ver") or "").split()[2:3]),
                       "net": p.get("rx_net", "")[4:], "quality": p.get("rx_quality", ""),
                       # Why its tuner isn't working, in plain words, only
                       # while it isn't (FLT line; none means no fault).
                       "fault": urllib.parse.unquote(p.get("rx_flt", "")[4:]).strip()
                       if 0 <= p.get("rx_heard_s", -1) <= 30 else "",
                       # Only from a heartbeat heard lately: an old one would say
                       # "in use" for a network the receiver has left.
                       "wifi": rx_wifi_last(rx.get("name"), p),
                       "manage": rx_manage_state(rx, p)} if rx else None,
                "on_air": on_air, "in_kbps": round(self.in_kbps.get(n, 0.0), 1) if on_air else 0.0,
                "max": (int(h.get("local_max", 0) or 0) if n == local else
                        int(rx.get("max", 0) or 0) if rx else
                        int(next((x.get("max", 0) for x in h.get("streams", []) if x["name"] == n), 0) or 0)),
                "viewers": [{"id": c["id"], "addr": c["addr"], "since": c["since"],
                             "kbps": round(c["mbps"] * 1000, 1), "rtt_ms": c["rtt_ms"],
                             "lost": c["lost"], "retrans": c["retrans"], "dropped": c["dropped"]}
                            for c in views],
            })
        return {"enabled": bool(h.get("enabled")), "state": st["state"], "port": port,
                "host": host, "max_viewers": int(h.get("max_viewers", 0) or 0),
                "viewers": viewers_total, "out_mbps": round(out_mbps, 2),
                "blocked": snap.get("blocked", 0), "streams": streams,
                "joins": joins_view() if live else [],
                "join_dropped": _join_dropped["n"],
                "control_old": ({"port": int(h["control_port_old"]),
                                 "waiting": control_old_waiting(h, by_name)}
                                if int(h.get("control_port_old", 0) or 0) else None),
                "error": None if live else (_hub_build["error"] if h.get("enabled") else None),
                "last_log": st["last_log"], "restarts": st["restarts"]}


# ---------------------------------------------------------------- managing receivers from here
# A remote receiver trusts settings signed with its own key (the repeater's
# Lynx) or with the hub key it was given here: the same packets Lynx sends,
# LYNXCFG1 for settings and LYNXUPD1 for Update, passed to the receiver by
# the hub from its control port. Versions are the time a change was saved,
# so the newest change wins whichever side made it.
RX_CFG_MAGIC, RX_UPD_MAGIC = "LYNXCFG1", "LYNXUPD1"
RX_MANAGE_FIELDS = ("freq_khz", "sr", "name", "locator", "srt_latency", "wifi", "wifi_use", "wifi_pref", "wifi_remove",
                    "wifi_test")
_rx_sent = {}            # name -> when settings were last sent
_rx_caps = {}            # name -> what its version can do, from its VER line ("wk": keeps a Wi-Fi password sent none)
_rx_update = {}          # name -> {"v", "ref", "until", "from_ver", "result"}


def _signed(magic: str, body: dict, key: str) -> bytes:
    head = magic + "\n" + json.dumps(body, separators=(",", ":"))
    return (head + "\n" + hmac.new(key.encode(), head.encode(), hashlib.sha256).hexdigest() + "\n").encode()


def rx_settings_body(rx: dict) -> dict:
    m = rx.get("manage") or {}
    body = {"v": int(m.get("v", 0) or 0), "freq_khz": int(m["freq_khz"]), "sr": int(m["sr"]),
            "name": str(m.get("name", "") or ""), "locator": str(m.get("locator", "") or "")}
    if m.get("srt_latency") not in (None, ""):
        body["srt_latency"] = int(m["srt_latency"])
    if isinstance(m.get("wifi"), list) and rx.get("hub_key"):
        # Its Wi-Fi networks, first preferred. Passwords encrypted with the
        # hub key; the packet's signature covers them as well.
        # Only a password just typed (from memory); "open" for a network with
        # none; neither means "keep the password you have".
        def one(w):
            e = _psk_mem.get((rx.get("name"), w["ssid"]))
            if e:
                return {"ssid": w["ssid"], "psk": _wifi_seal(rx["hub_key"], e["psk"])}
            return {"ssid": w["ssid"], **({"open": True} if w.get("open") else {})}
        nets = [one(w) for w in m["wifi"]]
        # A receiver too old to keep its password when sent none would take
        # such a network as open and lose it: send it no list at all then.
        if "wk" in _rx_caps.get(rx.get("name"), {"wk"}) or all("psk" in n or n.get("open") for n in nets):
            body["wifi"] = nets
    h = cfg.get("hub") or {}
    if int(h.get("control_port", 0) or 0):
        body["hub_control_port"] = int(h["control_port"])
    if hub_addresses(h):
        body["hub_hosts"] = hub_addresses(h)
    if isinstance(m.get("wifi_test"), dict) and rx.get("hub_key"):
        body["wifi_test"] = {"ssid": str(m["wifi_test"].get("ssid", ""))[:32], "at": int(m["wifi_test"].get("at", 0) or 0)}
    if isinstance(m.get("wifi_remove"), list) and rx.get("hub_key"):
        # Networks set up on the receiver itself, to be taken off it (the
        # receiver refuses if that would leave none proven for an hour).
        body["wifi_remove"] = [str(x)[:32] for x in m["wifi_remove"][:8]]
    if isinstance(m.get("wifi_pref"), str) and rx.get("hub_key"):
        body["wifi_pref"] = m["wifi_pref"][:32]      # "" for none
    if isinstance(m.get("wifi_use"), dict) and rx.get("hub_key"):
        # "Use this network now", once: it carries the time it was asked.
        body["wifi_use"] = {"ssid": str(m["wifi_use"].get("ssid", ""))[:32], "at": int(m["wifi_use"].get("at", 0) or 0)}
    return body


def rx_wifi_view(line: str):
    """The receiver's "WIFI v now have,have" line: which networks it has."""
    f = line.split()
    if len(f) < 4 or f[0] != "WIFI":
        return None
    un = lambda t: "" if t == "-" else urllib.parse.unquote(t)
    seen = {}
    if len(f) > 5 and f[5] != "-":
        for t in f[5].split(","):
            k, _, v = t.rpartition(":")
            if k and v.lstrip("-").isdigit():
                seen[un(k)] = int(v)
    proven = {}
    if len(f) > 6 and f[6] != "-":
        for t in f[6].split(","):
            k, _, v = t.rpartition(":")
            if k and v.isdigit():
                proven[un(k)] = int(v)
    return {"v": int(f[1]) if f[1].isdigit() else None, "now": un(f[2]),
            "have": [un(t) for t in f[3].split(",")] if f[3] != "-" else [],
            "pref": un(f[4]) if len(f) > 4 else None, "seen": seen if len(f) > 5 else None,
            "proven": proven if len(f) > 6 else None,
            "kept": [un(t) for t in f[7].split(",")] if len(f) > 7 and f[7] != "-" else [],
            "auth": _pairs(f[8], un) if len(f) > 8 else None,
            "tests": _pairs(f[9], un) if len(f) > 9 else {},
            "last": _wifi_last(f[10], un) if len(f) > 10 else None}


_rx_wifi_seen = {}       # name -> (time heard, its Wi-Fi view): kept while it can't be heard


def rx_wifi_last(name: str, p: dict):
    """Its Wi-Fi as last heard. Kept through a switch or a test, when no
    heartbeat arrives for a minute or two (the rows used to vanish), with
    "stale_s": how old it is. Forgotten after an hour."""
    if 0 <= p.get("rx_heard_s", -1) <= 30:
        v = rx_wifi_view(p.get("rx_wifi", ""))
        if v:
            _rx_wifi_seen[name] = (time.time(), v)
            return dict(v, stale_s=0)
        return None
    at, v = _rx_wifi_seen.get(name, (0, None))
    if not v or time.time() - at > 3600:
        return None
    return dict(v, stale_s=int(time.time() - at), now_was=v.get("now"))


def _wifi_last(field: str, un):
    """what:ssid:result:unixtime[:other]: the last thing asked of its Wi-Fi."""
    t = field.split(":")
    if field == "-" or len(t) < 4 or not t[3].isdigit():
        return None
    return {"what": un(t[0])[:10], "ssid": un(t[1])[:32], "result": un(t[2])[:12],
            "ago": max(0, int(time.time()) - int(t[3])), "other": un(t[4])[:80] if len(t) > 4 else "",
            "why": un(t[5])[:12] if len(t) > 5 else "", "detail": un(t[6])[:80] if len(t) > 6 else ""}


def rx_upd_view(line: str):
    """"UPD at result msg": how its last Update went, by its own account."""
    f = line.split(" ", 3)
    if len(f) < 4 or f[0] != "UPD" or not f[1].isdigit():
        return None
    return {"ago": max(0, int(time.time()) - int(f[1])), "result": f[2][:10],
            "msg": urllib.parse.unquote(f[3])[:160] if f[3] != "-" else ""}


def _pairs(field: str, un) -> dict:
    out = {}
    if field != "-":
        for t in field.split(","):
            k, _, v = t.rpartition(":")
            if k and re.match(r"^[a-z]{1,10}$", v):
                out[un(k)] = v
    return out


def _wifi_seal(key: str, psk: str) -> dict:
    enc = hmac.new(key.encode(), b"lynx-wifi-enc", hashlib.sha256).digest()
    nonce, plain = secrets.token_bytes(16), psk.encode()
    stream = b""
    while len(stream) < len(plain):
        stream += hmac.new(enc, nonce + (len(stream) // 32).to_bytes(4, "big"), hashlib.sha256).digest()
    return {"n": nonce.hex(), "ct": bytes(a ^ b for a, b in zip(plain, stream)).hex()}


RETIRED_KEY_DAYS = 365


def keep_old_keys(old: dict, new: dict) -> None:
    """No one-way streets (Justin, 22 Dec 2026): a receiver still holding a
    hub key this page has replaced must be able to prove itself and be let
    back in. A replaced key stays with its receiver (prev_hub_keys); the key
    of a deleted receiver is kept a year (retired_keys), so it can still be
    approved back from the dashboard."""
    now = int(time.time())
    before = {r.get("name"): r for r in old.get("receivers", [])}
    current = {r.get("hub_key") for r in new.get("receivers", []) if r.get("hub_key")}
    for rx in new.get("receivers", []):
        o = before.get(rx.get("name")) or {}
        prev = [k for k in (rx.get("prev_hub_keys") or o.get("prev_hub_keys") or []) if k]
        if o.get("hub_key") and o["hub_key"] != rx.get("hub_key"):
            prev.insert(0, o["hub_key"])
        prev = [k for i, k in enumerate(prev) if k != rx.get("hub_key") and k not in prev[:i]][:4]
        if prev:
            rx["prev_hub_keys"] = prev
        else:
            rx.pop("prev_hub_keys", None)
    kept = {r.get("name") for r in new.get("receivers", [])}
    retired = [e for e in (old.get("retired_keys") or []) if e.get("until", 0) > now]
    for name, o in before.items():
        if name in kept:
            continue
        for k in [o.get("hub_key")] + list(o.get("prev_hub_keys") or []):
            if k and k not in current and all(e["key"] != k for e in retired):
                retired.append({"name": name, "key": k, "until": now + RETIRED_KEY_DAYS * 86400,
                                **({"owner": o["owner"]} if o.get("owner") else {})})
    retired = [e for e in retired if e["key"] not in current][-50:]
    if retired:
        new["retired_keys"] = retired
    else:
        new.pop("retired_keys", None)


HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,100}$")


def keep_old_control(old: dict, new: dict) -> None:
    """A new control port: the old one stays open (control_port_old) until
    every receiver has been heard on the new one, which they are told of
    in their settings first. Closed by manage_receivers()."""
    if new.pop("_close_old", False):    # every receiver has moved
        new.pop("control_port_old", None)
        return
    was, now_ = int(old.get("control_port", 0) or 0), int(new.get("control_port", 0) or 0)
    pending = int(old.get("control_port_old", 0) or 0)
    if pending and now_ not in (was, pending):
        raise ValueError(f"Remote receivers: the move from control port {pending} isn't finished"
                         " (see the dashboard): move it back, or wait until it is")
    if pending and now_ == was:
        new["control_port_old"] = pending
        return
    # Moved (or moved back): the port it was on stays open for those on it.
    if was and was != now_ and old.get("receivers"):
        new["control_port_old"] = was
    elif int(new.get("control_port_old", 0) or 0) in (0, now_):
        new.pop("control_port_old", None)


def hub_addresses(h: dict) -> list:
    """Where receivers can find this hub, first preferred: its public name,
    then any others given (a new home it is moving to, or an old one)."""
    out = []
    for a in [h.get("public_host") or ""] + list(h.get("alt_hosts") or []):
        a = str(a).strip()
        if a and HOST_RE.match(a) and a not in out:
            out.append(a)
    return out[:4]


def stamp_receivers(old: dict, new: dict) -> None:
    """A new version, the time now, for every receiver whose settings changed."""
    before = {r.get("name"): r for r in old.get("receivers", [])}
    now = int(time.time())
    # The hub's own address or control port changed: every receiver is told.
    hub_moved = (hub_addresses(old) != hub_addresses(new) or
                 int(old.get("control_port", 0) or 0) != int(new.get("control_port", 0) or 0))
    for rx in new.get("receivers", []):
        m = rx.get("manage") or {}
        if not m.get("freq_khz"):
            continue
        om = (before.get(rx.get("name")) or {}).get("manage") or {}
        changed = any(str(m.get(k, "") or "") != str(om.get(k, "") or "") for k in RX_MANAGE_FIELDS)
        changed = changed or hub_moved or rx.get("hub_key") != (before.get(rx.get("name")) or {}).get("hub_key")
        if changed or not m.get("v"):
            m["v"] = max(now, int(om.get("v", 0) or 0) + 1)
        else:
            m["v"] = om.get("v", m.get("v"))
        rx["manage"] = m


def keep_owner_tuning(old: dict, new: dict) -> None:
    """This page saves everything it was given when it was opened. If a
    receiver's owner has retuned it since, saving something else must not
    quietly put the old tuning back: where the page still has a tuning from
    before the owner's change, the owner's stays. One typed here still wins."""
    before = {r.get("name"): r.get("manage") or {} for r in old.get("receivers", [])}
    for rx in new.get("receivers", []):
        om, m = before.get(rx.get("name")) or {}, rx.get("manage") or {}
        was = om.get("owner_tune")
        m.pop("owner_tune", None)
        if not isinstance(was, dict) or not m.get("freq_khz"):
            continue
        mine = [int(m.get("freq_khz") or 0), int(m.get("sr") or 0)]
        if int(m.get("v", 0) or 0) < int(was["v"]) and mine in was["before"]:
            m["freq_khz"], m["sr"] = om["freq_khz"], om["sr"]
        if [int(m["freq_khz"]), int(m["sr"] or 0)] == [int(om["freq_khz"]), int(om["sr"])]:
            m["owner_tune"] = was


# What a tuner can be set to. The tuner's own frequency: a converter in front
# of it isn't allowed for. A Knucker's second number is its bandwidth in kHz.
TUNE_KHZ = (50_000, 2_500_000)
TUNE_SR = {"knucker": (125, 8000, "bandwidth", "kHz")}
TUNE_SR_DVBS = (25, 27_500, "symbol rate", "kS/s")
TUNE_EVERY = 5
_tuned_at = {}


def tune_receiver(name: str, freq_khz, sr, by: str, admin: bool = False) -> dict:
    """Retune one receiver and nothing else, for its owner or an admin on Lynx Control
    (control/gate.py; Justin, 24 Dec 2026). The change goes out as any other
    does: signed with its hub key, until its heartbeat says that it has it.
    The hub's own process isn't touched, so no viewer notices. LookupError,
    PermissionError or ValueError say why not, in words for the owner."""
    by = str(by or "").strip().upper()
    if not all(isinstance(x, int) and not isinstance(x, bool) for x in (freq_khz, sr)):
        raise ValueError("The frequency and the other figure must be whole numbers.")
    with lock:
        rx = next((r for r in (cfg.get("hub") or {}).get("receivers", []) if r.get("name") == name), None)
        if rx is None:
            raise LookupError("The hub has no such receiver.")
        if not by or (not admin and str(rx.get("owner") or "").upper() != by):
            raise PermissionError("Only its owner can change this receiver here.")
        m = rx.get("manage") or {}
        if not rx.get("hub_key") or not m.get("freq_khz"):
            raise ValueError("This receiver isn't managed from the hub, so it can't be changed here.")
        if not TUNE_KHZ[0] <= freq_khz <= TUNE_KHZ[1]:
            raise ValueError(f"The frequency must be {TUNE_KHZ[0] // 1000} to {TUNE_KHZ[1] // 1000} MHz.")
        lo, hi, what, unit = TUNE_SR.get(rx.get("tuner"), TUNE_SR_DVBS)
        if not lo <= sr <= hi:
            raise ValueError(f"The {what} must be {lo} to {hi} {unit}.")
        now, had = [freq_khz, sr], [int(m["freq_khz"]), int(m["sr"])]
        if now == had:
            return {"v": int(m.get("v", 0) or 0), "changed": False}
        if time.monotonic() - _tuned_at.get(name, -1e9) < TUNE_EVERY:
            raise ValueError("It was changed a moment ago: wait a few seconds.")
        v = max(int(time.time()), int(m.get("v", 0) or 0) + 1)
        before = [had] + [x for x in (m.get("owner_tune") or {}).get("before", []) if x not in (had, now)]
        rx["manage"] = {**m, "freq_khz": freq_khz, "sr": sr, "v": v, "owner_tune": {"v": v, "before": before[:20]}}
        try:
            save_config(cfg)
        except OSError:
            rx["manage"] = m
            raise ValueError("The hub couldn't save the change.") from None
        _tuned_at[name] = time.monotonic()
        unit = TUNE_SR.get(rx.get("tuner"), TUNE_SR_DVBS)[3]
    hub.add_log(f"receiver {name}: {by} set it to {freq_khz / 1000:.3f} MHz, {sr} {unit} (was {had[0] / 1000:.3f}, {had[1]})")
    return {"v": v, "changed": True}


# ---------------------------------------------------------------- owners' Wi-Fi
# The same as this page's own Wi-Fi rows, for a receiver's owner on Lynx
# Control (Justin, 24 Dec 2026: "essentially make these things self-service"):
# three networks, one thing at a time, and never anything that could leave the
# receiver with no way back. The receiver makes the last two checks itself too.
OWNER_NETWORKS = 3
WIFI_EVERY = 1
WIFI_BUSY = 240          # seconds a Use or Test may take before another is let through
_wifi_at = {}
_wifi_new = {}           # (receiver, network) -> its owner's new password, until it has been tried


def _wifi_live(name: str):
    """What the receiver itself says of its Wi-Fi now, or None if it isn't heard."""
    at, v = _rx_wifi_seen.get(name, (0, None))
    return v if v and time.time() - at <= 10 else None


def _wifi_nets(m: dict, v) -> list:
    """Every network it knows, the hub's own list first."""
    out = [w["ssid"] for w in m.get("wifi") or [] if w.get("ssid")]
    return out + [n for n in (v or {}).get("have") or [] if n not in out]


def _wifi_doing(m: dict, v):
    """A Use or Test asked for and not finished yet: (what, network)."""
    asks = [(int(m[k].get("at", 0) or 0), what, m[k].get("ssid")) for k, what in (("wifi_use", "use"), ("wifi_test", "test"))
            if isinstance(m.get(k), dict)]
    if not asks:
        return None
    at, what, ssid = max(asks)
    now, last = time.time(), (v or {}).get("last") or {}
    if now - at > WIFI_BUSY or (last.get("ssid") == ssid and now - last.get("ago", 1e9) >= at - 5
                                and last.get("result") not in ("joined", "running")):
        return None
    return what, ssid


def _wifi_untried(name: str, m: dict, v, ssid: str) -> bool:
    """Whether its owner gave this network a password that hasn't been tried
    since. The receiver can't be relied on for that: it goes on reporting the
    last result until it has the new password, and for good if the same one
    is typed again (Justin, 25 Dec 2026)."""
    e = _wifi_new.get((name, ssid))
    if not e or not v:
        return bool(e)
    if v.get("now") != ssid:
        e["on"] = False                 # any connection from here on is with the new one
    last, heard = v.get("last") or {}, _rx_wifi_seen.get(name, (time.time(), None))[0]
    tried = last.get("ssid") == ssid and last.get("result") not in (None, "joined", "running") and any(
        isinstance(m.get(k), dict) and m[k].get("ssid") == ssid
        and e["at"] < int(m[k].get("at", 0) or 0) <= heard - last.get("ago", 1e9) + 5 for k in ("wifi_use", "wifi_test"))
    if tried or (v.get("now") == ssid and not e["on"]):
        _wifi_new.pop((name, ssid), None)
        return False
    return True


def _wifi_only(name: str, v, ssid: str) -> bool:
    """Whether taking this network away would leave none that has reached the
    hub for an hour without a break (Justin's rule, 22 Dec 2026). One whose
    password was changed since, or was refused, doesn't count."""
    return not any((v.get("proven") or {}).get(n, 0) >= 3600 and (name, n) not in _wifi_new
                   and (v.get("auth") or {}).get(n) != "failed" for n in v["have"] if n != ssid)


def wifi_for_owner(rx: dict) -> dict:
    """Its Wi-Fi in words a page can show. Names, never a password."""
    m, name = rx.get("manage") or {}, rx.get("name")
    v = _wifi_live(name)
    seen = v or (_rx_wifi_seen.get(name, (0, None))[1] if time.time() - _rx_wifi_seen.get(name, (0, None))[0] <= 3600 else None)
    why = ("" if v and "wk" in _rx_caps.get(name, set()) and v.get("proven") is not None
           else "It needs a newer version before its Wi-Fi can be changed here." if v
           else "The receiver isn’t connected, so its Wi-Fi can’t be changed just now.")
    doing = _wifi_doing(m, v)
    mine, nets = {w.get("ssid"): w for w in m.get("wifi") or []}, []
    pref = m["wifi_pref"] if isinstance(m.get("wifi_pref"), str) else (seen or {}).get("pref")
    new = {n for n in _wifi_nets(m, seen) if _wifi_untried(name, m, v, n)}
    for n in _wifi_nets(m, seen):
        w, has = mine.get(n) or {}, bool(seen) and n in seen["have"]
        auth = ((seen or {}).get("auth") or {}).get(n) or ("ok" if ((seen or {}).get("proven") or {}).get(n) else "")
        dbm = ((seen or {}).get("seen") or {}).get(n)
        if doing and doing[1] == n:
            state = {"use": "switching", "test": "testing"}[doing[0]]
        elif seen and seen.get("now") == n:
            state = "in use" if v else "last in use"
        elif w.get("psk_state") == "lost":
            state = "lost"
        elif n in (m.get("wifi_remove") or []) and n not in mine:
            state = "kept" if n in seen.get("kept", []) else "removing"
        elif w and not has or w.get("psk_state") == "sending":
            state = "sending"
        elif n in new:
            state = "not tested"
        elif auth == "failed":
            state = "refused"
        else:
            tried = seen.get("last") or {}
            nohub = (seen.get("tests") or {}).get(n) == "nohub" or (tried.get("ssid") == n and tried.get("result") in ("back", "nohub"))
            state = "out of range" if dbm is None else "no hub" if nohub else "available" if auth == "ok" else "not tested"
        nets.append({"ssid": n, "state": state, "dbm": dbm, "open": bool(w.get("open")),
                     "on_it": has, "pref": n == pref,
                     "may_pref": has and n not in new and (auth == "ok" or seen.get("now") == n), "test": "" if n in new else ((seen or {}).get("tests") or {}).get(n, ""),
                     "keep": bool(v) and has and _wifi_only(name, v, n)})
    last = dict((seen or {}).get("last") or {})
    last.pop("detail", None)
    return {"nets": nets, "room": len(nets) < OWNER_NETWORKS, "most": OWNER_NETWORKS, "why": why, "busy": bool(doing), "pref": pref or "",
            "last": last if last.get("ago", 1e9) < 3600 and last.get("ssid") not in new else None}


def _wifi_was(m: dict) -> dict:
    return {"nets": [w.get("ssid") for w in m.get("wifi") or []], "remove": list(m.get("wifi_remove") or []),
            "pref": m.get("wifi_pref")}


def keep_owner_wifi(old: dict, new: dict, typed: list) -> None:
    """As keep_owner_tuning, for Wi-Fi: Save on a page opened before the owner
    changed something puts in what was changed on that page and nothing else."""
    before = {r.get("name"): r.get("manage") or {} for r in old.get("receivers", [])}
    retyped = {(n, s) for n, s, _ in typed}
    for rx in new.get("receivers", []):
        om, m = before.get(rx.get("name")) or {}, rx.get("manage") or {}
        m.pop("owner_wifi", None)
        for k in ("wifi_use", "wifi_test"):         # the later request is the one that counts
            if isinstance(om.get(k), dict) and int(om[k].get("at", 0) or 0) > int((m.get(k) or {}).get("at", 0) or 0):
                m[k] = om[k]
        log_ = om.get("owner_wifi")
        if not log_ or not m.get("freq_khz"):
            continue
        m["owner_wifi"] = log_
        was = next((e for e in log_ if int(m.get("v", 0) or 0) < e["v"]), None)
        if not was:
            continue
        ours, theirs = _wifi_was(om), {w.get("ssid") for w in m.get("wifi") or []}
        gone = set(was["nets"]) - set(ours["nets"])
        nets = [w for w in m.get("wifi") or [] if w.get("ssid") not in gone or (rx.get("name"), w.get("ssid")) in retyped]
        nets += [dict(w) for w in om.get("wifi") or [] if w.get("ssid") not in was["nets"] and w.get("ssid") not in theirs]
        if nets or m.get("wifi") is not None or om.get("wifi") is not None:
            m["wifi"] = nets
        if list(m.get("wifi_remove") or []) == was["remove"] and om.get("wifi_remove") is not None:
            m["wifi_remove"] = om["wifi_remove"]
        if m.get("wifi_pref") == was["pref"] and om.get("wifi_pref") is not None:
            m["wifi_pref"] = om["wifi_pref"]


def owner_wifi(name: str, do: str, ssid, psk, by: str, is_open=False) -> dict:
    """One change to one receiver's Wi-Fi, for its owner. A password goes to
    memory, as one typed on this page does, until the receiver has it."""
    by, psk = str(by or "").strip().upper(), "" if psk is None else psk
    if not isinstance(ssid, str) or not isinstance(psk, str) or do not in ("save", "remove", "use", "test", "prefer", "unprefer"):
        raise ValueError("The hub didn’t understand that.")
    with lock:
        rx = next((r for r in (cfg.get("hub") or {}).get("receivers", []) if r.get("name") == name), None)
        if rx is None:
            raise LookupError("The hub has no such receiver.")
        if not by or str(rx.get("owner") or "").upper() != by:
            raise PermissionError("Only its owner can change this receiver here.")
        old = rx.get("manage") or {}
        if not rx.get("hub_key") or not old.get("freq_khz"):
            raise ValueError("This receiver isn’t managed from the hub, so it can’t be changed here.")
        now = wifi_for_owner(rx)
        if now["why"]:
            raise ValueError(now["why"])
        v, m = _wifi_live(name), json.loads(json.dumps(old))
        known = _wifi_nets(m, v)
        if do == "save":
            ssid = ssid.strip()
            if not 1 <= len(ssid.encode()) <= 32 or not ssid.isprintable():
                raise ValueError("A network name is 1 to 32 characters.")
            if bool(psk) == bool(is_open):
                raise ValueError("Give its password, or say that it has none.")
            if psk and not (8 <= len(psk) <= 63 and psk.isascii() and psk.isprintable()):
                raise ValueError("A Wi-Fi password is 8 to 63 plain characters.")
            if ssid not in known and len(known) >= OWNER_NETWORKS:
                raise ValueError(f"It has {len(known)} networks already: remove one first.")
            if v["now"] == ssid and _wifi_only(name, v, ssid):
                raise ValueError("It’s using that network now and has no other proven one to fall back on, "
                                 "so a mistake would cut it off. Add a second network first.")
        elif ssid not in known:
            raise ValueError("The receiver doesn’t have that network.")
        elif do == "remove" and ssid in v["have"] and _wifi_only(name, v, ssid):
            raise ValueError("That would leave no network that has reached the hub for an hour without a break.")
        elif do in ("use", "test"):
            if ssid not in v["have"]:
                raise ValueError("The receiver doesn’t have that network yet: give it half a minute.")
            if v["now"] == ssid:
                raise ValueError("It’s on that network now.")
            if (name, ssid) in _psk_mem:
                raise ValueError("The new password is still on its way: give it half a minute.")
        elif do == "prefer" and not next(n for n in now["nets"] if n["ssid"] == ssid)["may_pref"]:
            raise ValueError("Test it first: a network is preferred once its password has worked.")
        if do in ("use", "test", "remove") and now["busy"]:
            raise ValueError("It’s still busy with the last thing you asked: wait for that to finish.")
        if time.monotonic() - _wifi_at.get(name, -1e9) < WIFI_EVERY:
            raise ValueError("It was changed a moment ago: wait a few seconds.")
        at = int(time.time())
        ver = max(at, int(old.get("v", 0) or 0) + 1)
        if m.get("wifi") is None and v.get("v") is not None and do in ("save", "remove"):
            # It holds networks from a list this hub no longer has: name them
            # all, as the receiver drops what a new list leaves out.
            m["wifi"] = [{"ssid": n} for n in v["have"]]
        nets = [w for w in m.get("wifi") or [] if w.get("ssid") != ssid] if do in ("save", "remove") else m.get("wifi")
        off = [n for n in m.get("wifi_remove") or [] if n in v["have"] and n != ssid]
        if do == "save":
            w = {"ssid": ssid, **({"open": True} if is_open else {"psk_state": "sending", "psk_at": at})}
            i = next((i for i, x in enumerate(m.get("wifi") or []) if x.get("ssid") == ssid), len(nets))
            nets.insert(i, w)
        elif do == "remove":
            if ssid in v["have"]:
                off.append(ssid)
            if m.get("wifi_pref") == ssid:
                m["wifi_pref"] = ""
        elif do in ("prefer", "unprefer"):
            m["wifi_pref"] = ssid if do == "prefer" else "" if now["pref"] == ssid else now["pref"]
        else:
            m["wifi_" + do] = {"ssid": ssid, "at": at}
        if do == "save" and not m.get("wifi_pref") and v["now"]:
            m["wifi_pref"] = v["now"]       # or the new one would be joined first at the next start
        if nets is not None:
            m["wifi"] = nets
        if off or m.get("wifi_remove") is not None:
            m["wifi_remove"] = off
        m["v"], m["owner_wifi"] = ver, (list(old.get("owner_wifi") or []) + [{"v": ver, **_wifi_was(old)}])[-20:]
        rx["manage"] = m
        try:
            save_config(cfg)
        except OSError:
            rx["manage"] = old
            raise ValueError("The hub couldn’t save the change.") from None
        if do in ("save", "remove"):
            _psk_mem.pop((name, ssid), None)
            _wifi_new.pop((name, ssid), None)
        if do == "save":
            _wifi_new[(name, ssid)] = {"at": at, "on": v["now"] == ssid}
        if psk and do == "save":
            _psk_mem[(name, ssid)] = {"psk": psk, "v": ver, "until": time.time() + WIFI_PSK_TTL}
        _wifi_at[name] = time.monotonic()
    said = {"save": "set the Wi-Fi network", "remove": "asked to remove the Wi-Fi network", "use": "asked it to use the Wi-Fi network",
            "test": "asked it to test the Wi-Fi network", "prefer": "made its preferred Wi-Fi network", "unprefer": "asked it not to prefer the Wi-Fi network"}[do]
    hub.add_log(f"receiver {name}: {by} {said} {ssid!r}")
    return {"v": ver}


def _rx_cfg_version(p: dict):
    v = (p.get("rx_cfg") or "")[4:].strip()
    return int(v) if v.isdigit() else None


RX_REPO_API = "https://api.github.com/repos/G8YTZ/lynx-datv-receiver/commits/"
_rx_latest = {}          # branch -> {"sha", "subject", "at", "checked", "error"}


def _rx_latest_fetch(branch: str) -> None:
    e = _rx_latest[branch]
    try:
        j = json.loads(_fetch(RX_REPO_API + urllib.parse.quote(branch, safe="")))
        e.update(sha=j["sha"][:7], subject=(j["commit"]["message"] or "").splitlines()[0][:120],
                 at=j["commit"]["committer"]["date"], error=None)
    except Exception as ex:
        e["error"] = str(ex)[:120]


def rx_latest(branch_list) -> dict:
    """The newest receiver software on its branch, from GitHub, checked at
    most every 10 minutes and never on the page's own time."""
    branch = branch_list[0] if branch_list and re.match(r"^[A-Za-z0-9._/-]{1,100}$", branch_list[0]) \
        else "remote-rx-hub"
    e = _rx_latest.setdefault(branch, {"checked": 0})
    if time.time() - e["checked"] > 600:
        e["checked"] = time.time()
        threading.Thread(target=_rx_latest_fetch, args=(branch,), daemon=True).start()
    return {"branch": branch, **{k: e.get(k) for k in ("sha", "subject", "at", "error")}}


def rx_manage_state(rx: dict, p: dict) -> dict:
    m = rx.get("manage") or {}
    if not rx.get("hub_key"):
        return {"state": "off"}
    have = _rx_cfg_version(p)
    want = int(m.get("v", 0) or 0)
    upd = _rx_update.get(rx["name"])
    st = {"want": want, "have": have,
          "update": ({"ref": upd["ref"], "result": upd.get("result"), "busy": time.time() < upd["until"],
                      "at": upd["v"], "sent": upd.get("count", 0), "from_ver": upd["from_ver"]}
                     if upd else None)}
    if not m.get("freq_khz"):
        st["state"] = "nothing to send"
        return st
    # What it is set to, which its owner's page can change (tune_receiver).
    st["set"] = {"freq_khz": int(m["freq_khz"]), "sr": int(m["sr"]), "tuner": rx.get("tuner") or ""}
    st["wifi"] = wifi_for_owner(rx)
    if (p.get("rx_cfg") or "") == "CFG -":
        st["state"] = "the receiver has no key for this hub"
    elif have is None:
        st["state"] = "waiting for its heartbeat"
    elif have >= want:
        st["state"] = "applied"
    else:
        st["state"] = "sending"
    return st


_closing_old = {"busy": False}


def _close_old_control() -> None:
    try:
        new = json.loads(json.dumps(cfg))
        new.get("hub", {})["_close_old"] = True
        apply_config(new)
        hub.add_log("every receiver has moved to the new control port: the old one is closed")
    except Exception as e:
        hub.add_log(f"closing the old control port: {e}")
    finally:
        _closing_old["busy"] = False


def control_old_waiting(h: dict, by_name: dict) -> list:
    """Receivers not yet heard on the new control port."""
    new = int(h.get("control_port", 0) or 0)
    return [rx["name"] for rx in h.get("receivers", [])
            if not (0 <= (by_name.get(rx["name"]) or {}).get("rx_heard_s", -1) <= 30
                    and (by_name.get(rx["name"]) or {}).get("rx_ctl_port") == new)]


TUNERS = ("minitiouner", "picotuner", "knucker")


def manage_receivers(snap: dict) -> None:
    """Once a second, with the hub's figures: send settings to any receiver
    behind on them, and an Update that is still waiting to take."""
    h = cfg.get("hub") or {}
    by_name = {p["name"]: p for p in snap.get("paths", [])}
    now = time.time()
    if int(h.get("control_port_old", 0) or 0) and not _closing_old["busy"] \
            and not control_old_waiting(h, by_name):
        _closing_old["busy"] = True
        threading.Thread(target=_close_old_control, daemon=True).start()
    for rx in h.get("receivers", []):
        key, name = rx.get("hub_key"), rx["name"]
        p = by_name.get(name) or {}
        heard = 0 <= p.get("rx_heard_s", -1) <= 10
        # Which tuner it last said it has, kept so the page asks for a
        # symbol rate or a Knucker's bandwidth even while it's off line.
        tun = (p.get("rx_tun") or "")[4:].strip().lower() if heard else ""
        if tun in TUNERS and rx.get("tuner") != tun:
            rx["tuner"] = tun
            with lock:
                save_config(cfg)
        if not key:
            continue
        if heard and p.get("rx_ver"):
            _rx_caps[name] = set(p["rx_ver"].split()[3:])
        rx_wifi_last(name, p)           # noted for wifi_for_owner(), page open or not
        m = rx.get("manage") or {}
        have = _rx_cfg_version(p)
        # A password is kept until the receiver has filed it, which it does on
        # its next 30-second round, not when the settings arrive: anything
        # sent in between (a Test, a new frequency) replaced settings still
        # waiting there, and the password was lost (Justin, 25 Dec 2026).
        wv = rx_wifi_view(p.get("rx_wifi") or "") if heard else None
        filed = (wv["v"] or 0) if wv else have
        if wifi_delivered(rx, filed if heard else None):
            with lock:
                save_config(cfg)
        waiting = [e["v"] for (n, _), e in list(_psk_mem.items()) if n == name]
        if heard and waiting and have is not None and have >= int(m.get("v", 0) or 0) and (filed or 0) < max(waiting) \
                and now - _rx_sent.get(name, now) >= 75:
            # It has had two rounds and still hasn't filed it: send it again.
            with lock:
                m["v"] = max(int(time.time()), int(m.get("v", 0) or 0) + 1)
                save_config(cfg)
        if heard and m.get("freq_khz") and have is not None and have < int(m.get("v", 0) or 0) \
                and now - _rx_sent.get(name, 0) >= 5:
            _rx_sent[name] = now
            hub.send(f"send {name} {_signed(RX_CFG_MAGIC, rx_settings_body(rx), key).hex()}")
            hub.add_log(f"receiver {name}: settings v{m['v']} sent (it has v{have})")
        upd = _rx_update.get(name)
        if upd:
            ver = (p.get("rx_ver") or "")[4:].split(" ")[0] if heard else ""
            stray = 0 <= p.get("rx_stray_s", -1) <= 10
            if ver and ver != upd["from_ver"].split(" ")[0]:
                # Also after it was given up on: a Pi Zero can take longer.
                if not (upd.get("result") or "").startswith("now running"):
                    upd["result"] = f"now running {ver}"
                    hub.add_log(f"receiver {name}: {upd['result']}")
            elif upd.get("result"):
                pass
            elif now >= upd["until"]:
                upd["result"] = (f"sent {upd.get('count', 0)} times, but it still runs {upd['from_ver'] or 'the old version'}: "
                                 "its journal says why (journalctl -u lynx-slave | grep update)" if upd.get("count")
                                 else "never sent: nothing heard from the receiver in 5 minutes, so the hub has nowhere to send it")
                hub.add_log(f"receiver {name}: update {upd['result']}")
            elif (heard or stray) and now - upd.get("sent", 0) >= 10:
                upd["sent"] = now
                upd["count"] = upd.get("count", 0) + 1
                hub.send(f"send {name} {_signed(RX_UPD_MAGIC, {'v': upd['v'], 'cmd': 'update', 'ref': upd['ref']}, key).hex()}")


# ---------------------------------------------------------------- receivers asking to join
# A Remote Rx runs slave/join_hub.py with this hub's address. It asks to
# join on the control port; the hub passes that up here as "@join {json}".
# Each side makes a fresh X25519 key pair, and both show a six-digit code
# worked out from the two public keys. Someone checks the codes match and
# approves it on this page; the receiver's stream name, passphrase, hub key
# and settings then go back encrypted with the key the two sides agreed.
# Anyone can ask; nothing is added until someone approves it here.
JOIN_TTL = 900            # seconds a request is kept after its last packet
JOIN_MAX = 20
_joins = {}               # id -> request
_P25519 = 2 ** 255 - 19


def x25519(k: bytes, u: bytes) -> bytes:
    """RFC 7748, in plain Python: one key agreement per join."""
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n, P = int.from_bytes(k, "little"), _P25519
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = x2 + z2, x2 - z2
        aa, bb = a * a % P, b * b % P
        e = aa - bb
        c, d = x3 + z3, x3 - z3
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def join_code(rx_pub: bytes, hub_pub: bytes) -> str:
    d = hashlib.sha256(b"lynx-join-code" + rx_pub + hub_pub).digest()
    n = int.from_bytes(d[:4], "big") % 1000000
    return f"{n // 1000:03d} {n % 1000:03d}"


def _join_seal(j: dict, plain: bytes) -> dict:
    prk = hmac.new(b"lynx-join-1", j["shared"] + j["rx_pub"] + j["pub"], hashlib.sha256).digest()
    enc = hmac.new(prk, b"enc\x01", hashlib.sha256).digest()
    mac = hmac.new(prk, b"mac\x01", hashlib.sha256).digest()
    nonce = secrets.token_bytes(16)
    stream = b""
    while len(stream) < len(plain):
        stream += hmac.new(enc, nonce + (len(stream) // 32).to_bytes(4, "big"), hashlib.sha256).digest()
    ct = bytes(a ^ b for a, b in zip(plain, stream))
    return {"pub": j["pub"].hex(), "n": nonce.hex(), "ct": ct.hex(),
            "tag": hmac.new(mac, nonce + ct, hashlib.sha256).hexdigest()}


def _join_reply(jid: str, kind: str, body: dict = None) -> None:
    msg = f"LXH1 {kind} {jid}\n" + (json.dumps(body, separators=(",", ":")) if body else "")
    hub.send(f"reply {jid} {msg.encode().hex()}")


def _plain(v, n=40) -> str:
    return re.sub(r"[^A-Za-z0-9 ._:/@+()'-]", "", str(v or ""))[:n]


def handle_join(m: dict) -> None:
    now = time.time()
    for k in [k for k, j in _joins.items() if now - j["last"] > JOIN_TTL]:
        _joins.pop(k)
    jid = str(m.get("id", ""))
    if not re.match(r"^[0-9a-f]{16}$", jid):
        return
    body = json.loads(bytes.fromhex(m.get("body", "")).decode("utf-8", "replace") or "{}")
    rx_pub = bytes.fromhex(str(body.get("pub", "")))
    if len(rx_pub) != 32:
        return
    j = _joins.get(jid)
    if j and j["rx_pub"] != rx_pub:
        return                          # someone else's id: the first key keeps it
    if not j:
        if len(_joins) >= JOIN_MAX:
            return
        member = join_admitted(jid, rx_pub, body, str(m.get("ip", "")))
        if member is False:
            return
        if member is None:
            # Nothing kept, nothing shown. The answer only says "not with that
            # code", so a member's receiver can ask its owner for the right one;
            # each packet is checked afresh, so the same request then gets in.
            if (cfg.get("hub") or {}).get("join_open", True):
                _join_reply(jid, "nocode")
            return
        priv = secrets.token_bytes(32)
        pub = x25519(priv, (9).to_bytes(32, "little"))
        def num(k):
            try:
                return int(body.get(k)) if body.get(k) not in (None, "") else None
            except (TypeError, ValueError):
                return None
        j = _joins[jid] = {
            "id": jid, "rx_pub": rx_pub, "pub": pub, "shared": x25519(priv, rx_pub), "auth": str(body.get("auth", ""))[:64],
            "code": join_code(rx_pub, pub), "first": now, "state": "waiting",
            "host": _plain(body.get("host")), "name": _plain(body.get("name")),
            "locator": _plain(body.get("locator"), 10), "had": _plain(body.get("had")),
            "freq_khz": num("freq_khz"), "sr": num("sr"), "srt_latency": num("srt_latency"),
            "owner": member,
            "tuner": t if (t := str(body.get("tuner", "")).lower()) in TUNERS else ""}
        hub.add_log(f"a receiver at {m.get('ip')} ({j['host'] or '?'}) asks to join: code {j['code']}")
        _join_identify(j)
    j["last"], j["ip"] = now, str(m.get("ip", ""))
    if j["state"] == "approved":
        rx = next((r for r in (cfg.get("hub") or {}).get("receivers", []) if r.get("name") == j["rx"]), None)
        if not rx:
            return
        h = cfg.get("hub") or {}
        w = {"hub_name": rx["name"], "srt_passphrase": rx["passphrase"], "hub_key": rx.get("hub_key", ""),
             "hub_host": str(h.get("public_host", "") or ""),
             "srt_port": rx_own_port(h, rx) or int(h.get("rx_port", 0) or 0),
             "control_port": int(h.get("control_port", 0) or 0),
             "settings": rx_settings_body(rx) if (rx.get("manage") or {}).get("freq_khz") else {}}
        sealed = _join_seal(j, json.dumps(w).encode())
        if j.get("auth_key"):           # proves to the receiver this is the hub that gave it its key
            sealed["auth"] = hmac.new(j["auth_key"].encode(), "\n".join(
                ("lynx-join-hub", jid, j["rx_pub"].hex() + j["pub"].hex())).encode(), hashlib.sha256).hexdigest()
        _join_reply(jid, "welcome", sealed)
        if not j.get("sent"):
            j["sent"] = now
            hub.add_log(f"receiver {rx['name']}: joined from {j['ip']}")
    elif j["state"] == "refused":
        _join_reply(jid, "refused")
    else:
        _join_reply(jid, "wait", {"pub": j["pub"].hex()})


JOIN_PER_IP = 3


def make_join_code(ip: str, port: int) -> str:
    """The members' joining code, the "Enigma code" (Justin, 22 Dec 2026):
    where this hub is and the proof of membership in one, the same as
    make_join_code in the receiver's join_hub.py. 20 bytes: version 1, IPv4
    address, control port, 96 random bits, first byte of sha256 of those 19;
    35 letters A-Z (base 26) in groups of five."""
    b = bytes([1]) + socket.inet_aton(ip) + int(port).to_bytes(2, "big") + secrets.token_bytes(12)
    b += hashlib.sha256(b).digest()[:1]
    n, out = int.from_bytes(b, "big"), ""
    for _ in range(35):
        n, d = divmod(n, 26)
        out = chr(65 + d) + out
    return " ".join(out[i:i + 5] for i in range(0, 35, 5))


def read_join_code(text: str):
    c = norm_join_code(text)
    if len(c) != 35 or not re.match(r"^[A-Z]+$", c):
        return None
    n = 0
    for ch in c:
        n = n * 26 + ord(ch) - 65
    if n >> 160:
        return None
    b = n.to_bytes(20, "big")
    if b[0] != 1 or hashlib.sha256(b[:19]).digest()[:1] != b[19:]:
        return None
    return socket.inet_ntoa(b[1:5]), int.from_bytes(b[5:7], "big")


def norm_join_code(c) -> str:
    """As typed or as printed: case, spaces and dashes don't matter."""
    return re.sub(r"[\s-]", "", str(c or "")).upper()
_join_dropped = {"n": 0, "since": time.time()}   # requests ignored, for the page


def member_codes(h: dict) -> list:
    """The Enigma codes in use: one per member, each tied to that member's
    callsign on this page (Justin, 22 Dec 2026: "the hub could identify the
    user automatically"), plus the one shared code of v0.29.1 if still set
    (no callsign). The callsign is never in the code itself: it is looked up
    from which code the receiver proves it knows, so nobody can turn their
    code into another member's."""
    out = [(norm_join_code(e.get("code")), str(e.get("call", "") or "").upper())
           for e in h.get("member_codes") or [] if e.get("code")]
    if h.get("join_code"):
        out.append((norm_join_code(h["join_code"]), ""))
    return out


def join_admitted(jid: str, rx_pub: bytes, body: dict, ip: str):
    """None if not admitted, False if the code is good but its address has
    too many requests waiting already, else the callsign of the member whose code it
    proved ("" for a hub-key rejoin or the shared code).
    Only BATC members' receivers may ask (Justin, 22 Dec 2026: "I don't
    want thousands of random receiver requests"). A receiver that already
    holds a hub key this page gave out may always ask (it is let back in by
    itself); any other must prove it knows a member's Enigma code, and
    only while new receivers are allowed. The rest are ignored, unanswered."""
    h = cfg.get("hub") or {}
    auth = str(body.get("auth", ""))
    if re.match(r"^[0-9a-f]{64}$", auth):
        msg = "\n".join(("lynx-join-auth", jid, rx_pub.hex())).encode()
        keys = [k for rx in h.get("receivers", []) for k in [rx.get("hub_key")] + list(rx.get("prev_hub_keys") or []) if k]
        keys += [e["key"] for e in h.get("retired_keys", [])]
        if any(hmac.compare_digest(hmac.new(k.encode(), msg, hashlib.sha256).hexdigest(), auth) for k in keys):
            return ""
    who = None
    if h.get("join_open", True):
        msg = "\n".join(("lynx-join-member", jid, rx_pub.hex())).encode()
        proof = str(body.get("member", ""))
        for code, call in member_codes(h):
            if hmac.compare_digest(hmac.new(code.encode(), msg, hashlib.sha256).hexdigest(), proof):
                who = call
                break
    if who is not None and sum(1 for j in _joins.values() if j.get("ip") == ip) >= JOIN_PER_IP:
        return False                    # a good code, but that address has enough waiting: no answer, it asks again
    if who is None:
        if time.time() - _join_dropped["since"] > 3600:
            _join_dropped.update(n=0, since=time.time())
        _join_dropped["n"] += 1
    return who


def _join_identify(j: dict) -> None:
    """A request signed with a hub key this page gave out: which receiver
    it is. One that holds its receiver's key, current or replaced, is let
    back in by itself with that receiver's details as they are now; one
    holding a deleted receiver's key waits for Approve, marked as such."""
    if not re.match(r"^[0-9a-f]{64}$", j["auth"]):
        return
    msg = "\n".join(("lynx-join-auth", j["id"], j["rx_pub"].hex())).encode()
    ok = lambda k: hmac.compare_digest(hmac.new(k.encode(), msg, hashlib.sha256).hexdigest(), j["auth"])
    h = cfg.get("hub") or {}
    for rx in h.get("receivers", []):
        for k in [rx.get("hub_key")] + list(rx.get("prev_hub_keys") or []):
            if k and ok(k):
                j["auth_key"], j["state"], j["rx"], j["verified"] = k, "approved", rx["name"], rx["name"]
                hub.add_log(f"receiver {rx['name']}: asked to join again with its "
                            f"{'hub key' if k == rx.get('hub_key') else 'previous hub key'}: let back in")
                return
    for e in h.get("retired_keys", []):
        if ok(e["key"]):
            j["auth_key"], j["former"] = e["key"], e["name"]
            hub.add_log(f"a receiver holding deleted {e['name']}'s hub key asks to join: approve it on the dashboard")
            return


def joins_view() -> list:
    now = time.time()
    out = []
    for j in sorted(_joins.values(), key=lambda j: j["first"]):
        if now - j["last"] > JOIN_TTL or j["state"] == "refused":
            continue
        if j["state"] == "approved" and now - j["last"] > 60:
            continue                    # it has what it needs, and stopped asking
        out.append({**{k: j.get(k) for k in ("id", "code", "state", "host", "name", "locator", "had",
                                             "freq_khz", "sr", "ip", "rx", "verified", "former", "owner", "tuner")},
                    "former_owner": next((e.get("owner", "") for e in (cfg.get("hub") or {}).get("retired_keys", [])
                                          if e.get("name") == j.get("former")), "") if j.get("former") else "",
                    "waiting_s": int(now - j["first"]), "heard_s": int(now - j["last"]),
                    "auto_name": member_rx_name(cfg.get("hub") or {}, j["owner"], j.get("former") or "")
                    if j.get("owner") else "",
                    "replace_choices": member_rx_choices(cfg.get("hub") or {}, j["owner"])
                    if j.get("owner") and not j.get("former") else []})
    return out


CALL_RE = re.compile(r"^[A-Z0-9]{1,4}[0-9][A-Z0-9/]{0,8}$")
LOC_RE = re.compile(r"^[A-R]{2}[0-9]{2}[A-X]{2}$")


def member_rx_name(h: dict, owner: str, former: str = "") -> str:
    """The name the hub gives a member's receiver (Justin, 22 Dec 2026: only
    the town and locator are the member's): rx-CALL for the first, then
    rx-CALL-2, -3... A name is never given to a second receiver: not one in
    use, not one of a deleted receiver whose key is still remembered. A
    deleted receiver coming back with its old key gets its old name back."""
    if former:
        return former
    base = "rx-" + re.sub(r"[^a-z0-9]+", "-", owner.lower()).strip("-")
    taken = {r.get("name") for r in h.get("receivers", [])} | {e.get("name") for e in h.get("retired_keys", [])} \
        | {st.get("name") for st in h.get("streams", [])} | {h.get("local_stream")}
    n = 1
    while (base if n == 1 else f"{base}-{n}") in taken:
        n += 1
    return base if n == 1 else f"{base}-{n}"


def member_rx_choices(h: dict, owner: str) -> list:
    """Names a member's new card may take over instead of a new one: their
    receivers here, and their deleted ones whose keys are still remembered
    (a re-flashed card replacing one, so rx-g8ytz needn't become -3)."""
    base = "rx-" + re.sub(r"[^a-z0-9]+", "-", owner.lower()).strip("-")
    mine = lambda n, o: (o or "").upper() == owner.upper() or (not o and (n == base or str(n).startswith(base + "-")))
    names = [r["name"] for r in h.get("receivers", []) if mine(r.get("name"), r.get("owner"))]
    names += [e["name"] for e in h.get("retired_keys", []) if mine(e.get("name"), e.get("owner")) and e["name"] not in names]
    return list(dict.fromkeys(names))


def forget_retired(name: str) -> int:
    """Forget a deleted receiver for good: its remembered keys go, so it can
    no longer prove itself, and its name is free to be given again."""
    with lock:
        h = cfg.get("hub") or {}
        before = len(h.get("retired_keys") or [])
        h["retired_keys"] = [e for e in h.get("retired_keys") or [] if e.get("name") != name]
        if not h["retired_keys"]:
            h.pop("retired_keys", None)
        n = before - len(h.get("retired_keys") or [])
        if n:
            save_config(cfg)
    if n:
        hub.add_log(f"receiver {name}: forgotten for good (its name is free again)")
    return n


def approve_join(jid: str, a: dict) -> str:
    """Add the receiver (or give an existing one new secrets) and let it in."""
    j = _joins.get(jid)
    if not j or time.time() - j["last"] > JOIN_TTL:
        raise ValueError("that request has gone: run the join command on the receiver again")
    new = json.loads(json.dumps(cfg))
    h = new.setdefault("hub", {})
    replaces = str(a.get("replaces", "") or "").strip()
    if j.get("owner") and replaces:
        if replaces not in member_rx_choices(h, j["owner"]):
            raise ValueError(f"{replaces} isn't one of {j['owner']}'s receivers")
        name = replaces
    elif j.get("owner"):
        name = member_rx_name(h, j["owner"], j.get("former") or "")
    elif j.get("former") and not a.get("name"):      # from Lynx Control: a deleted one comes back as it was
        name = j["former"]
        a = {**a, "owner": next((e.get("owner") for e in h.get("retired_keys", []) if e.get("name") == name and e.get("owner")), "")}
    else:
        name = str(a.get("name", "")).strip()
    if not ID_RE.match(name):
        raise ValueError("stream name: lower case letters, digits, - or _")
    if not int(h.get("control_port", 0) or 0) or not int(h.get("rx_port", 0) or 0):
        raise ValueError("set the receivers' port and control port first")
    rxs = h.setdefault("receivers", [])
    rx = next((r for r in rxs if r.get("name") == name), None)
    if rx is None:
        rx = {"name": name, "max": 0}
        rxs.append(rx)
    rx["label"] = str(a.get("label", rx.get("label", "")) or "")[:60]
    # Its owner's callsign: given once, here, and fixed from then on (later
    # it comes from the owner's BATC login).
    owner = str(j.get("owner") or a.get("owner", "") or rx.get("owner", "") or "").strip().upper()
    if not CALL_RE.match(owner):
        raise ValueError("owner: the owner's callsign, such as G8YTZ")
    if rx.get("owner") and rx["owner"] != owner:
        raise ValueError(f"{name} belongs to {rx['owner']}: give this receiver a name of its own")
    rx["owner"] = rx.get("owner") or owner
    rx["passphrase"] = secrets.token_hex(12)
    rx["hub_key"] = secrets.token_hex(16)
    m = rx.get("manage") or {}
    for k in ("freq_khz", "sr", "srt_latency"):
        v = a.get(k, m.get(k) if m.get(k) not in (None, "", 0) else j.get(k))
        m[k] = int(v) if v not in (None, "") else (None if k == "srt_latency" else 0)
    # "name" in the request is the stream name; the name on panels is the site's
    m["name"] = str(a.get("site_name", m.get("name") or j.get("name") or "") or "")[:40]
    m["locator"] = str(a.get("locator", m.get("locator") or j.get("locator") or "") or "").strip().upper()[:6]
    if not m["freq_khz"] or not m["sr"]:
        raise ValueError("give it a frequency and symbol rate")
    rx["manage"] = m
    if j.get("tuner"):
        rx["tuner"] = j["tuner"]
    if a.get("by"):                     # from Lynx Control: an open dashboard doesn't have this receiver
        h["codes_v"] = int(h.get("codes_v", 0) or 0) + 1
    apply_config(new)
    if replaces:
        forget_retired(name)            # its old card's keys: this card has the name now
    j["state"], j["rx"] = "approved", name
    hub.add_log(f"receiver {name}: approved to join (code {j['code']})" + (f" by {a['by']}" if a.get("by") else ""))
    return name


hub = Hub()


def apply_hub(old: dict, new: dict) -> None:
    """Start, stop, restart or reload the hub after a config change. A reload
    keeps every viewer connected; only a new port or latency needs a restart."""
    if not new.get("enabled"):
        if hub.want:
            hub.stop()
        return
    if not hub.want or not (hub.thread and hub.thread.is_alive()):
        hub.start()                 # also after a failed build: try again
        return
    if (old.get("port") != new.get("port") or old.get("latency_ms") != new.get("latency_ms")
            or not old.get("enabled")):
        hub.restart()
    elif old != new:
        write_hub_conf(new)
        hub.send("reload")


def ensure_output(o: dict) -> Supervised:
    oid = o["id"]
    if oid not in outputs:
        outputs[oid] = Supervised(oid, o["name"], lambda oid=oid: output_cmd(oid))
    outputs[oid].name = o["name"]
    return outputs[oid]


def apply_config(new: dict) -> None:
    global cfg
    validate(new)
    check_fresh(cfg.get("hub") or {}, new.get("hub") or {})
    keep_old_keys(cfg.get("hub") or {}, new.get("hub") or {})
    keep_old_control(cfg.get("hub") or {}, new.get("hub") or {})
    keep_owners(cfg.get("hub") or {}, new.get("hub") or {})
    check_join_code(cfg.get("hub") or {}, new.get("hub") or {})
    typed = wifi_secrets_in(cfg.get("hub") or {}, new.get("hub") or {})
    keep_owner_tuning(cfg.get("hub") or {}, new.get("hub") or {})
    keep_owner_wifi(cfg.get("hub") or {}, new.get("hub") or {}, typed)
    stamp_receivers(cfg.get("hub") or {}, new.get("hub") or {})
    by = {r.get("name"): r for r in (new.get("hub") or {}).get("receivers", [])}
    for name, ssid, psk in typed:
        _psk_mem[(name, ssid)] = {"psk": psk, "v": int(((by.get(name) or {}).get("manage") or {}).get("v", 0) or 0),
                                  "until": time.time() + WIFI_PSK_TTL}
    with lock:
        old = cfg
        cfg = new
        save_config(new)
    ingest.name = new["input"].get("name") or "Input"
    input_changed = (old.get("input") != new["input"] or
                     old.get("tsp", "") != new.get("tsp", ""))
    # an output's port is its position in the list: a new order moves them all
    layout_changed = input_changed or ([o["id"] for o in old.get("outputs", [])]
                                       != [o["id"] for o in new["outputs"]])
    update_targets()
    new_ids = {o["id"] for o in new["outputs"]}
    for oid in list(outputs):
        if oid not in new_ids:
            outputs.pop(oid).stop()
    old_by_id = {o["id"]: o for o in old.get("outputs", [])}
    for o in new["outputs"]:
        p = ensure_output(o)
        if not o.get("enabled"):
            p.stop()
        elif not p.want:
            p.start()
        elif layout_changed or old_by_id.get(o["id"]) != o:
            p.restart()
    if input_changed:
        ingest.restart()
    if old.get("snmp") != new.get("snmp"):
        start_snmp()
    if (old.get("hub") or {}) != (new.get("hub") or {}):
        apply_hub(old.get("hub") or {}, new.get("hub") or {})


def set_enabled(oid: str, enabled: bool) -> None:
    with lock:
        find_output(oid)["enabled"] = enabled
        save_config(cfg)


# ---------------------------------------------------------------- self-update

_update_cache = {"checked": 0.0, "latest": None, "error": None}


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v or "0"))


def _fetch(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"Lynx-Edge/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def check_update(force: bool = False) -> dict:
    now = time.time()
    if force or now - _update_cache["checked"] > 600:
        try:
            # A fresh copy, not one GitHub's cache kept for five minutes.
            src = _fetch(cfg.get("update_version_url") or _raw(f"lynx_edge.py?t={int(now)}")).decode("utf-8", "replace")
            m = re.search(r'^VERSION = "([^"]+)"', src, re.M)
            _update_cache.update(latest=m.group(1) if m else None, error=None if m else "no version found")
        except Exception as e:
            _update_cache.update(error=str(e))
        _update_cache["checked"] = now
    latest = _update_cache["latest"]
    return {"current": VERSION, "latest": latest, "error": _update_cache["error"], "branch": update_branch(),
            "available": bool(latest) and _vtuple(latest) > _vtuple(VERSION)}


def udp_buffer_low() -> bool:
    """True on Linux when the kernel caps socket buffers below the 4 MB the
    copies and re-encodes ask for (net.core.rmem_max as shipped: about
    200 kB). An Update can't change it (the service isn't root), so the page
    says how; the installer sets it (Honywood, 7 Dec 2026)."""
    try:
        with open("/proc/sys/net/core/rmem_max") as f:
            return int(f.read().strip()) < 4194304
    except (OSError, ValueError):
        return False                      # not Linux


def apply_update() -> str:
    data = _fetch(cfg.get("update_zip_url") or
                  f"https://github.com/G8YTZ/Lynx-Edge/archive/refs/heads/{update_branch()}.zip", timeout=60)
    z = zipfile.ZipFile(io.BytesIO(data))
    root = z.namelist()[0].split("/")[0]
    new = {}
    for name in UPDATE_FILES:
        try:
            new[name] = z.read(f"{root}/{name}")
        except KeyError:
            pass
    if "lynx_edge.py" not in new or "index.html" not in new:
        raise ValueError("download doesn't contain Lynx-Edge")
    code = new["lynx_edge.py"].decode("utf-8")
    compile(code, "lynx_edge.py", "exec")          # refuse anything that won't even compile
    m = re.search(r'^VERSION = "([^"]+)"', code, re.M)
    new_version = m.group(1) if m else "?"
    backup = BASE / "backup" / f"v{VERSION}"
    backup.mkdir(parents=True, exist_ok=True)
    for name, content in new.items():
        target = BASE / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            (backup / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, backup / name)
        tmp = target.with_suffix(target.suffix + ".new")
        tmp.write_bytes(content)
        os.replace(tmp, target)
    return new_version


def restart_self(delay: float = 1.5) -> None:
    """Stop everything and exit: the service manager (NSSM or systemd) starts us again."""
    def _go():
        time.sleep(delay)
        for p in list(outputs.values()):
            p.want = False
            p._kill()
        ingest.want = False
        ingest._kill()
        hub.want = False
        hub._kill()
        os._exit(75)
    threading.Thread(target=_go, daemon=True).start()


# ---------------------------------------------------------------- SNMP

# SNMP v1/v2c responder: read-only, Get, GetNext and GetBulk, standard library
# only. Built in because Windows has no Net-SNMP to plug into (Lynx-Tx uses
# snmpd pass_persist), and one file keeps the self-update simple.

# BER

INTEGER, OCTETS, NULL, OID, SEQ = 0x02, 0x04, 0x05, 0x06, 0x30
COUNTER32, GAUGE32, TIMETICKS = 0x41, 0x42, 0x43
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, GETBULK = 0xA0, 0xA1, 0xA2, 0xA5

TYPES = {"integer": INTEGER, "string": OCTETS, "counter": COUNTER32,
         "gauge": GAUGE32, "timeticks": TIMETICKS}


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def enc_int(tag: int, v: int) -> bytes:
    v = int(v)
    if tag == INTEGER:
        n = max(1, (v + (v < 0)).bit_length() // 8 + 1)
        return tlv(tag, v.to_bytes(n, "big", signed=True))
    v &= 0xFFFFFFFF                              # Counter32 / Gauge32 / TimeTicks
    return tlv(tag, v.to_bytes(max(1, v.bit_length() // 8 + 1), "big"))


def enc_oid(oid: tuple) -> bytes:
    body = bytearray([40 * oid[0] + oid[1]])
    for sub in oid[2:]:
        chunk = [sub & 0x7F]
        sub >>= 7
        while sub:
            chunk.append(0x80 | (sub & 0x7F))
            sub >>= 7
        body += bytes(reversed(chunk))
    return tlv(OID, bytes(body))


def enc_value(kind: str, v) -> bytes:
    tag = TYPES[kind]
    if tag == OCTETS:
        return tlv(OCTETS, str(v).encode("utf-8")[:255])
    return enc_int(tag, v)


def dec(buf: bytes, i: int):
    """(tag, body, next index)"""
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, buf[i:i + n], i + n


def dec_seq(body: bytes) -> list:
    out, i = [], 0
    while i < len(body):
        tag, b, i = dec(body, i)
        out.append((tag, b))
    return out


def dec_oid(b: bytes) -> tuple:
    oid = [b[0] // 40, b[0] % 40]
    v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            oid.append(v)
            v = 0
    return tuple(oid)



class SnmpAgent:
    """values(): {oid tuple: (kind, value)}, called at most every `cache` s."""

    def __init__(self, values, community="public", host="0.0.0.0", port=161, cache=2.0):
        self.values_fn, self.community = values, community.encode()
        self.host, self.port, self.cache = host, int(port), cache
        self._t, self._v, self._keys = 0.0, {}, []
        self.sock, self.error, self.requests = None, None, 0

    def start(self) -> bool:
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind((self.host, self.port))
        except OSError as e:
            self.error = f"cannot listen on UDP {self.port}: {e}"
            return False
        threading.Thread(target=self._serve, name="snmp", daemon=True).start()
        return True

    def stop(self) -> None:
        s, self.sock = self.sock, None
        if s:
            s.close()

    def _table(self):
        if time.time() - self._t > self.cache:
            try:
                self._v = self.values_fn()
            except Exception as e:          # never let a status hiccup kill the agent
                self.error = f"values: {e}"
            self._keys = sorted(self._v)
            self._t = time.time()
        return self._v, self._keys

    def _serve(self) -> None:
        sock = self.sock                     # stop() clears self.sock; keep our own
        while self.sock is sock:
            try:
                data, addr = sock.recvfrom(65535)
            except OSError:
                break
            try:
                reply = self.handle(data)
            except Exception:
                reply = None                 # malformed packet: ignore, as agents do
            if reply:
                try:
                    sock.sendto(reply, addr)
                except OSError:
                    pass

    def _next(self, keys, oid):
        lo, hi = 0, len(keys)
        while lo < hi:
            mid = (lo + hi) // 2
            if keys[mid] <= oid:
                lo = mid + 1
            else:
                hi = mid
        return keys[lo] if lo < len(keys) else None

    def handle(self, data: bytes):
        tag, body, _ = dec(data, 0)
        if tag != SEQ:
            return None
        parts = dec_seq(body)
        version = int.from_bytes(parts[0][1], "big")
        if version not in (0, 1) or parts[1][1] != self.community:
            return None                      # wrong community: silence, like snmpd
        pdu_tag, pdu = parts[2]
        f = dec_seq(pdu)
        reqid = f[0][1]
        a = int.from_bytes(f[1][1], "big", signed=True)
        b = int.from_bytes(f[2][1], "big", signed=True)
        oids = [dec_oid(dec_seq(vb)[0][1]) for _, vb in dec_seq(f[3][1])]
        if pdu_tag == GETBULK and version == 0:
            return None
        self.requests += 1
        values, keys = self._table()
        out, err, err_index = [], 0, 0

        def get(oid):
            return values.get(oid)

        if pdu_tag == GET:
            for n, oid in enumerate(oids, 1):
                v = get(oid)
                if v:
                    out.append((oid, enc_value(*v)))
                elif version == 0:
                    err, err_index = 2, n    # noSuchName
                    break
                else:
                    tag = NO_SUCH_INSTANCE if oid[:-1] in {k[:-1] for k in keys} else NO_SUCH_OBJECT
                    out.append((oid, bytes([tag, 0])))
        elif pdu_tag == GETNEXT:
            for n, oid in enumerate(oids, 1):
                nxt = self._next(keys, oid)
                if nxt:
                    out.append((nxt, enc_value(*values[nxt])))
                elif version == 0:
                    err, err_index = 2, n
                    break
                else:
                    out.append((oid, bytes([END_OF_MIB, 0])))
        elif pdu_tag == GETBULK:
            non_rep, max_rep = max(0, a), max(0, min(b, 50))
            for oid in oids[:non_rep]:
                nxt = self._next(keys, oid)
                out.append((nxt, enc_value(*values[nxt])) if nxt else (oid, bytes([END_OF_MIB, 0])))
            cur = list(oids[non_rep:])
            for _ in range(max_rep):
                if not cur:
                    break
                row, done = [], True
                for k, oid in enumerate(cur):
                    nxt = self._next(keys, oid) if oid else None
                    if nxt:
                        row.append((nxt, enc_value(*values[nxt])))
                        cur[k], done = nxt, False
                    else:
                        row.append((oid or oids[non_rep + k], bytes([END_OF_MIB, 0])))
                        cur[k] = None
                out += row
                if done:
                    break
        else:
            return None

        if err:                              # v1 error: echo the request's bindings
            out = [(oid, tlv(NULL, b"")) for oid in oids]
        vbs = b"".join(tlv(SEQ, enc_oid(o) + v) for o, v in out)
        pdu_out = tlv(RESPONSE, tlv(INTEGER, reqid) + enc_int(INTEGER, err)
                      + enc_int(INTEGER, err_index) + tlv(SEQ, vbs))
        return tlv(SEQ, enc_int(INTEGER, version) + tlv(OCTETS, self.community) + pdu_out)


SNMP_BASE = (1, 3, 6, 1, 4, 1, 8072, 9999, 1, 4)     # lynxEdge in mibs/LYNX-MIB.txt
STATE_NUM = {"live": 1, "waiting": 2, "retrying": 3, "stopped": 4}
snmp_agent = None


def snmp_values() -> dict:
    """lynxEdge's objects, from the same status the dashboard shows."""
    st = api_status()
    inp, outs = st["input"], st["outputs"]
    b = SNMP_BASE
    try:
        free_mb = shutil.disk_usage(BASE).free // (1024 * 1024)
    except OSError:
        free_mb = 0
    enabled = [o for o in outs if o["enabled"]]
    v = {
        b + (1, 0): ("integer", STATE_NUM.get(inp["state"], 3)),
        b + (2, 0): ("gauge", round(st["data"]["in_mbps"] * 1000)),
        b + (3, 0): ("counter", inp["restarts"]),
        b + (4, 0): ("gauge", inp["uptime"]),
        b + (5, 0): ("gauge", len(outs)),
        b + (6, 0): ("gauge", sum(1 for o in outs if o["state"] == "live")),
        b + (7, 0): ("gauge", round(st["data"]["out_mbps"] * 1000)),
        b + (8, 0): ("gauge", round(st["data"]["uplink_mbps"] * 1000)),
        b + (9, 0): ("string", VERSION),
        b + (10, 0): ("gauge", int(time.time() - STARTED)),
        b + (11, 0): ("gauge", free_mb),
        b + (12, 0): ("gauge", sum(1 for o in enabled if o["state"] != "live")),
    }
    for n, o in enumerate(outs, 1):
        row = {1: ("integer", n), 2: ("string", o["name"]), 3: ("string", o["key"]),
               4: ("string", o["type"]), 5: ("integer", STATE_NUM.get(o["state"], 3)),
               6: ("gauge", round(kbps_of(o["bitrate"])) if o["state"] == "live" else 0),
               7: ("counter", o["restarts"]), 8: ("gauge", o["uptime"]),
               9: ("integer", 1 if o["enabled"] else 2)}
        for col, val in row.items():
            v[b + (20, 1, col, n)] = val
    try:
        v.update(snmp_box_values(b))
    except Exception as e:                 # never let the box view stop the agent answering
        ingest.add_log(f"SNMP box view: {e}")
    return v


_sib_cache: dict = {}


def box_feeds() -> list:
    """Every Lynx-Edge on this box with its status, in tab order: this one's
    from here, the others' from their own /api/status (kept 3 s, so a walk
    asks each once). One SNMP agent then shows the whole box (Justin, 7 Dec
    2026: "One SNMP MIB showing everything going on")."""
    out = []
    for i in instances():
        if i["self"]:
            out.append((i, api_status()))
            continue
        hit = _sib_cache.get(i["port"])
        if hit and time.time() - hit[0] < 3:
            out.append((i, hit[1]))
            continue
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{i['port']}/api/status", timeout=1.5) as r:
                st = json.loads(r.read())
        except (OSError, ValueError):
            st = None                      # not answering: its rows say so
        _sib_cache[i["port"]] = (time.time(), st)
        out.append((i, st))
    return out


def snmp_box_values(b: tuple) -> dict:
    """The box-wide objects: a row per feed, every output of every feed, and
    Public viewing with a row per stream, wherever on the box the hub runs."""
    v = {}
    feeds = box_feeds() or [({"label": cfg.get("edge_label", "Lynx-Edge"), "port": cfg.get("http_port", 8081)},
                             api_status())]
    feeds_down = outs_down = 0
    hub_view = None
    for f, (inst, st) in enumerate(feeds, 1):
        label = inst["label"]
        if not st:
            feeds_down += 1
            row = {1: ("integer", f), 2: ("string", label), 3: ("integer", 3), 4: ("gauge", 0),
                   5: ("counter", 0), 6: ("gauge", 0), 7: ("gauge", 0), 8: ("gauge", 0), 9: ("gauge", 0),
                   10: ("gauge", 0), 11: ("string", "not answering"), 12: ("integer", inst["port"])}
            for col, val in row.items():
                v[b + (30, 1, col, f)] = val
            continue
        inp, outs = st["input"], st["outputs"]
        down = sum(1 for o in outs if o["enabled"] and o["state"] != "live")
        outs_down += down
        if inp["state"] != "live":
            feeds_down += 1
        row = {1: ("integer", f), 2: ("string", label), 3: ("integer", STATE_NUM.get(inp["state"], 3)),
               4: ("gauge", round(st["data"]["in_mbps"] * 1000)), 5: ("counter", inp["restarts"]),
               6: ("gauge", inp["uptime"] or 0), 7: ("gauge", len(outs)),
               8: ("gauge", sum(1 for o in outs if o["state"] == "live")), 9: ("gauge", down),
               10: ("gauge", round(st["data"]["out_mbps"] * 1000)), 11: ("string", st.get("version", "")),
               12: ("integer", inst["port"])}
        for col, val in row.items():
            v[b + (30, 1, col, f)] = val
        for n, o in enumerate(outs, 1):
            orow = {1: ("integer", f), 2: ("integer", n), 3: ("string", label), 4: ("string", o["name"]),
                    5: ("string", o["key"]), 6: ("string", o["type"]),
                    7: ("integer", STATE_NUM.get(o["state"], 3)),
                    8: ("gauge", round(kbps_of(o["bitrate"])) if o["state"] == "live" else 0),
                    9: ("counter", o["restarts"]), 10: ("gauge", o["uptime"] or 0),
                    11: ("integer", 1 if o["enabled"] else 2)}
            for col, val in orow.items():
                v[b + (31, 1, col, f, n)] = val
        pv = st.get("hub") or {}
        if pv.get("enabled") and hub_view is None:
            hub_view = pv
    v[b + (13, 0)] = ("gauge", len(feeds))
    v[b + (14, 0)] = ("gauge", feeds_down)
    v[b + (15, 0)] = ("gauge", outs_down)
    pv = hub_view or {}
    streams = pv.get("streams", [])
    v[b + (40, 0)] = ("integer", STATE_NUM.get(pv.get("state", "stopped"), 4) if pv else 4)
    v[b + (41, 0)] = ("gauge", pv.get("viewers", 0))
    v[b + (42, 0)] = ("gauge", pv.get("max_viewers", 0))
    v[b + (43, 0)] = ("gauge", len(streams))
    v[b + (44, 0)] = ("gauge", sum(1 for x in streams if x["on_air"]))
    v[b + (45, 0)] = ("gauge", round(pv.get("out_mbps", 0) * 1000))
    v[b + (46, 0)] = ("gauge", pv.get("blocked", 0))
    for n, x in enumerate(streams, 1):
        srow = {1: ("integer", n), 2: ("string", x["name"]), 3: ("integer", 1 if x["on_air"] else 2),
                4: ("gauge", len(x["viewers"])), 5: ("gauge", x.get("max", 0)),
                6: ("gauge", round(x.get("in_kbps", 0))), 7: ("string", x.get("source", ""))}
        for col, val in srow.items():
            v[b + (50, 1, col, n)] = val
    return v


def snmp_status() -> dict:
    s = cfg.get("snmp") or {}
    return {"enabled": bool(s.get("enabled")), "port": int(s.get("port", 161)),
            "error": snmp_agent.error if snmp_agent else None,
            "requests": snmp_agent.requests if snmp_agent else 0}


def start_snmp() -> None:
    """(Re)start the agent to match cfg["snmp"]."""
    global snmp_agent
    if snmp_agent:
        snmp_agent.stop()
        snmp_agent = None
    s = cfg.get("snmp") or {}
    if not s.get("enabled"):
        return
    snmp_agent = SnmpAgent(snmp_values, community=s.get("community") or "public",
                            host=s.get("host") or "0.0.0.0", port=int(s.get("port", 161)))
    if not snmp_agent.start():
        ingest.add_log(f"SNMP: {snmp_agent.error}")


# ---------------------------------------------------------------- web

@asynccontextmanager
async def lifespan(_app):
    global meter
    meter = Fanout(METER_PORT)
    meter.on_change = _stream_changed
    update_targets()
    ingest.name = cfg["input"].get("name") or "Input"
    ingest.start()
    for o in cfg["outputs"]:
        p = ensure_output(o)
        if o.get("enabled"):
            p.start()
    start_snmp()
    if (cfg.get("hub") or {}).get("enabled"):
        hub.start()
    yield
    if snmp_agent:
        snmp_agent.stop()
    hub.stop()
    for p in list(outputs.values()):
        p.stop()
    ingest.stop()


app = FastAPI(title="Lynx-Edge", version=VERSION, lifespan=lifespan)


# The page has no accounts, and from it every receiver's passphrase and hub
# key can be read. So from any machine but this one it can be closed by a
# password (Config: Page password), and a hub can answer this machine only
# (Config: Page answers), which an SSH tunnel to localhost still reaches.
# This machine itself is never asked: the tunnel, and other Lynx-Edge boxes
# on it, come from loopback.
def _page_allowed(request: Request) -> bool:
    pw = cfg.get("http_password")
    if not pw:
        return True
    host = request.client.host if request.client else ""
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("basic "):
        return False
    seen = hashlib.sha256((pw["hash"] + auth).encode()).hexdigest()
    if _page_ok.get(seen, 0) > time.time():
        return True                     # checked lately: the page asks every second
    try:
        given = base64.b64decode(auth[6:]).decode("utf-8", "replace").split(":", 1)[-1]
    except ValueError:
        return False
    h = hashlib.pbkdf2_hmac("sha256", given.encode(), bytes.fromhex(pw["salt"]), 200_000).hex()
    if not hmac.compare_digest(h, pw["hash"]):
        return False
    if len(_page_ok) > 50:
        _page_ok.clear()
    _page_ok[seen] = time.time() + 600
    return True


_page_ok = {}


@app.middleware("http")
async def page_password(request: Request, call_next):
    if not _page_allowed(request):
        await asyncio.sleep(0.5)        # slows guessing
        return Response("Lynx-Edge: password needed", status_code=401,
                        headers={"WWW-Authenticate": 'Basic realm="Lynx-Edge"'})
    return await call_next(request)


@app.get("/")
def index():
    return FileResponse(BASE / "index.html", headers={"Cache-Control": "no-store"})


def stream_media() -> dict:
    """What the stream carries: codecs and programmes from the fan-out's PMT
    reading, with the picture size and sound layout from any ffmpeg output
    that has decoded it."""
    m = meter.media() if meter else {}
    for p in list(outputs.values()):
        fin = p.media.get("in", {})
        if "video" in m and fin.get("video", {}).get("codec") == m["video"]["codec"]:
            m["video"] = dict(fin["video"])
        if "audio" in m and fin.get("audio", {}).get("codec") == m["audio"]["codec"]:
            m["audio"] = dict(fin["audio"])
    return m


# ------------------------------------------------------- one page, every feed
# A box with two feeds runs two Lynx-Edges (one per repeater, each on its own
# web port). Justin, 7 Dec 2026: "I'd rather all the config was done on one
# port", with a page per repeater. So each Lynx-Edge finds the others on the
# box (folders lynx-edge* beside its own) and passes their pages through at
# /r/<folder>/: one port to open on the firewall, a tab per repeater, and the
# feeds still run apart (one stopping never stops the other).

def instances() -> list:
    out = []
    for d in sorted(BASE.parent.glob("lynx-edge*")):
        f = d / "lynx_edge_config.json"
        if not d.is_dir() or not f.is_file():
            continue
        try:
            c = json.loads(f.read_text())
            port = int(c.get("http_port", 8081))
        except (OSError, ValueError, TypeError):
            continue
        name = str((c.get("input") or {}).get("name") or d.name)
        # The tab is the repeater: the callsign in the input's name if there
        # is one ("Lynx-Edge-GB3OO", "Lynx-Tx GB3OO"), else the name less
        # "Lynx-Edge".
        call = re.search(r"(?<![A-Z0-9])((?:[A-Z]{1,2}|\d[A-Z])\d{1,2}[A-Z]{1,4})(?![A-Z0-9])", name.upper())
        label = call.group(1) if call else (re.sub(r"^lynx[- ]edge[- ]*", "", name, flags=re.I) or name)
        me = d.resolve() == BASE
        hub = c.get("hub") or {}
        out.append({"dir": d.name, "label": label, "port": port, "self": me,
                    "hub": bool(hub.get("enabled")), "hub_port": int(hub.get("port", 8890) or 8890),
                    "path": "/" if me else f"/r/{d.name}/"})
    return out


@app.get("/api/instances")
def api_instances():
    return {"instances": instances()}


@app.get("/r/{folder}")
def proxy_root(folder: str):
    return RedirectResponse(f"/r/{folder}/")


@app.api_route("/r/{folder}/{path:path}", methods=["GET", "POST"])
async def proxy(folder: str, path: str, request: Request):
    inst = next((i for i in instances() if i["dir"] == folder and not i["self"]), None)
    if inst is None:
        raise HTTPException(404, f"No Lynx-Edge called {folder} on this box")
    if path in ("", "index.html"):
        # This Lynx-Edge's own page, whose calls are relative and so come back
        # through here: an older one's page would call /api/... on this one.
        return FileResponse(BASE / "index.html", headers={"Cache-Control": "no-store"})
    body = await request.body()
    url = f"http://127.0.0.1:{inst['port']}/{path}" + (f"?{request.url.query}" if request.url.query else "")

    def fetch():
        req = urllib.request.Request(url, data=body if request.method == "POST" else None,
                                     method=request.method,
                                     headers={"Content-Type": request.headers.get("content-type", "application/json")})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return r.status, r.read(), r.headers.get("Content-Type", "application/octet-stream")
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers.get("Content-Type", "application/json")
        except OSError as e:
            return 502, json.dumps({"detail": f"{inst['label']} is not answering ({e})"}).encode(), "application/json"
    import asyncio
    status, content, ctype = await asyncio.get_running_loop().run_in_executor(None, fetch)
    return Response(content=content, status_code=status, media_type=ctype,
                    headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------ live diagram
# The box drawn as it is, every feed on it included: a new repeater's tab
# appears on the diagram with no change in Home Assistant (G8YTZ, 19 Dec
# 2026, when GB3UV joined Honywood). Home Assistant shows it through a
# Generic Camera on /diagram.svg. Colours as before: green all well, amber a
# problem that leaves the rest working, red that part down, grey no reply or
# not in use.

COL = {"green": "#43a047", "amber": "#ffa000", "red": "#e53935", "grey": "#5a5a62"}


def _x(t) -> str:
    return (str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _rate(mbps: float) -> str:
    return f"{mbps:.2f} Mb/s" if mbps < 10 else f"{mbps:.1f} Mb/s"


def _mix(states: list) -> str:
    """One colour for several parts: all live green, some amber, none red."""
    if not states:
        return "grey"
    live = sum(1 for x in states if x == "live")
    return "green" if live == len(states) else "amber" if live else "red"


def diagram_svg() -> str:
    feeds = box_feeds() or [({"label": cfg.get("edge_label", "Lynx-Edge"), "port": cfg.get("http_port", 8081)},
                             api_status())]
    rows, batc, pv = [], [], None
    for inst, st in feeds:
        if not st:
            rows.append({"label": inst["label"], "sub": "not answering", "colour": "grey",
                         "line": "no reply", "rate": ""})
            continue
        inp = st["input"]
        state = inp.get("state", "stopped")
        colour = {"live": "green", "waiting": "amber", "retrying": "amber"}.get(state, "red")
        mbps = st["data"]["in_mbps"]
        rows.append({"label": inst["label"], "sub": inp.get("source_label", ""), "colour": colour,
                     "line": "Feed " + {"live": "live", "waiting": "waiting", "retrying": "retrying"}
                     .get(state, "stopped"), "rate": _rate(mbps) if state == "live" else ""})
        for o in st["outputs"]:
            if o["type"] == "rtmp" and o["enabled"]:
                batc.append((inst["label"], o["state"],
                             kbps_of(o["bitrate"]) / 1000 if o["state"] == "live" else 0.0))
        h = st.get("hub") or {}
        if h.get("enabled") and pv is None:
            pv = h
    n = len(rows)
    fh, gap = 110, 26                                  # feed box height, gap
    left_h = n * fh + (n - 1) * gap
    bh = 96 + 22 * max(1, len(batc))                   # BATC box grows a line per feed
    ph = 140
    right_h = bh + 60 + ph
    H = max(450, max(left_h, right_h) + 80)
    top_l = (H - left_h) // 2
    ch = max(160, min(H - 80, 60 + 22 * n))            # the box in the middle
    cy0 = (H - ch) // 2
    top_r = (H - right_h) // 2
    by0, py0 = top_r, top_r + bh + 60

    down = sum(1 for r in rows if r["colour"] != "green")
    outs_down = sum(1 for _, s, _ in batc if s != "live")
    box = "red" if down >= n else "amber" if down or outs_down or (pv and pv.get("state") != "live") else "green"
    bcol = _mix([s for _, s, _ in batc])
    pcol = "grey" if not pv else {"live": "green", "waiting": "amber", "retrying": "amber"}.get(pv.get("state"), "red")

    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 {H}" width="1200" height="{H}" '
         'font-family="Helvetica, Arial, sans-serif">',
         '<rect width="1200" height="100%" fill="#111114"/>',
         "<defs>" + "".join(
             f'<marker id="m{k}" viewBox="0 0 10 10" refX="9" refY="5" markerUnits="userSpaceOnUse" '
             f'markerWidth="16" markerHeight="16" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" '
             f'fill="{c}"/></marker>' for k, c in COL.items()) + "</defs>"]

    def link(x1, y1, x2, y2, colour, label="", at_end=False):
        mx = (x1 + x2) // 2
        o.append(f'<path d="M{x1},{y1} C{mx},{y1} {mx},{y2} {x2 - 4},{y2}" stroke="{COL[colour]}" '
                 f'stroke-width="4" fill="none" marker-end="url(#m{colour})"/>')
        if label:                  # on the flat part at one end, on the side away from the curve
            if at_end:
                x, y, anchor = x2 - 14, (y2 + 24 if y1 < y2 else y2 - 12), "end"
            else:
                x, y, anchor = x1 + 10, (y1 + 24 if y2 < y1 else y1 - 10), "start"
            o.append(f'<text x="{x}" y="{y}" font-size="15" fill="#ffd200" '
                     f'font-weight="600" text-anchor="{anchor}">{_x(label)}</text>')

    def card(x, y, w, h, title, lines, colour=None):
        o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="#1c1c1f" '
                 f'stroke="{COL[colour] if colour else "#3a3a40"}" stroke-width="{3 if colour else 2}"/>')
        o.append(f'<text x="{x + w // 2}" y="{y + 40}" font-size="26" font-weight="700" fill="#ffffff" '
                 f'text-anchor="middle">{_x(title)}</text>')
        for k, (t, c, wt) in enumerate(lines):
            o.append(f'<text x="{x + w // 2}" y="{y + 66 + 22 * k}" font-size="16" fill="{c}" '
                     f'font-weight="{wt}" text-anchor="middle">{_x(t)}</text>')

    # The feeds on the left, each with its link into the box
    for k, r in enumerate(rows):
        y = top_l + k * (fh + gap)
        card(40, y, 280, fh, r["label"], [(r["sub"], "#9a9aa6", 400),
                                           (r["line"], COL[r["colour"]] if r["colour"] != "grey" else "#9a9aa6", 600)])
        ye = cy0 + ch * (k + 1) // (n + 1)
        link(320, y + fh // 2, 480, ye, r["colour"], r["rate"])
    # The box itself
    card(480, cy0, 260, ch, cfg.get("box_label") or socket.gethostname().replace("lynx-edge-", "").title(),
         [("Lynx-Edge distribution box", "#9a9aa6", 400),
          (f"{n - down} of {n} feeds live" + (f", {outs_down} output{'s' if outs_down != 1 else ''} down"
                                             if outs_down else ""), COL[box] if box != "green" else "#ffffff", 600)],
         box)
    # BATC and Public viewing on the right
    blines = [("batc.org.uk/live", "#9a9aa6", 400)]
    blines += [(f"{lab} {_rate(m)}" if s == "live" else f"{lab} {s}", "#ffffff" if s == "live" else COL["amber"], 600)
               for lab, s, m in batc] or [("not in use", "#9a9aa6", 400)]
    card(900, by0, 260, bh, "BATC", blines)
    link(740, cy0 + ch // 3, 900, by0 + bh // 2, bcol, "RTMP", True)
    if pv:
        live = [x["name"] for x in pv.get("streams", []) if x.get("on_air")]
        plines = [(pv.get("host") or "", "#9a9aa6", 400),
                  (f"{pv.get('viewers', 0)} viewer{'s' if pv.get('viewers', 0) != 1 else ''}"
                   + (f" of {pv['max_viewers']}" if pv.get("max_viewers") else ""), "#ffffff", 600),
                  (f"{len(live)} of {len(pv.get('streams', []))} streams on air", "#9a9aa6", 400)]
        plabel = f"SRT :{pv.get('port', 8890)}" + (f"  {_rate(pv['out_mbps'])}" if pv.get("out_mbps") else "")
    else:
        plines, plabel = [("not in use", "#9a9aa6", 400)], "SRT"
    card(900, py0, 260, ph, "Public viewing", plines)
    link(740, cy0 + 2 * ch // 3, 900, py0 + ph // 2, pcol, plabel, True)
    o.append(f'<text x="1190" y="{H - 10}" font-size="12" fill="#5a5a62" text-anchor="end">'
             f'{time.strftime("%H:%M:%S")}  Lynx-Edge {VERSION}</text>')
    o.append("</svg>")
    return "\n".join(o)


@app.get("/diagram.svg")
def diagram():
    return Response(content=diagram_svg(), media_type="image/svg+xml",
                    headers={"Cache-Control": "no-store"})


@app.get("/api/status")
def api_status():
    tsp = tsp_bin() is not None
    sm = stream_media()
    with lock:
        outs = []
        for o in cfg["outputs"]:
            st = ensure_output(o).status()
            st.update(type=o["type"], enabled=bool(o.get("enabled")),
                      fan_port=fan_port(o["id"]),
                      detail=(f"RTMP {o.get('video')} {o.get('video_bitrate_k', '')}k"
                              if o["type"] == "rtmp" else
                              (f"SRT {o.get('mode', 'caller')}, copy{' as transmitted' if tsp else ''}, "
                               f"{o.get('latency_ms', 500)} ms"
                               if effective_video(o) == "copy" else
                               f"SRT {o.get('mode', 'caller')}, {o.get('video')} {o.get('video_bitrate_k', '')}k")),
                      mode=o.get("mode", "caller"),
                      streamid=o.get("streamid", "") if o["type"] == "srt" else "",
                      target=redact(o["url"]) if o["type"] == "rtmp"
                      else (f"listening on :{o['port']}" if o.get("mode") == "listener"
                            else f"{o['host']}:{o['port']}"))
            st["engine"] = "TSDuck" if tsp_copy(o) else "ffmpeg"
            if tsp_copy(o):
                st["media"] = {"in": sm, "out": copy_media(o, sm) if st["state"] == "live" else {}}
            outs.append(st)
        i = cfg["input"]
        inp = ingest.status()
        inp["target"] = f"{i['mode']} {i.get('host') or '0.0.0.0'}:{i['port']}"
        inp.update(mode=i["mode"], port=i["port"], latency_ms=i.get("latency_ms", 200),
                   source_label=i.get("source_label", "Lynx-Tx"))
        if inp["state"] == "live" and sm:
            inp["media"] = {"in": sm if tsp else {**inp["media"].get("in", {}),
                                                  "programmes": sm.get("programmes", 1)},
                            "out": {}}
        in_kbps = meter.kbps if meter and inp["state"] == "live" else 0.0
        if in_kbps:
            inp["bitrate"] = f"{in_kbps:.1f}kbits/s"
        out_kbps = sum(kbps_of(o["bitrate"]) for o in outs if o["state"] == "live")
        pv = hub.view()
        out_kbps += pv["out_mbps"] * 1000
        data = {"in_mbps": round(in_kbps / 1000, 2), "out_mbps": round(out_kbps / 1000, 2),
                "uplink_mbps": float(cfg.get("uplink_mbps", 0) or 0)}
    return {"version": VERSION, "input": inp, "outputs": outs, "data": data,
            "edge_label": cfg.get("edge_label", "Lynx-Edge"),
            "srt": srt_status() if (cfg.get("hub") or {}).get("enabled") else None,
            # Open to other machines with no password while it holds receivers' keys.
            "page_open": not cfg.get("http_password") and str(cfg.get("http_host", "0.0.0.0")) not in ("127.0.0.1", "::1")
            and any(r.get("hub_key") or r.get("passphrase") for r in (cfg.get("hub") or {}).get("receivers", [])),
            "theme": cfg.get("theme", "") if cfg.get("theme", "") in ("", "batc") else "",
            "http_port": cfg.get("http_port", 8081), "snmp": snmp_status(), "tsduck": tsp,
            "udp_buffer_low": udp_buffer_low(),
            "programmes": meter.program_list() if meter else [], "hub": pv}


@app.get("/api/config")
def api_get_config():
    with lock:
        return {**{k: v for k, v in cfg.items() if k != "http_password"}, "http_password_set": bool(cfg.get("http_password"))}


@app.post("/api/config")
def api_set_config(new: dict = Body(...)):
    # The page password is never sent to the page: keep the one set, unless
    # a new one was typed or it was taken off.
    typed, clear = str(new.pop("http_password_new", "") or ""), bool(new.pop("http_password_clear", False))
    new.pop("http_password", None)
    if typed:
        if len(typed) < 10:
            raise HTTPException(400, "Page password: at least 10 characters")
        salt = secrets.token_bytes(16)
        new["http_password"] = {"salt": salt.hex(), "hash": hashlib.pbkdf2_hmac("sha256", typed.encode(), salt, 200_000).hex()}
    elif not clear and cfg.get("http_password"):
        new["http_password"] = cfg["http_password"]
    if str(new.get("http_host", "0.0.0.0")) not in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        raise HTTPException(400, "Page answers: this machine only, or the local network too")
    try:
        apply_config(new)
    except (ValueError, TypeError, KeyError) as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@app.post("/api/input/restart")
def api_input_restart():
    ingest.restart()
    return {"ok": True}


@app.post("/api/output/{oid}/{action}")
def api_output(oid: str, action: str):
    with lock:
        try:
            o = find_output(oid)
        except KeyError:
            raise HTTPException(404, f"no output '{oid}'")
        p = ensure_output(o)
    if action == "start":
        set_enabled(oid, True)
        p.start()
    elif action == "stop":
        set_enabled(oid, False)
        p.stop()
    elif action == "restart":
        p.restart()
    else:
        raise HTTPException(400, "action must be start, stop or restart")
    return {"ok": True}


def _for_owner(do):
    try:
        return {"ok": True, **do()}
    except LookupError as e:
        raise HTTPException(404, str(e.args[0]))
    except PermissionError as e:
        raise HTTPException(403, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


# For Lynx Control on this machine, which has checked who is asking.
@app.post("/api/hub/receiver/{name}/tune")
def api_rx_tune(name: str, a: dict = Body(...)):
    return _for_owner(lambda: tune_receiver(name, a.get("freq_khz"), a.get("sr"), a.get("by"), a.get("admin") is True))


@app.post("/api/hub/receiver/{name}/wifi")
def api_rx_wifi(name: str, a: dict = Body(...)):
    return _for_owner(lambda: owner_wifi(name, a.get("do"), a.get("ssid"), a.get("psk"), a.get("by"), a.get("open") is True))


@app.post("/api/hub/member_code")
def api_member_code(a: dict = Body(...)):
    return _for_owner(lambda: {"code": set_member_code(a.get("do"), a.get("call"), a.get("by"))})


@app.post("/api/hub/receiver/{name}/update")
def api_rx_update(name: str, ref: str = "remote-rx-hub", by: str = ""):
    """Tell a receiver to update itself to a branch, signed with its hub key."""
    rx = next((r for r in (cfg.get("hub") or {}).get("receivers", []) if r.get("name") == name), None)
    if not rx or not rx.get("hub_key"):
        raise HTTPException(404, "no such receiver managed here")
    if ref not in ("remote-rx-hub", "main"):
        # Receivers accept only these two (a pull request's ref or a commit
        # id would let anyone's code onto them).
        raise HTTPException(400, "remote-rx-hub or main")
    p = next((x for x in hub.snapshot.get("paths", []) if x["name"] == name), {})
    _rx_update[name] = {"v": int(time.time()), "ref": ref, "until": time.time() + 300,
                        "from_ver": (p.get("rx_ver") or p.get("rx_stray_ver") or "")[4:], "result": None, "sent": 0}
    hub.add_log(f"receiver {name}: asked to update to {ref}" + (f" by {by}" if CALL_RE.match(by) else ""))
    return {"ok": True}


def correct_callsign(name: str, call: str) -> dict:
    """Put right a receiver's owner callsign typed wrongly at Approve (Ian's
    rx-g8xzd went in as owner G4XZD, 23 Dec 2026), and its name with it
    where the name came from the wrong callsign. Owner and name are fixed
    for everyone else; only this page's admin can do this.

    A new name reaches a managed receiver by itself: its stream is refused
    under the old name, and within a few minutes it asks to join again,
    signed with its hub key, and is let back in under the new one. Viewers
    (Zgemma presets) need the new name. A member's Enigma code filed under
    the wrong callsign moves to the right one, once no other receiver is
    left under the wrong callsign, so the member's next card is right too."""
    call = str(call or "").strip().upper()
    if not CALL_RE.match(call):
        raise ValueError("a callsign, such as G8XZD")
    new = json.loads(json.dumps(cfg))
    h = new.setdefault("hub", {})
    rx = next((r for r in h.get("receivers", []) if r.get("name") == name), None)
    if rx is None:
        raise LookupError(f"no receiver called {name}")
    was = str(rx.get("owner") or "")
    base = "rx-" + re.sub(r"[^a-z0-9]+", "-", call.lower()).strip("-")
    rename = name != base and not name.startswith(base + "-")
    if rename and not rx.get("hub_key"):
        raise ValueError(f"{name} isn't managed from here, so it can't be told a new name: "
                         "Delete it and run the join command on it again")
    new_name = member_rx_name(h, call) if rename else name
    if was == call and not rename:
        raise ValueError(f"{name} already belongs to {call}")
    rx["owner"], rx["name"] = call, new_name
    moved = False
    if was and was != call and not any(r.get("owner") == was for r in h.get("receivers", [])):
        for e in h.get("member_codes") or []:
            if str(e.get("call", "")).upper() == was:
                e["call"], moved = call, True
    tag = rx.get("hub_key") or new_name
    _correcting.add(tag)
    try:
        apply_config(new)
    finally:
        _correcting.discard(tag)
    hub.add_log(f"receiver {name}: owner corrected {was or '(none)'} to {call}"
                + (f", renamed {new_name} (it rejoins under it by itself within a few minutes)" if rename else "")
                + (f"; {was}'s Enigma code is now {call}'s" if moved else ""))
    return {"name": new_name, "owner": call, "renamed": rename, "code_moved": moved}


@app.post("/api/hub/correct/{name}")
def api_correct(name: str, a: dict = Body(default={})):
    try:
        return correct_callsign(name, a.get("call", ""))
    except LookupError as e:
        raise HTTPException(404, str(e))
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/hub/forget/{name}")
def api_forget(name: str):
    if not forget_retired(name):
        raise HTTPException(404, f"no deleted receiver called {name} is remembered")
    return {"ok": True}


@app.post("/api/hub/join_code")
def api_new_join_code(a: dict = Body(default={})):
    """A new members' joining code, for this hub's public IPv4 address and
    control port. Not saved until Save.

    The address is the one set on the page (hub.public_ip), else this hub's
    public name looked up from OUTSIDE, at public DNS servers. Never the
    box's own lookup: inside BATC's container that gave 10.0.3.1, a
    private address no receiver can reach (Justin's first real test, 22 Dec
    2026). A code is never made for a private, loopback or other
    non-public address."""
    host = str(a.get("host", "") or "").strip()
    port = int(a.get("port", 0) or 0)
    ip = str(a.get("ip", "") or "").strip()
    if not 0 < port < 65536:
        raise HTTPException(400, "set the control port first")
    if not ip:
        if not host or not HOST_RE.match(host):
            raise HTTPException(400, "set this hub's public address (or public name) first: the code carries it")
        ip = public_ipv4(host)
        if not ip:
            raise HTTPException(400, f"couldn't look {host} up at a public DNS server from here: "
                                     "type this hub's public IPv4 address in 'Public address for Enigma codes'")
    why = not_public(ip)
    if why:
        raise HTTPException(400, f"{ip} is {why}: receivers out on the internet can't reach it. "
                                 "Put this hub's public IPv4 address in 'Public address for Enigma codes'")
    return {"code": make_join_code(ip, port), "ip": ip, "port": port}


def not_public(ip: str) -> str:
    """"" if ip is a public IPv4 address, else what it is instead."""
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return "not an IPv4 address"
    for test, what in ((a.is_loopback, "a loopback address"), (a.is_private, "a private address"),
                       (a.is_link_local, "a link-local address"), (a.is_multicast, "a multicast address"),
                       (a.is_reserved or a.is_unspecified, "a reserved address"),
                       (a in ipaddress.IPv4Network("100.64.0.0/10"), "a carrier-NAT address")):
        if test:
            return what
    return ""


def public_ipv4(host: str) -> str:
    """host's IPv4 address as the internet sees it: asked of public DNS
    servers directly (a plain DNS query over UDP), not of this box's own
    resolver, which a container may answer with an inside address. The
    first public answer, or ""."""
    try:
        ipaddress.IPv4Address(host)
        return host
    except ValueError:
        pass
    qid = secrets.token_bytes(2)
    q = qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + \
        b"".join(bytes([len(l)]) + l.encode() for l in host.strip(".").split(".")) + b"\x00\x00\x01\x00\x01"
    for server in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
                so.settimeout(3)
                so.sendto(q, (server, 53))
                r = so.recv(1500)
        except OSError:
            continue
        if r[:2] != qid or len(r) < 12:
            continue
        n_ans = int.from_bytes(r[6:8], "big")
        k = 12 + len(q) - 12 - 0          # past the question we sent
        for _ in range(n_ans):
            if k >= len(r):
                break
            k += 2 if r[k] & 0xC0 == 0xC0 else (r.index(b"\x00", k) + 1 - k)
            typ, cls, rdlen = int.from_bytes(r[k:k + 2], "big"), int.from_bytes(r[k + 2:k + 4], "big"), int.from_bytes(r[k + 8:k + 10], "big")
            data = r[k + 10:k + 10 + rdlen]
            k += 10 + rdlen
            if typ == 1 and cls == 1 and rdlen == 4:
                ip = socket.inet_ntoa(data)
                if not not_public(ip):
                    return ip
    return ""


@app.post("/api/hub/join/{jid}/{action}")
def api_hub_join(jid: str, action: str, a: dict = Body(default={})):
    """Approve a receiver waiting to join (with its stream name and
    settings), or refuse it."""
    if action == "refuse":
        j = _joins.get(jid)
        if j:
            j["state"] = "refused"
            hub.add_log(f"a request to join (code {j['code']}) refused" + (f" by {a['by']}" if a.get("by") else ""))
        return {"ok": True}
    if action != "approve":
        raise HTTPException(400, "approve or refuse")
    try:
        return {"ok": True, "name": approve_join(jid, a)}
    except (ValueError, TypeError, KeyError) as e:
        raise HTTPException(400, str(e))


@app.post("/api/hub/{action}")
def api_hub(action: str, id: int = 0):
    """Disconnect a viewer (kick), disconnect and refuse its address for an
    hour (block), lift every block (unblock), or restart the hub."""
    if action in ("kick", "block"):
        if id <= 0:
            raise HTTPException(400, "which viewer? ?id=")
        ok = hub.send(f"{action} {id}")
    elif action == "unblock":
        ok = hub.send("unblock")
    elif action == "restart":
        hub.restart()
        ok = True
    else:
        raise HTTPException(400, "action must be kick, block, unblock or restart")
    if not ok:
        raise HTTPException(409, "public viewing isn't running")
    return {"ok": True}


@app.get("/api/update")
def api_update_check(force: bool = False):
    return check_update(force)


def update_others() -> list:
    """Update every other Lynx-Edge on this box too (Justin, 7 Dec 2026: "update
    should update all instances"), each through its own /api/update, so each
    checks and swaps its own files and restarts itself. ?only=1 stops them
    passing it on again. Returns what each said."""
    said = []
    for i in instances():
        if i["self"]:
            continue
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{i['port']}/api/update?only=1", data=b"{}",
                                         method="POST", headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=120) as r:
                j = json.loads(r.read() or b"{}")
            said.append(f"{i['label']}: {j.get('to', 'updated')}")
        except urllib.error.HTTPError as e:
            said.append(f"{i['label']}: {e.read().decode('utf-8', 'replace')[:120]}")
        except OSError as e:
            said.append(f"{i['label']}: not answering ({e})")
    return said


@app.post("/api/update")
def api_update_apply(only: bool = False):
    try:
        new_version = apply_update()
    except Exception as e:
        raise HTTPException(502, f"update failed, nothing changed: {e}")
    others = [] if only else update_others()
    for line in others:
        ingest.add_log(f"update: {line}")
    restart_self()
    return {"ok": True, "from": VERSION, "to": new_version, "others": others}


@app.get("/api/log/{key}")
def api_log(key: str):
    p = ingest if key == "ingest" else hub if key == "hub" else outputs.get(key)
    if not p:
        raise HTTPException(404, f"no process '{key}'")
    return {"log": list(p.log)}


def set_internal_ports(base: int) -> None:
    """Internal UDP ports: base (meter), base+1 .. base+99 (outputs), base+100
    (hub). A second Lynx-Edge on the same box sets internal_port_base apart
    (10200, say). Read once at start: a change needs a restart."""
    global METER_PORT, FANOUT_BASE_PORT, HUB_UDP_PORT
    METER_PORT = base
    FANOUT_BASE_PORT = base + 1
    HUB_UDP_PORT = FANOUT_BASE_PORT + 99


if __name__ == "__main__":
    cfg = load_config()
    set_internal_ports(int(cfg.get("internal_port_base", 10000)))
    uvicorn.run(app, host=cfg.get("http_host", "0.0.0.0"),
                port=int(cfg.get("http_port", 8081)), log_level="warning")
