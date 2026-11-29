#!/usr/bin/env python3
"""
Lynx-Edge: receives the Lynx-Tx SRT tap and fans it out to independent outputs.

  Lynx-Tx tap --SRT--> ingest (ffmpeg, -c copy) --tee--> udp://127.0.0.1:10001.. --> one ffmpeg per output
                                                                                    (RTMP H.264 / SRT copy)

Each output runs in its own ffmpeg process with automatic restart, so one failing
destination never disturbs the others. Web GUI and API on http_port (default 8081; VLC has 8080).
"""
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import threading
import time
import io
import urllib.parse
import urllib.request
import zipfile
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import Body, FastAPI, HTTPException
from fastapi.responses import FileResponse

VERSION = "0.8.0"
BASE = Path(__file__).resolve().parent
CONFIG_PATH = BASE / "lynx_edge_config.json"
EXAMPLE_PATH = BASE / "lynx_edge_config.example.json"
FANOUT_BASE_PORT = 10001
METER_PORT = 10000              # ingest also feeds this port so Lynx-Edge can measure the input rate
NO_WINDOW = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
UPDATE_VERSION_URL = "https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/main/lynx_edge.py"
UPDATE_ZIP_URL = "https://github.com/G8YTZ/Lynx-Edge/archive/refs/heads/main.zip"
UPDATE_FILES = ["lynx_edge.py", "index.html", "lynx_edge_config.example.json",
                "README.md", "install.ps1", "start_lynx_edge.bat"]
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

lock = threading.RLock()
cfg: dict = {}


# ---------------------------------------------------------------- config

def load_config() -> dict:
    path = CONFIG_PATH if CONFIG_PATH.exists() else EXAMPLE_PATH
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    validate(data)
    if not CONFIG_PATH.exists():
        save_config(data)
    return data


def save_config(data: dict) -> None:
    tmp = CONFIG_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, CONFIG_PATH)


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
    check_listen_ports(data)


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


def ffmpeg_bin() -> str:
    return cfg.get("ffmpeg") or shutil.which("ffmpeg") or "ffmpeg"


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
    i = cfg["input"]
    host = i.get("host") or ("0.0.0.0" if i["mode"] == "listener" else "")
    url = srt_url(host, i["port"], i["mode"], i.get("latency_ms", 200),
                  i.get("passphrase", ""), i.get("streamid", ""))
    cmd = base_cmd() + ["-i", url, "-map", "0:v?", "-map", "0:a?", "-c", "copy"]
    targets = [f"[f=mpegts:onfail=ignore]udp://127.0.0.1:{METER_PORT}?pkt_size=1316"]
    targets += [f"[f=mpegts:onfail=ignore]udp://127.0.0.1:{fan_port(o['id'])}?pkt_size=1316"
                for o in cfg["outputs"]]
    cmd += ["-f", "tee", "|".join(targets)]
    return cmd


QSV_SIZES = {"2160": (3840, 2160), "1080": (1920, 1080), "720": (1280, 720)}


def video_args(o: dict, v: str) -> list:
    if v == "copy":
        return ["-c:v", "copy"]
    args = []
    scale = str(o.get("scale", "source"))
    if scale in QSV_SIZES:
        w, h = QSV_SIZES[scale]
        if v.endswith("_qsv"):
            args += ["-vf", f"vpp_qsv=w={w}:h={h}"]
        else:
            args += ["-vf", f"scale=-2:'min({h},ih)'"]
    br = int(o.get("video_bitrate_k", 4000))
    args += ["-c:v", v, "-b:v", f"{br}k", "-maxrate", f"{br}k",
             "-bufsize", f"{br * 2}k", "-g", str(int(o.get("gop", 50)))]
    if v == "libx264":
        args += ["-preset", "veryfast", "-tune", "zerolatency", "-pix_fmt", "yuv420p"]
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


def output_cmd(oid: str) -> list:
    o = find_output(oid)
    # timeout (µs): exit when the ingest goes quiet, so a fresh stream is probed cleanly
    src = (f"udp://127.0.0.1:{fan_port(oid)}?fifo_size=1000000"
           f"&overrun_nonfatal=1&timeout=10000000")
    cmd = base_cmd()
    v = effective_video(o)
    if v in ("h264_qsv", "hevc_qsv"):
        # whole path on the GPU: QSV decode, vpp_qsv scale, QSV encode
        # (the recipe proven on the GB3JT N95's old batc-stream.bat)
        cmd += ["-hwaccel", "qsv", "-hwaccel_output_format", "qsv"]
    cmd += ["-i", src]
    if v == "copy" and o["type"] == "srt":
        cmd += ["-map", "0:v?", "-map", "0:a?", "-c", "copy"]   # as transmitted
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
                self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL,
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
                backoff = 1 if ran > 30 else min(max(backoff, 1) * 2, 10)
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
                if "speed=" in line and ("bitrate=" in line or "time=" in line):
                    st = dict(re.findall(r"(\w+)=\s*(\S+)", line))
                    st["updated"] = time.time()
                    self.stats = st
                else:
                    self.add_log(line)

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


class InputMeter:
    """Counts the bytes the ingest delivers, giving the true incoming bitrate."""

    def __init__(self, port: int):
        self.port, self.kbps, self.last = port, 0.0, 0.0
        threading.Thread(target=self._run, name="meter", daemon=True).start()

    def _run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        sock.bind(("127.0.0.1", self.port))
        sock.settimeout(1.0)
        count, t0 = 0, time.time()
        while True:
            try:
                count += len(sock.recv(65536))
                self.last = time.time()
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


meter = None


def kbps_of(bitrate) -> float:
    m = re.match(r"([\d.]+)\s*kbits/s", str(bitrate or ""))
    return float(m.group(1)) if m else 0.0


ingest = Supervised("ingest", "Input", ingest_cmd)
outputs: dict = {}


def _ingest_media(sig: tuple) -> None:
    old, ingest.media_sig = ingest.media_sig, sig
    if old is not None and old != sig:
        ingest.add_log(f"input format changed {old} -> {sig}: restarting outputs")
        for p in list(outputs.values()):
            if p.want:
                p.restart()


ingest.on_media = _ingest_media


def ensure_output(o: dict) -> Supervised:
    oid = o["id"]
    if oid not in outputs:
        outputs[oid] = Supervised(oid, o["name"], lambda oid=oid: output_cmd(oid))
    outputs[oid].name = o["name"]
    return outputs[oid]


def apply_config(new: dict) -> None:
    global cfg
    validate(new)
    with lock:
        old = cfg
        cfg = new
        save_config(new)
    ingest.name = new["input"].get("name") or "Input"
    layout_changed = (old.get("input") != new["input"] or
                      [o["id"] for o in old.get("outputs", [])] != [o["id"] for o in new["outputs"]])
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
    if layout_changed:
        ingest.restart()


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
            src = _fetch(cfg.get("update_version_url", UPDATE_VERSION_URL)).decode("utf-8", "replace")
            m = re.search(r'^VERSION = "([^"]+)"', src, re.M)
            _update_cache.update(latest=m.group(1) if m else None, error=None if m else "no version found")
        except Exception as e:
            _update_cache.update(error=str(e))
        _update_cache["checked"] = now
    latest = _update_cache["latest"]
    return {"current": VERSION, "latest": latest, "error": _update_cache["error"],
            "available": bool(latest) and _vtuple(latest) > _vtuple(VERSION)}


def apply_update() -> str:
    data = _fetch(cfg.get("update_zip_url", UPDATE_ZIP_URL), timeout=60)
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
        if target.exists():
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
        os._exit(75)
    threading.Thread(target=_go, daemon=True).start()


# ---------------------------------------------------------------- web

@asynccontextmanager
async def lifespan(_app):
    global meter
    meter = InputMeter(METER_PORT)
    ingest.name = cfg["input"].get("name") or "Input"
    ingest.start()
    for o in cfg["outputs"]:
        p = ensure_output(o)
        if o.get("enabled"):
            p.start()
    yield
    for p in list(outputs.values()):
        p.stop()
    ingest.stop()


app = FastAPI(title="Lynx-Edge", version=VERSION, lifespan=lifespan)


@app.get("/")
def index():
    return FileResponse(BASE / "index.html", headers={"Cache-Control": "no-store"})


@app.get("/api/status")
def api_status():
    with lock:
        outs = []
        for o in cfg["outputs"]:
            st = ensure_output(o).status()
            st.update(type=o["type"], enabled=bool(o.get("enabled")),
                      fan_port=fan_port(o["id"]),
                      detail=(f"RTMP {o.get('video')} {o.get('video_bitrate_k', '')}k"
                              if o["type"] == "rtmp" else
                              (f"SRT {o.get('mode', 'caller')}, copy, {o.get('latency_ms', 500)} ms"
                               if effective_video(o) == "copy" else
                               f"SRT {o.get('mode', 'caller')}, {o.get('video')} {o.get('video_bitrate_k', '')}k")),
                      mode=o.get("mode", "caller"),
                      target=redact(o["url"]) if o["type"] == "rtmp"
                      else (f"listening on :{o['port']}" if o.get("mode") == "listener"
                            else f"{o['host']}:{o['port']}"))
            outs.append(st)
        i = cfg["input"]
        inp = ingest.status()
        inp["target"] = f"{i['mode']} {i.get('host') or '0.0.0.0'}:{i['port']}"
        inp.update(mode=i["mode"], port=i["port"], latency_ms=i.get("latency_ms", 200),
                   source_label=i.get("source_label", "Lynx-Tx"))
        in_kbps = meter.kbps if meter and inp["state"] == "live" else 0.0
        if in_kbps:
            inp["bitrate"] = f"{in_kbps:.1f}kbits/s"
        out_kbps = sum(kbps_of(o["bitrate"]) for o in outs if o["state"] == "live")
        data = {"in_mbps": round(in_kbps / 1000, 2), "out_mbps": round(out_kbps / 1000, 2),
                "uplink_mbps": float(cfg.get("uplink_mbps", 0) or 0)}
    return {"version": VERSION, "input": inp, "outputs": outs, "data": data,
            "edge_label": cfg.get("edge_label", "Lynx-Edge"),
            "http_port": cfg.get("http_port", 8081)}


@app.get("/api/config")
def api_get_config():
    with lock:
        return cfg


@app.post("/api/config")
def api_set_config(new: dict = Body(...)):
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


@app.get("/api/update")
def api_update_check(force: bool = False):
    return check_update(force)


@app.post("/api/update")
def api_update_apply():
    try:
        new_version = apply_update()
    except Exception as e:
        raise HTTPException(502, f"update failed, nothing changed: {e}")
    restart_self()
    return {"ok": True, "from": VERSION, "to": new_version}


@app.get("/api/log/{key}")
def api_log(key: str):
    p = ingest if key == "ingest" else outputs.get(key)
    if not p:
        raise HTTPException(404, f"no process '{key}'")
    return {"log": list(p.log)}


if __name__ == "__main__":
    cfg = load_config()
    uvicorn.run(app, host=cfg.get("http_host", "0.0.0.0"),
                port=int(cfg.get("http_port", 8081)), log_level="warning")
