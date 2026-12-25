#!/usr/bin/env python3
"""Lynx Control: members sign in, see their own receivers and look after them.

It can change a receiver's frequency and symbol rate or bandwidth, and its
Wi-Fi networks, for its owner only. Every rule about what may be changed is
the hub's.

An admin signs in with an admin code instead, issued only on the hub's own
page (hub 0.39.0). They see everybody's receivers, approve or refuse new ones,
issue and cancel members' codes, and retune or update any receiver; a member's
Wi-Fi stays the member's. Their browsers can have a notification when a
receiver wants approving: standard web push (RFC 8030, 8291, 8292), straight
from here to the push service of the browser's own maker. It is encrypted for
that browser alone, and only one still signed in with an admin code gets any.

    page in a browser <--WebTransport, one UDP port--> this <--loopback--> Lynx-Edge

Why (Justin, 24 Dec 2026): a receiver can be on any network, so its owner can
only reach it through the hub; BATC can't share its web login or pass HTTPS
through; and nobody should have to look after another website. The page is a
plain file that can sit anywhere, and the hub's machine already has spare UDP
ports.

It is a program of its own, on a port of its own. It asks this machine's
Lynx-Edge for its status, as the dashboard does, only while a page is open,
and passes on the fields in receiver() and nothing else: no viewer's or
receiver's address, no key. The names of its Wi-Fi networks go to its owner
only, not even to the admin. A password goes one way, to the hub: it is never
kept, logged or sent back.

Signing in (Justin: "User uses their enigma code for first login and then
they get a private key allocated"). The browser makes the key itself and keeps
the private half where not even the page can read it out. A new browser proves
that it knows a member's Enigma code, without sending it, and is let straight
in; after that its key is enough. A browser is tied to the code it came in
with: issue the member a new one and their browsers are out. The callsign is
looked up from the code each time, so Correct callsign on the hub carries over.

The certificate. A browser takes one that no authority has signed only by its
fingerprint, and only if it lasts two weeks at most. So the certificates for
the next few years are made at the start, 12 days each, and their fingerprints
(nothing secret) go beside the page in hub.json, once. The page works out
which one is due. Nothing to renew until they run out.

    python3 gate.py --admin G8YTZ        run it
    python3 gate.py --list               print hub.json, for docs/control/
"""
import argparse
import asyncio
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import aioquic.asyncio.server
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, WebTransportStreamDataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

STEP = 12 * 86400           # each certificate's turn; it is good for half a day either side, for clocks that are out
SPARE = 43200
YEARS = 5
MAX_PAGES = 40              # signed in, at once
MAX_WAITING = 40            # connected, not yet signed in
SIGN_IN_S = 20
MAX_BROWSERS = 10           # a member: the one unused longest makes room
MAX_LINE = 2000
EVERY = 2.0
WATCH_S = 10                # looking for receivers to approve, with no page open
PUSH_HOSTS = (".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com")


def say(text):
    print(time.strftime("%d %b %H:%M:%S ") + text, flush=True)


def write(path, data):
    """All or nothing, and for this user only."""
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
    os.replace(tmp, path)


class Certificates:
    def __init__(self, folder):
        self.key, self.all = os.path.join(folder, "hub-key.pem"), os.path.join(folder, "hub-certs.pem")
        self.one = os.path.join(folder, "hub-cert-now.pem")
        if not os.path.exists(self.key) or not os.path.exists(self.all):
            self.make()
        with open(self.all, "rb") as f:
            self.certs = x509.load_pem_x509_certificates(f.read())
        self.start = int(self.certs[0].not_valid_before_utc.timestamp()) + SPARE

    def make(self):
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lynx Control")])
        start = int(time.time()) // 3600 * 3600
        at = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc)
        out = b""
        for i in range(YEARS * 365 * 86400 // STEP + 1):
            c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
                 .serial_number(x509.random_serial_number())
                 .not_valid_before(at(start + i * STEP - SPARE)).not_valid_after(at(start + (i + 1) * STEP + SPARE))
                 .add_extension(x509.SubjectAlternativeName([x509.DNSName("lynx-control")]), False)
                 .sign(k, hashes.SHA256()))
            out += c.public_bytes(serialization.Encoding.PEM)
        write(self.key, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
        write(self.all, out)

    def turn(self):
        return int((time.time() - self.start) // STEP)

    def use(self, conf):
        """Put the one that is due in place for new connections; its number."""
        i = min(max(self.turn(), 0), len(self.certs) - 1)
        write(self.one, self.certs[i].public_bytes(serialization.Encoding.PEM))
        conf.load_cert_chain(self.one, self.key)
        return i

    def ends(self):
        return datetime.datetime.fromtimestamp(self.start + len(self.certs) * STEP, datetime.timezone.utc)

    def listing(self, at):
        """hub.json: where the hub is and its certificates' fingerprints.
        Lines short enough to come through a copy and paste."""
        prints = [base64.b64encode(c.fingerprint(hashes.SHA256())).decode() for c in self.certs]
        return (f'{{"at": "{at}", "start": {self.start}, "step": {STEP}, "certs": [\n'
                + ",\n".join(f'"{p}"' for p in prints) + "\n]}\n")


def norm(code):
    """As typed or as printed: case, spaces and dashes don't matter. The same as in lynx_edge.py."""
    return re.sub(r"[\s-]", "", str(code or "")).upper()


def code_address(code):
    """The hub's public address, which an Enigma code carries. Receivers call it, so it is right."""
    n = 0
    for ch in norm(code):
        n = n * 26 + ord(ch) - 65
    return str(ipaddress.IPv4Address(n.to_bytes(20, "big")[1:5]))


def fp(code):
    return hashlib.sha256(b"lynx-control-code\n" + norm(code).encode()).hexdigest()[:32]


def receiver(s, owner):
    """What a page is given about one receiver. Add to this with care."""
    r = s["rx"]
    fresh = 0 <= r.get("heard_s", -1) <= 10
    return {"name": s["name"], "owner": owner, "on_air": bool(s.get("on_air")), "heard_s": r.get("heard_s", -1),
            "status": r.get("status", "") if fresh else "", "quality": r.get("quality", "") if fresh else "",
            "site": r.get("site", ""), "tuner": r.get("tuner", ""), "version": r.get("version", ""),
            "fault": r.get("fault", ""), "set": (r.get("manage") or {}).get("set"), "wifi": (r.get("manage") or {}).get("wifi"),
            "sending": (r.get("manage") or {}).get("state") == "sending"}


def waiting(j):
    """What an admin's page is given about a receiver that wants approving. Not its address."""
    return {"id": j["id"], "code": j.get("code", ""), "owner": j.get("owner") or j.get("former_owner") or "",
            "was": j.get("former") or "", "town": j.get("name") or "", "locator": j.get("locator") or "",
            "tuner": j.get("tuner") or "", "freq_khz": j.get("freq_khz"), "sr": j.get("sr"), "host": j.get("host") or "",
            "waiting_s": j.get("waiting_s", 0), "heard_s": j.get("heard_s", 0), "name": j.get("auto_name") or j.get("former") or "",
            "choices": j.get("replace_choices") or []}


b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
unb64 = lambda t: base64.urlsafe_b64decode(str(t) + "=" * (-len(str(t)) % 4))
point = lambda k: k.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):
        return None


class Push:
    """Web push to the admins' browsers that asked for it, one for each."""

    def __init__(self, folder):
        self.path, key = os.path.join(folder, "push.json"), os.path.join(folder, "push-key.pem")
        if not os.path.exists(key):
            write(key, ec.generate_private_key(ec.SECP256R1()).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        with open(key, "rb") as f:
            self.key = serialization.load_pem_private_key(f.read(), None)
        self.public = b64(point(self.key.public_key()))
        try:
            with open(self.path) as f:
                d = json.load(f)
        except (FileNotFoundError, ValueError):
            d = {}
        self.to, self.told = d.get("to") or {}, d.get("told") or {}      # browser -> where; request -> when
        self.open = urllib.request.build_opener(NoRedirect)

    def save(self):
        write(self.path, json.dumps({"to": self.to, "told": self.told}, indent=1).encode())

    def add(self, browser, m):
        """Keep where to send. Only to a browser maker's own push service, so that this can't be made to call anything else."""
        u = urllib.parse.urlsplit(str(m.get("endpoint", "")))
        host, page = u.hostname or "", urllib.parse.urlsplit(str(m.get("page", "")))
        if u.scheme != "https" or u.port not in (None, 443) or u.username or not any(
                host == h.lstrip(".") and h[0] != "." or h[0] == "." and host.endswith(h) for h in PUSH_HOSTS):
            raise ValueError("That browser’s notifications go through a service this doesn’t know.")
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64(m.get("p256dh")))
        if len(unb64(m.get("auth"))) != 16 or page.scheme not in ("https", "http"):
            raise ValueError("That browser’s answer made no sense.")
        self.to[browser] = {"endpoint": u.geturl(), "p256dh": str(m["p256dh"]), "auth": str(m["auth"]),
                            "page": f"{page.scheme}://{page.netloc}{page.path}"}
        self.save()

    def drop(self, browser):
        if self.to.pop(browser, None):
            self.save()

    def sealed(self, s, data):
        """RFC 8291: only that browser can open it, not the service that carries it."""
        theirs, salt = unb64(s["p256dh"]), secrets.token_bytes(16)
        k = ec.generate_private_key(ec.SECP256R1())
        ours = point(k.public_key())
        shared = k.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), theirs))
        mac = lambda key, msg: hmac.new(key, msg, hashlib.sha256).digest()
        ikm = mac(mac(unb64(s["auth"]), shared), b"WebPush: info\0" + theirs + ours + b"\x01")
        prk = mac(salt, ikm)
        cek, nonce = mac(prk, b"Content-Encoding: aes128gcm\0\x01")[:16], mac(prk, b"Content-Encoding: nonce\0\x01")[:12]
        return salt + (4096).to_bytes(4, "big") + bytes([len(ours)]) + ours + AESGCM(cek).encrypt(nonce, data + b"\x02", None)

    def signed(self, s):
        """RFC 8292: says who is sending, so that nobody else can use that address."""
        u = urllib.parse.urlsplit(s["endpoint"])
        t = b64(b'{"typ":"JWT","alg":"ES256"}') + "." + b64(json.dumps(
            {"aud": f"https://{u.netloc}", "exp": int(time.time()) + 43200, "sub": s["page"]}).encode())
        r, v = decode_dss_signature(self.key.sign(t.encode(), ec.ECDSA(hashes.SHA256())))
        return f"vapid t={t}.{b64(r.to_bytes(32, 'big') + v.to_bytes(32, 'big'))},k={self.public}"

    def send(self, browser, title, body, tag):
        """True if it went; the browser is forgotten if it no longer wants any."""
        s = self.to.get(browser)
        if not s:
            return False
        # The form that Safari shows by itself; sw.js reads the same one elsewhere.
        data = json.dumps({"web_push": 8030, "notification": {"title": title, "body": body, "navigate": s["page"], "tag": tag}})
        try:
            q = urllib.request.Request(s["endpoint"], self.sealed(s, data.encode()), {
                "TTL": "3600", "Urgency": "high", "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream",
                "Authorization": self.signed(s)})
            with self.open.open(q, timeout=10):
                return True
        except urllib.error.HTTPError as e:
            why = e.read(200).decode("utf-8", "replace")
            say(f"a notification was refused: {e.code} {why!r}")
            if e.code in (404, 410):
                self.drop(browser)
        except Exception as e:
            say(f"a notification didn't go: {type(e).__name__}: {e}")
        return False


class Hub:
    """This machine's Lynx-Edge. Its status is asked for only while a page is
    open, once however many are. Its settings hold every key: only the members'
    codes and the receivers' owners are kept from them, here, and never sent."""

    def __init__(self, url):
        self.url = url
        self.receivers, self.error, self.codes, self.calls, self.owners = [], "", {}, {}, {}
        self.waiting, self.members, self.admins = [], [], set()     # admins: their codes' fingerprints
        self.at = self.members_at = -1e9
        self.lock = asyncio.Lock()

    def get(self, what):
        with urllib.request.urlopen(f"{self.url}/api/{what}", timeout=5) as r:
            return json.load(r).get("hub") or {}

    def read_members(self):
        h = self.get("config")
        read = lambda k: {norm(e["code"]): str(e.get("call", "")).upper() for e in h.get(k) or [] if e.get("code") and e.get("call")}
        admins, members = read("admin_codes"), read("member_codes")
        self.codes = {**members, **admins}
        self.admins = {fp(c) for c in admins}
        self.members = [{"call": str(e.get("call", "")).upper(), "at": e.get("at")} for e in h.get("member_codes") or [] if e.get("code")]
        self.owners = {r.get("name"): str(r.get("owner") or "").upper() for r in h.get("receivers") or []}
        self.calls = {fp(c): call for c, call in self.codes.items()}

    def ask(self, members):
        try:
            if members:
                self.read_members()
                self.members_at = time.monotonic()
            h = self.get("status")
            self.receivers = [receiver(s, self.owners.get(s["name"], "")) for s in h.get("streams", []) if s.get("rx")]
            self.waiting = [waiting(j) for j in h.get("joins") or [] if j.get("state") == "waiting"]
            self.error = ""
        except Exception as e:
            say(f"Lynx-Edge at {self.url}: {type(e).__name__}: {e}")
            self.receivers, self.waiting, self.error = [], [], "The hub's own program isn't answering."
        self.at = time.monotonic()

    def change(self, name, what, a):
        """Ask the hub to change a receiver; it checks the owner again. (done, what to say)"""
        ok, r = self.post(f"receiver/{urllib.parse.quote(name, safe='')}/{what}", a)
        return ok, r if not ok else "" if r.get("changed", True) else "It’s set to that already."

    def post(self, what, a):
        """(True, the hub's answer) or (False, why not, in words)"""
        q = urllib.request.Request(f"{self.url}/api/hub/{what}", json.dumps(a).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(q, timeout=15) as r:
                return True, json.load(r)
        except urllib.error.HTTPError as e:
            try:
                why = json.load(e).get("detail")
            except ValueError:
                why = None
            return False, why if isinstance(why, str) else "The hub wouldn’t take that."
        except Exception as e:
            say(f"Lynx-Edge at {self.url}: {type(e).__name__}: {e}")
            return False, "The hub’s own program isn’t answering: nothing has been changed."

    async def fresh(self, signing_in=False):
        async with self.lock:
            now = time.monotonic()
            members = now - self.members_at > (1 if signing_in else 10)
            if members or now - self.at > EVERY * .9:
                await asyncio.to_thread(self.ask, members)


class Browsers:
    """The browsers that have signed in: public key, the code each came in with
    (its fingerprint only), what it calls itself, and when it was last seen."""

    def __init__(self, path):
        self.path = path
        try:
            with open(path) as f:
                self.all = json.load(f)
        except FileNotFoundError:
            self.all = {}

    def save(self):
        write(self.path, json.dumps(self.all, indent=1).encode())

    def add(self, key, code, device):
        i, now = hashlib.sha256(key).hexdigest()[:16], int(time.time())
        self.all[i] = {"key": key.hex(), "code": code, "device": device, "first": now, "last": now}
        mine = sorted((b["last"], n) for n, b in self.all.items() if b["code"] == code and n != i)
        for _, n in mine[:max(0, len(mine) + 1 - MAX_BROWSERS)]:
            del self.all[n]
        self.save()
        return i

    def drop(self, i):
        if self.all.pop(i, None):
            self.save()


class H3(H3Connection):
    """aioquic announces only WebTransport draft 2, which Chrome and Firefox
    use. Safari, and so every browser on an iPhone, gives up without a word
    unless a later one is there too (aioquic issue 644): draft 7's setting for
    Safari 26, draft 14's for 27. 1 is one session a connection, which is all a
    page uses and needs no flow control."""

    def _get_local_settings(self):
        return {**super()._get_local_settings(), 0xC671706A: 1, 0x14E9CD29: 1}


class Quic(QuicConnection):
    """Safari 27 also wants reset_stream_at offered under the number that the
    extension had in its early drafts; aioquic knows only the final one."""

    def _serialize_transport_parameters(self):
        return super()._serialize_transport_parameters() + (0x17F7586D2CB571 | 0xC0 << 56).to_bytes(8, "big") + b"\0"


class Page(QuicConnectionProtocol):
    hub = browsers = push = None
    admin = ""
    waiting = 0
    open = 0

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.http = self.task = self.session = self.stream = self.me = None
        self.refused, self.buf, self.lines = False, b"", asyncio.Queue(8)

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self.http = H3(self._quic, enable_webtransport=True)
        elif isinstance(event, ConnectionTerminated):
            if self.task:
                self.task.cancel()
            elif not self.refused:
                stage = "before connecting" if self.http is None else "before asking" if self.session is None else "after being let in"
                theirs = getattr(self.http, "received_settings", None) or {}
                say(f"a browser called and gave up {stage}: code {event.error_code} {event.reason_phrase!r}, "
                    f"its settings {' '.join(f'{k:x}={v}' for k, v in theirs.items()) or 'none'}")
        if self.http:
            for e in self.http.handle_event(event):
                self.h3(e)

    def h3(self, e):
        if isinstance(e, HeadersReceived):
            h = dict(e.headers)
            ok = (h.get(b":method") == b"CONNECT" and h.get(b":protocol") in (b"webtransport", b"webtransport-h3")
                  and h.get(b":path") == b"/control" and self.session is None and Page.waiting < MAX_WAITING)
            if ok:
                self.session = e.stream_id
            else:
                self.refused = True
            reply = [(b":status", b"200" if ok else b"403")]
            if b"sec-webtransport-http3-draft02" in h:
                reply.append((b"sec-webtransport-http3-draft", b"draft02"))
            self.http.send_headers(e.stream_id, reply, end_stream=not ok)
            self.transmit()
        elif isinstance(e, DataReceived) and e.stream_id == self.session and e.stream_ended:
            self.close(error_code=0x100)    # the page has gone
        elif isinstance(e, WebTransportStreamDataReceived) and self.session is not None and e.session_id == self.session:
            if self.stream is None:         # the page opens one stream; the talk is all on it, a line at a time
                self.stream = e.stream_id
                self.task = asyncio.ensure_future(self.talk())
            if e.stream_id != self.stream:
                return
            self.buf += e.data
            *lines, self.buf = self.buf.split(b"\n")
            if len(self.buf) > MAX_LINE or any(len(x) > MAX_LINE for x in lines):
                return self.close(error_code=0x100)
            for x in lines:
                try:
                    m = json.loads(x)
                    self.lines.put_nowait(m if isinstance(m, dict) else {})
                except (ValueError, RecursionError, asyncio.QueueFull):
                    return self.close(error_code=0x100)

    def send(self, m):
        self._quic.send_stream_data(self.stream, json.dumps(m).encode() + b"\n")
        self.transmit()

    async def talk(self):
        Page.waiting += 1
        signed = False
        try:
            try:
                async with asyncio.timeout(SIGN_IN_S):
                    why = await self.sign_in()
            finally:
                Page.waiting -= 1
            if why:
                self.send({"sign_in": why})
                await asyncio.sleep(3)      # the page hangs up when it has read that
                return
            signed = True
            Page.open += 1
            say(f"{self.call()} opened a page ({Page.open} now)")
            await self.feed()
        except (asyncio.CancelledError, TimeoutError, AssertionError, ValueError):
            pass
        finally:
            if signed:
                Page.open -= 1
                say(f"a page closed ({Page.open} now)")
            self.close(error_code=0x100)

    async def sign_in(self):
        """None when in, else why the page must ask for the code."""
        await self.lines.get()              # anything: it only opens the stream
        challenge = secrets.token_hex(32)
        self.send({"challenge": challenge})
        m = await self.lines.get()
        try:
            key, sig = bytes.fromhex(m["key"]), bytes.fromhex(m["sig"])
            if len(sig) != 64:
                raise ValueError
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key).verify(
                encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                b"lynx-control-key\n" + challenge.encode(), ec.ECDSA(hashes.SHA256()))
        except (KeyError, TypeError, ValueError, InvalidSignature):
            return "key"
        await Page.hub.fresh(signing_in=True)
        if Page.hub.error:
            return "hub"
        i = hashlib.sha256(key).hexdigest()[:16]
        if m.get("proof"):
            msg = "\n".join(("lynx-control-member", challenge, key.hex())).encode()
            code = next((c for c in Page.hub.codes if hmac.compare_digest(
                hmac.new(c.encode(), msg, hashlib.sha256).hexdigest().encode(), str(m["proof"]).encode())), None)
            if code is None:
                say("a browser tried an Enigma code that isn't in use")
                await asyncio.sleep(1)
                return "wrong"
            if Page.open >= MAX_PAGES:
                return "full"
            device = re.sub(r"[^A-Za-z0-9 .,()-]", "", str(m.get("device", "")))[:40] or "a browser"
            self.me = Page.browsers.add(key, fp(code), device)
            say(f"{self.call()} signed in a new browser: {device}")
            return None
        b = Page.browsers.all.get(i)
        if not b or b["code"] not in Page.hub.calls:
            return "new" if not b else "old"
        if Page.open >= MAX_PAGES:
            return "full"
        self.me, b["last"] = i, int(time.time())
        Page.browsers.save()
        return None

    def call(self):
        """Whose this browser is now, or None if it has been removed or its code replaced."""
        b = Page.browsers.all.get(self.me)
        return Page.hub.calls.get(b["code"]) if b else None

    def powers(self):
        """Whether this browser came in with an admin code that is still in use."""
        b = Page.browsers.all.get(self.me)
        return bool(b) and b["code"] in Page.hub.admins

    def view(self):
        call, powers = self.call(), self.powers()
        everyone = powers or bool(Page.admin) and call == Page.admin
        mine = lambda c: everyone or c == call
        return {"call": call, "admin": everyone, "powers": powers, "error": Page.hub.error,
                **({"waiting": Page.hub.waiting, "members": Page.hub.members,
                    "push": {"key": Page.push.public, "on": self.me in Page.push.to}} if powers else {}),
                "receivers": [r if r["owner"] == call else {**r, "set": r["set"] if powers else None, "wifi": None}
                              for r in Page.hub.receivers if mine(r["owner"])],
                "browsers": [{"id": i, "call": Page.hub.calls[b["code"]], "device": b["device"], "first": b["first"],
                              "last": b["last"], "me": i == self.me, "admin": b["code"] in Page.hub.admins}
                             for i, b in sorted(Page.browsers.all.items(), key=lambda x: -x[1]["last"])
                             if b["code"] in Page.hub.calls and mine(Page.hub.calls[b["code"]])]}

    async def change(self, what, m):
        """One change, "tune" or "wifi", if the receiver is this member's own; an admin may tune any."""
        name, call, admin = m.get("name"), self.call(), what == "tune" and self.powers()
        if not call or not any(r["name"] == name and (admin or r["owner"] == call) and r["set" if what == "tune" else "wifi"]
                               for r in Page.hub.receivers):
            return {"name": str(name)[:64], "ok": False, "text": "That isn’t a receiver you can change here."}
        a = {k: m.get(k) for k in (("freq_khz", "sr") if what == "tune" else ("do", "ssid", "psk", "open"))}
        ok, text = await asyncio.to_thread(Page.hub.change, name, what, {**a, "by": call, **({"admin": True} if admin else {})})
        # Never the password, nor whether there was one.
        asked = (f"{str(a['freq_khz'])[:12]} kHz, {str(a['sr'])[:8]}" if what == "tune"
                 else f"Wi-Fi {str(a['do'])[:8]!r} {str(a['ssid'])[:32]!r}")
        say(f"{call} asked for {name}: {asked}: {'done' if ok else 'refused'}{' (' + text + ')' if text else ''}")
        Page.hub.at = -1e9              # so that the page has the new settings at once
        return {"name": name, "ok": ok, "text": text}

    async def admin_job(self, m):
        """Approve or refuse a receiver, issue or cancel a member's code, update a receiver, or notifications."""
        what, a = next(((k, m[k]) for k in ("join", "code", "update", "push") if isinstance(m.get(k), dict)), (None, {}))
        said = {"what": what, "id": str(a.get("id") or a.get("call") or a.get("name") or "")[:64], "do": str(a.get("do", ""))[:10]}
        call = self.call()
        if not call or not self.powers():
            return {**said, "ok": False, "text": "That needs an admin code."}
        whole = lambda x: x if isinstance(x, int) and not isinstance(x, bool) else None
        do, ok, r = said["do"], False, "The hub wouldn’t take that."
        if what == "join" and do in ("approve", "refuse"):
            j = next((j for j in Page.hub.waiting if j["id"] == a.get("id")), None)
            if not j:
                r = "That request has gone: the receiver has stopped asking, or somebody else has dealt with it."
            else:
                b = {"by": call}
                if do == "approve":
                    b.update(freq_khz=whole(a.get("freq_khz")), sr=whole(a.get("sr")), replaces=str(a.get("replaces") or "")[:64])
                ok, r = await asyncio.to_thread(Page.hub.post, f"join/{j['id']}/{do}", b)
                said["text"] = f"{r.get('name')} is approved: it joins within a minute." if ok and do == "approve" else "Refused." if ok else r
            say(f"{call}: {do} the receiver of {(j or {}).get('owner') or '?'}: {'done' if ok else r}")
        elif what == "code" and do in ("issue", "cancel"):
            ok, r = await asyncio.to_thread(Page.hub.post, "member_code", {"do": do, "call": str(a.get("call", ""))[:16], "by": call})
            if ok and do == "issue":
                said["code"] = r["code"]    # to this page, this once
            say(f"{call}: {do} a code for {str(a.get('call', ''))[:16]!r}: {'done' if ok else r}")
            Page.hub.members_at = -1e9
        elif what == "update" and any(x["name"] == a.get("name") for x in Page.hub.receivers):
            ok, r = await asyncio.to_thread(Page.hub.post, f"receiver/{urllib.parse.quote(a['name'], safe='')}/update?by={urllib.parse.quote(call)}", {})
            said["text"] = "Asked it to update: it takes a few minutes, and the picture drops once." if ok else r
            say(f"{call}: update {a['name']}: {'asked' if ok else r}")
        elif what == "push" and do in ("on", "off", "test"):
            try:
                if do == "on":
                    Page.push.add(self.me, a)
                    say(f"{call} turned notifications on for a browser")
                if do == "off":
                    Page.push.drop(self.me)
                    ok = True
                else:
                    ok = await asyncio.to_thread(Page.push.send, self.me, "Lynx Control",
                                                 "Notifications work. You’ll get one when a receiver wants approval.", "test")
                    r = "The push service wouldn’t take it: see this service’s log."
            except (KeyError, TypeError, ValueError) as e:
                r = str(e) if type(e) is ValueError and "browser" in str(e) else "That browser’s answer made no sense."
        Page.hub.at = -1e9
        said.setdefault("text", "" if ok else r)
        return {**said, "ok": ok}

    async def feed(self):
        while True:
            await Page.hub.fresh()
            if self.call() is None:
                self.send({"sign_in": "old"})
                await asyncio.sleep(3)
                return
            v = self.view()
            self.send(v)
            try:
                async with asyncio.timeout(EVERY):
                    m = await self.lines.get()
            except TimeoutError:
                continue
            if isinstance(m.get("tune"), dict):
                self.send({"tuned": await self.change("tune", m["tune"])})
                continue
            if isinstance(m.get("wifi"), dict):
                self.send({"wifi_said": await self.change("wifi", m["wifi"])})
                continue
            if any(isinstance(m.get(k), dict) for k in ("join", "code", "update", "push")):
                self.send({"admin_said": await self.admin_job(m)})
                continue
            gone = m.get("remove")
            for b in v["browsers"]:         # its own member's only, or any for the admin
                if b["id"] == gone:
                    say(f"{v['call']} removed a browser of {b['call']}'s: {b['device']}")
                    Page.browsers.drop(gone)


async def watch():
    """Tell the admins' browsers of each new receiver that wants approving, once."""
    push, hub, names = Page.push, Page.hub, {"minitiouner": "MiniTiouner", "picotuner": "PicoTuner", "knucker": "Knucker"}
    tries = {}
    while True:
        await asyncio.sleep(WATCH_S)
        try:
            for b in [b for b in push.to if b not in Page.browsers.all]:
                push.drop(b)
            if not push.to:
                continue
            await hub.fresh()
            now = int(time.time())
            for j in hub.waiting:
                # The same receiver asking afresh (switched off and on) isn't news for half an hour.
                keys = [j["id"], f"{j['owner'] or j['was']} {j['host']}"]
                if any(now - push.told.get(k, 0) < 1800 for k in keys[1:]) or keys[0] in push.told:
                    push.told.setdefault(keys[0], now)
                    continue
                to = [b for b in push.to if Page.browsers.all.get(b, {}).get("code") in hub.admins]
                text = ", ".join(x for x in (names.get(j["tuner"]), f"{j['town']} {j['locator']}".strip()) if x)
                went = [await asyncio.to_thread(push.send, b, f"{j['owner'] or j['was'] or 'A member'}’s receiver wants approval",
                                                (text + ". " if text else "") + "Tap to see it.", "join-" + j["id"]) for b in to]
                say(f"a receiver of {j['owner'] or j['was'] or '?'} wants approving: told {sum(went)} of {len(to)} browsers")
                tries[j["id"]] = tries.get(j["id"], 0) + 1
                if any(went) or not to or tries[j["id"]] >= 5:
                    push.told.update(dict.fromkeys(keys, now))
                    push.told = {k: t for k, t in push.told.items() if now - t < 86400}
                    push.save()
        except Exception as e:
            say(f"looking for receivers to approve: {type(e).__name__}: {e}")


async def main():
    ap = argparse.ArgumentParser(description="Lynx Control: members see their own receivers on a web page, over one UDP port.")
    ap.add_argument("--host", help="this machine's public IPv4 address (left out: the one in the members' Enigma codes)")
    ap.add_argument("--port", type=int, default=9920, help="a spare UDP port that reaches this machine")
    ap.add_argument("--admin", default="", help="the callsign that sees every receiver")
    ap.add_argument("--edge", default="http://127.0.0.1:8081", help="Lynx-Edge on this machine")
    ap.add_argument("--keep", default=os.path.expanduser("~/.lynx-control"), help="where the keys are kept")
    ap.add_argument("--list", action="store_true", help="print hub.json, which goes beside the page, and stop")
    a = ap.parse_args()
    os.makedirs(a.keep, mode=0o700, exist_ok=True)
    certs = Certificates(a.keep)
    hub = Page.hub = Hub(a.edge.rstrip("/"))
    try:
        hub.read_members()
    except Exception as e:
        sys.exit(f"Lynx-Edge at {hub.url} doesn't answer ({type(e).__name__}: {e}).")
    if not a.host and not hub.codes:
        sys.exit("The hub has issued no Enigma codes, so there is nobody to let in: issue one on its Receivers page.")
    host = a.host or code_address(next(iter(hub.codes)))
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        sys.exit(f"--host {host}: give the IPv4 address, as a number. A browser given a name may choose IPv6, which this doesn't answer.")
    if a.list:
        return print(certs.listing(f"{host}:{a.port}"))
    Page.browsers = Browsers(os.path.join(a.keep, "browsers.json"))
    Page.push = Push(a.keep)
    Page.admin = a.admin.strip().upper()
    conf = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False, max_datagram_frame_size=65536, idle_timeout=30,
                             reliable_stream_reset=True)
    now = certs.use(conf)
    aioquic.asyncio.server.QuicConnection = Quic
    await serve("0.0.0.0", a.port, configuration=conf, create_protocol=Page)
    say(f"Lynx Control on {host} UDP {a.port}: {len(hub.codes)} members with a code, {len(hub.owners)} receivers, "
        f"{len(Page.browsers.all)} browsers signed in before. Certificates until {certs.ends():%B %Y}.")
    if not Page.admin:
        say("No --admin callsign: everyone sees only their own receivers.")
    elif Page.admin not in hub.codes.values():
        say(f"{Page.admin} has no Enigma code yet: issue one on the hub's Receivers page to sign in with.")
    watching = asyncio.ensure_future(watch())   # kept, or it may be thrown away half way
    while not watching.done():
        await asyncio.sleep(60)
        if min(max(certs.turn(), 0), len(certs.certs) - 1) != now:
            now = certs.use(conf)
            say("next certificate")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
