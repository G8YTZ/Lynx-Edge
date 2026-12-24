#!/usr/bin/env python3
"""Lynx Control, step 1: can an ordinary web page talk to the hub over UDP?

Look, don't touch. It shows a page the remote receivers' state, live, and
can change nothing. Step 2 (a member's Enigma code, their own receivers,
settings) only follows if this works on the browsers people have.

    page in a browser <--WebTransport, one UDP port--> this <--loopback--> Lynx-Edge

Why (Justin, 24 Dec 2026): a receiver can be on any network, so its owner can
only reach it through the hub; BATC can't share its web login or pass HTTPS
through; and nobody should have to look after another website. The page is a
plain file that can sit anywhere, and the hub's machine already has spare UDP
ports.

It is a program of its own, on a port of its own. It asks this machine's
Lynx-Edge for its status, as the dashboard does, only while a page is open,
and passes on the fields in receiver() and nothing else: no viewer's or
receiver's address, no Wi-Fi, no key. Only a page with the link it prints is
answered.

    python3 gate.py --host ADDRESS --port 9920
"""
import argparse
import asyncio
import datetime
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import sys
import time
import urllib.request

import aioquic.asyncio.server
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived, WebTransportStreamDataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, ProtocolNegotiated
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

PAGE = "https://g8ytz.github.io/Lynx-Edge/control/"
CERT_DAYS = 13              # a browser takes a certificate by its hash only if it lasts 14 days at most
MAX_PAGES = 20
EVERY = 2.0


def files(folder):
    """The certificate and the link's secret, kept so that a restart leaves
    the link as it was, until the certificate has a day left."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    crt, key, tok = (os.path.join(folder, n) for n in ("cert.pem", "key.pem", "token"))
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        with open(crt, "rb") as f:
            c = x509.load_pem_x509_certificate(f.read())
        fresh = c.not_valid_after_utc - now > datetime.timedelta(days=1) and os.path.exists(key)
    except (OSError, ValueError):
        fresh = False
    if not fresh:
        k = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lynx Control")])
        start = now - datetime.timedelta(hours=1)
        c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(start)
             .not_valid_after(start + datetime.timedelta(days=CERT_DAYS))
             .add_extension(x509.SubjectAlternativeName([x509.DNSName("lynx-control")]), False)
             .sign(k, hashes.SHA256()))
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
        with open(crt, "wb") as f:
            f.write(c.public_bytes(serialization.Encoding.PEM))
    if not os.path.exists(tok):
        with os.fdopen(os.open(tok, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(secrets.token_urlsafe(16))
    with open(tok) as f:
        token = f.read().strip()
    digest = hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()
    return crt, key, token, digest, c.not_valid_after_utc


def receiver(s):
    """What a page is given about one receiver. Add to this with care."""
    r = s["rx"]
    fresh = 0 <= r.get("heard_s", -1) <= 10
    return {"name": s["name"], "on_air": bool(s.get("on_air")), "heard_s": r.get("heard_s", -1),
            "status": r.get("status", "") if fresh else "", "quality": r.get("quality", "") if fresh else "",
            "site": r.get("site", ""), "tuner": r.get("tuner", ""), "version": r.get("version", ""),
            "fault": r.get("fault", "")}


def ipv4(host):
    """The link carries the IPv4 number: given a name, a browser may choose IPv6, which this doesn't answer."""
    try:
        found = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    except OSError as e:
        sys.exit(f"No IPv4 address found for {host!r} ({e}). Give --host the hub's public name or IPv4 address.")
    if not ipaddress.ip_address(found).is_global and found != host:
        sys.exit(f"This machine knows {host} by an address that works only from inside, {found}.\n"
                 "Give --host the number that the outside world uses.")
    return found


class Hub:
    """The status of this machine's Lynx-Edge, asked for only while a page is
    open, once however many are."""

    def __init__(self, url):
        self.url, self.at, self.line, self.lock = url, 0.0, b"", asyncio.Lock()

    def ask(self):
        try:
            with urllib.request.urlopen(self.url, timeout=5) as r:
                hub = json.load(r).get("hub") or {}
            return {"receivers": [receiver(s) for s in hub.get("streams", []) if s.get("rx")]}
        except Exception as e:
            print(f"Lynx-Edge at {self.url}: {type(e).__name__}: {e}", flush=True)
            return {"error": "The hub's own status can't be read just now."}

    async def now(self):
        async with self.lock:
            if time.monotonic() - self.at > EVERY * 0.9:
                self.line = json.dumps(await asyncio.to_thread(self.ask)).encode() + b"\n"
                self.at = time.monotonic()
            return self.line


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
    hub = token = None
    count = 0

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.http = self.task = self.session = None
        self.refused = False

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self.http = H3(self._quic, enable_webtransport=True)
        elif isinstance(event, ConnectionTerminated):
            if self.task:
                self.task.cancel()
            elif not self.refused:
                stage = "before connecting" if self.http is None else "before asking" if self.session is None else "after being let in"
                theirs = getattr(self.http, "received_settings", None) or {}
                print(f"a browser called and gave up {stage}: code {event.error_code} {event.reason_phrase!r}, "
                      f"its settings {' '.join(f'{k:x}={v}' for k, v in theirs.items()) or 'none'}", flush=True)
        if self.http:
            for e in self.http.handle_event(event):
                self.h3(e)

    def h3(self, e):
        if isinstance(e, HeadersReceived):
            h = dict(e.headers)
            token = h.get(b":path", b"").decode("ascii", "replace").rpartition("/")[2]
            ok = (h.get(b":method") == b"CONNECT" and h.get(b":protocol") in (b"webtransport", b"webtransport-h3")
                  and hmac.compare_digest(token.encode(), Page.token.encode())
                  and self.session is None and Page.count < MAX_PAGES)
            if ok:
                self.session = e.stream_id
            else:
                self.refused = True
                print("refused a call: wrong link, or too many pages open", flush=True)
            reply = [(b":status", b"200" if ok else b"403")]
            if b"sec-webtransport-http3-draft02" in h:
                reply.append((b"sec-webtransport-http3-draft", b"draft02"))
            self.http.send_headers(e.stream_id, reply, end_stream=not ok)
            self.transmit()
        elif isinstance(e, WebTransportStreamDataReceived):
            # The page opens one stream and says anything at all; it is
            # answered on it, a line at a time, until it goes away.
            if self.task is None and self.session is not None and e.session_id == self.session:
                self.task = asyncio.ensure_future(self.feed(e.stream_id))

    async def feed(self, stream):
        Page.count += 1
        print(f"page open ({Page.count} now)", flush=True)
        try:
            while True:
                self._quic.send_stream_data(stream, await Page.hub.now())
                self.transmit()
                await asyncio.sleep(EVERY)
        except (asyncio.CancelledError, AssertionError, ValueError):
            pass
        finally:
            Page.count -= 1
            print(f"page closed ({Page.count} now)", flush=True)


async def main():
    ap = argparse.ArgumentParser(description="Lynx Control, step 1: the receivers' state on a web page, over one UDP port.")
    ap.add_argument("--host", required=True, help="this machine's public name or IPv4 address, for the link")
    ap.add_argument("--port", type=int, default=9920, help="a spare UDP port that reaches this machine")
    ap.add_argument("--edge", default="http://127.0.0.1:8081", help="Lynx-Edge on this machine")
    ap.add_argument("--page", default=PAGE)
    ap.add_argument("--keep", default=os.path.expanduser("~/.lynx-control"), help="where the certificate is kept")
    a = ap.parse_args()
    address = ipv4(a.host)
    crt, key, Page.token, digest, until = files(a.keep)
    Page.hub = Hub(a.edge.rstrip("/") + "/api/status")
    conf = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False, max_datagram_frame_size=65536, idle_timeout=30,
                             reliable_stream_reset=True)
    aioquic.asyncio.server.QuicConnection = Quic
    conf.load_cert_chain(crt, key)
    first = await asyncio.to_thread(Page.hub.ask)
    print(first.get("error") or "Lynx-Edge has " + (", ".join(r["name"] for r in first["receivers"]) or "no remote receivers"))
    await serve("0.0.0.0", a.port, configuration=conf, create_protocol=Page)
    print(f"\nOpen this (it works until {until:%d %B %Y}):\n\n  {a.page}#{address}:{a.port}/{digest}/{Page.token}\n\nCtrl-C to stop.\n", flush=True)
    await asyncio.sleep((until - datetime.datetime.now(datetime.timezone.utc)).total_seconds())
    print("The certificate has run out: start this again for a new link.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    except OSError as e:
        sys.exit(f"Can't start: {e}")
