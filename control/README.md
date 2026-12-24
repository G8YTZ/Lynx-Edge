# Lynx Control, step 2 (a test)

A web page where members see their own remote receivers live, over one spare UDP port, with no web server. It can't change anything yet: settings are step 3.

It is a separate program: the hub isn't changed or restarted. It reads the hub's status, its members' Enigma codes and its receivers' owners from this machine only, and never sends a code, a key, an address or anything about Wi-Fi to a page.

## Setting up

On the hub's machine, with a UDP port that reaches it and that the hub doesn't use:

```
git clone -q -b control-page https://github.com/G8YTZ/Lynx-Edge.git ~/lynx-control
python3 -m venv ~/lynx-control/venv
~/lynx-control/venv/bin/pip install -q aioquic
~/lynx-control/venv/bin/python3 ~/lynx-control/control/gate.py --list
```

The last line prints the hub's address and its certificates' fingerprints for the next five years. Nothing in it is secret. Save it as `docs/control/hub.json`, beside the page (GitHub Pages serves `docs`). Then run it:

```
~/lynx-control/venv/bin/python3 -u ~/lynx-control/control/gate.py --admin G8YTZ
```

`--admin` is the callsign that sees every receiver and every signed-in browser. Everything it keeps is in `~/.lynx-control`; lose `hub-key.pem` or `hub-certs.pem` and `hub.json` has to be made again.

## Signing in

A member enters their Enigma code once. The browser makes a private key that can't be copied out of it, and the hub remembers the public half. A valid code lets a browser straight in. Under **Signed-in browsers** a member can remove their own, and the admin anyone's; issuing a member a new code on the hub's Receivers page puts all their browsers out. A shared joining code, with no callsign, doesn't sign anyone in.

Safari can forget a site that hasn't been opened for a week: the member enters the code again.

## Browsers

Chrome, Edge or Firefox (current), or Safari 26.4 or later. The link itself has worked in Chrome, Firefox, Safari on a Mac and Safari on an iPhone; signing in has been tried in Chrome only so far.
