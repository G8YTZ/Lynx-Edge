# Lynx Control (a test)

A web page where members see their own remote receivers live and retune them, over one spare UDP port, with no web server.

It is a separate program: the hub isn't changed or restarted. It reads the hub's status, its members' Enigma codes and its receivers' owners from this machine only, and never sends a code, a key, an address or anything about Wi-Fi to a page.

## Setting up

On the hub's machine, as your normal user, with a UDP port that reaches it and that the hub doesn't use (9920):

```
curl -fsSL https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/control-page/control/install.sh | bash -s G8YTZ
```

The callsign is the admin's: it sees every receiver and every signed-in browser. It runs as the service `lynx-control`, which starts with the machine. Run the same line again to update it. To see what it's doing: `sudo journalctl -fu lynx-control`.

The first time, print the hub's address and its certificates' fingerprints for the next five years:

```
~/lynx-control/venv/bin/python3 ~/lynx-control/control/gate.py --list
```

Nothing in it is secret. Save it as `hub.json` beside the page, `docs/control/index.html`. The two files work from any https site; here GitHub Pages serves `docs`. Moving them to another address later means everyone signs in again.

Everything it keeps is in `~/.lynx-control`; lose `hub-key.pem` or `hub-certs.pem` and `hub.json` has to be made again, so keep a copy, privately.

## Signing in

A member enters their Enigma code once. The browser makes a private key that can't be copied out of it, and the hub remembers the public half. A valid code lets a browser straight in. Under **Signed-in browsers** a member can remove their own, and the admin anyone's; issuing a member a new code on the hub's Receivers page puts all their browsers out. A shared joining code, with no callsign, doesn't sign anyone in.

Safari can forget a site that hasn't been opened for a week: the member enters the code again.

## Retuning

**Change** on a receiver sets its frequency and symbol rate (a Knucker: bandwidth). Members can change only their own; the admin sees everybody's but also changes only their own here, and any on the hub's own page. The hub signs the change and sends it until the receiver confirms, or keeps it for a receiver that is off. It needs a hub from version 0.36.0; with an older one the page only shows.

## Browsers

Chrome, Edge or Firefox (current), or Safari 26.4 or later. The link itself has worked in Chrome, Firefox, Safari on a Mac and Safari on an iPhone; so has signing in.
