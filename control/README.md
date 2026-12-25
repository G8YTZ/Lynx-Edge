# Lynx Control (a test)

A web page where members see their own remote receivers live, retune them and look after their Wi-Fi, over one spare UDP port, with no web server.

It is a separate program: the hub isn't changed or restarted. It reads the hub's status, its members' Enigma codes and its receivers' owners from this machine only, and never sends a code, a key, an address or a Wi-Fi password to a page. The names of a receiver's Wi-Fi networks go to its owner only.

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

Everything it keeps is in `~/.lynx-control`; lose `hub-key.pem` or `hub-certs.pem` and `hub.json` has to be made again, so keep a copy, privately. `backup/hub-backup.sh` does that every night: a Synology, or any Linux machine, fetches the hub's settings and this folder over SSH and keeps them encrypted. Run `bash hub-backup.sh setup` there and follow what it says.

## Signing in

A member enters their Enigma code once. The browser makes a private key that can't be copied out of it, and the hub remembers the public half. A valid code lets a browser straight in. Under **Signed-in browsers** a member can remove their own, and the admin anyone's; issuing a member a new code on the hub's Receivers page puts all their browsers out. A shared joining code, with no callsign, doesn't sign anyone in.

Safari can forget a site that hasn't been opened for a week: the member enters the code again.

## Admins

An admin signs in with an admin code, issued on the hub's own page under Remote receivers (hub 0.39.0 or later) and nowhere else. They see every receiver and can:

- approve or refuse a receiver that asks to join, after checking its six digits
- issue, replace and cancel members' Enigma codes
- retune any receiver, or ask it to update its software. Its Wi-Fi stays its owner's.

One code for each admin, never shared. Cancelling it on the hub's page puts that admin's browsers out at once. The callsign given to `install.sh` only sees everything; it needs an admin code to change anything.

**Turn on notifications** sends that browser a message when a receiver wants approval. On an iPhone or iPad, first press Share, then Add to Home Screen, and sign in again from there. They are standard web push, sent from here straight to the browser maker's own service (Apple, Google, Mozilla or Microsoft) and encrypted for that browser, so this machine must be able to make HTTPS connections out. `push-key.pem` and `push.json` hold what they need. If the page moves to another address, everyone turns them on again.

## Retuning

**Change** on a receiver sets its frequency and symbol rate (a Knucker: bandwidth). Members can change only their own; an admin any. The hub signs the change and sends it until the receiver confirms, or keeps it for a receiver that is off. It needs a hub from version 0.36.0; with an older one the page only shows.

## Wi-Fi

Open a receiver with its triangle. Under **Wi-Fi** are the networks it knows, up to three, with how each is doing. Its owner can add one, change its password, test it, move the receiver to it or remove it. The receiver has to be connected. At start-up it joins the one ticked as preferred first.

- A test, or a move to a network that can't reach the hub, ends with the receiver back where it was, by itself, within about 3 minutes.
- A network can't be removed, nor the password of the one in use changed, unless another has reached the hub for an hour without a break. The hub and the receiver both check.
- A password goes to the hub over the page's encrypted link, stays in its memory until the receiver has it, and goes on encrypted with that receiver's key. It is never on the hub's disk or in a log, and nobody can read it back. If the hub restarts first, the page asks for it again.

It needs a hub from version 0.37.0.

## Browsers

Chrome, Edge or Firefox (current), or Safari 26.4 or later. The link itself has worked in Chrome, Firefox, Safari on a Mac and Safari on an iPhone; so has signing in.
