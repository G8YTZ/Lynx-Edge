# Lynx Control, step 1 (a test)

A web page that shows the hub's remote receivers live, over one spare UDP port, with no web server. It can't change anything. If it works on the browsers people have, step 2 is a member's Enigma code, their own receivers, and their settings.

It is a separate program: the hub isn't changed or restarted, and Ctrl-C ends it.

On the hub's machine, with a UDP port that reaches it and that the hub doesn't use:

```
git clone -q -b control-page https://github.com/G8YTZ/Lynx-Edge.git ~/lynx-control
python3 -m venv ~/lynx-control/venv
~/lynx-control/venv/bin/pip install -q aioquic
~/lynx-control/venv/bin/python3 -u ~/lynx-control/control/gate.py --host THE-HUBS-ADDRESS --port 9920
```

It prints a link. Anyone with the link can see each receiver's name, place, tuner, version and signal; it never carries an address, a key or anything about Wi-Fi. The link lasts 13 days, because a browser accepts a certificate by its fingerprint only if it lasts two weeks at most. Renewing that by itself is still to be solved.

The page is `docs/control/index.html`, for GitHub Pages.

Needs Chrome, Edge or Firefox (current), or Safari 26.4. Tried so far in Chrome only.
