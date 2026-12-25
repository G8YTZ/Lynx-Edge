# Lynx-Edge

**One SRT feed in, several independent streams out.** Lynx-Edge takes the SRT tap from a [Lynx-Tx](https://github.com/G8YTZ/Lynx-DATV-Tx) transmitter and forwards it to BATC, to other edge servers, or to your own monitor, each on its own independent output. It has a live signal-flow dashboard and a web config portal, so you can see at a glance what's going where.

Part of the Lynx family of amateur DATV tools by G8YTZ.

**Not just for Lynx.** Lynx-Edge was built as the distribution stage of a Lynx chain (Lynx-Tx at the repeater, Lynx-Edge passing the stream on, Lynx receivers and apps watching), but it takes any MPEG transport stream over SRT. OBS, vMix, ffmpeg, a hardware encoder or a phone app such as Larix can feed it, and it does the same job for them: one feed in, BATC and as many SRT copies or re-encodes out as the line will carry. See [Feeding it from OBS or anything else](#feeding-it-from-obs-or-anything-else).

![Lynx-Edge dashboard at GB3JT: the Lynx-Tx tap in, two programmes, out to BATC by RTMP and an SRT copy as transmitted](docs/dashboard.png)

```
Lynx-Tx --SRT--> TSDuck ingest --> fan-out --+--> ffmpeg  RTMP H.264 1080p --> BATC
                                             +--> TSDuck  SRT copy, bit for bit --> edge server
                                             +--> ffmpeg  SRT H.265 720p --> your Mac
```

## What it does

- **Ingest:** Listens for the Lynx-Tx SRT tap (or calls it) and takes the stream in untouched, with TSDuck. One sender at a time: if it drops, the listener starts afresh, so its next call gets in about a second later.
- **Independent outputs:** Every output runs in its own process. If BATC drops, nothing else notices, and each output retries on its own.
- **RTMP outputs:** H.264 on Intel Quick Sync (decode, scale and encode all on the GPU), software x264, or H.265 copy for Enhanced RTMP. AAC stereo sound, mixed down from 5.1 when needed. Constant bit rate by default (the rate set is the rate sent); give a **peak** above it for variable rate, where the rate set is the average and no second goes over the peak. For BATC, about 1 Mb/s on average is kind to their bandwidth bill: 1080p at 1000 kb/s average with a 2000 kb/s peak, AAC 128 kb/s.
- **SRT outputs:** Copy, bit for bit as transmitted: both programmes, 5.1 sound, the programme guide (EPG), the NIT and the time, sent by TSDuck. Or re-encode to H.265 or H.264 at a lower resolution and bitrate (one programme; sound passed through).
- **Public viewing:** Many viewers on one SRT port, every packet untouched, with streams from other repeaters alongside this box's own. A live list of who's watching, with Disconnect and Block. (Linux.)
- **Caller or listener:** An SRT output either dials out to a server, or listens so a viewer (VLC, the Lynx Apple TV app) can dial in.
- **Resolution:** 2160p, 1080p or 720p, down-scaling only.
- **Programme choice:** Each re-encoding output (BATC, or an H.264/H.265 SRT feed) takes one programme. Config's **Programme** menu lists those in the stream by name (for example "1: GB3JT" and "2: GB3JT 4K"); Automatic takes the first. If the chosen programme leaves the stream (the carousel switched off), the output falls back to the first and says so in its log.
- **Follows the source:** Lynx-Edge reads the stream's programme tables. When the transmitted format changes (AAC to AC-3, or a second programme appearing), the re-encoding outputs, and copies of one programme, restart themselves to match; copies of the whole stream just carry on.
- **Dashboard:** A live diagram of every port and leg, coloured by state, with codec, resolution, sound format, bitrate and speed for each.
- **Data line:** Total in and out, measured live, against an optional uplink budget set in Config.
- **Bitfocus Companion:** Start, stop and restart outputs from buttons.
- **SNMP monitoring:** A built-in, read-only SNMP agent for Home Assistant and the like, on the same MIB as Lynx-Tx.
- **One-click updates:** The dashboard shows an Update button when a newer version is on GitHub.

## Install

Lynx-Edge runs on **Debian 12 or 13**, on an Intel mini PC (a NUC, an N95 or N100 box, ideally with Quick Sync) or an ARM board (a ROCK 5C, a Pi). A server install with no desktop is ideal.

> **Windows is deprecated.** Earlier versions also ran on Windows, but its SRT library drops bursty streams such as the Lynx-Tx tap (see [Why Windows is deprecated](#why-windows-is-deprecated)). The Windows version is now deprecated and will not be developed any further; move a Windows box to Debian.

As your normal user (not root):

```bash
curl -fsSL https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/main/install.sh | bash
```

The installer:

1. Installs Python with FastAPI and uvicorn (in a venv if the system's FastAPI is too old), ffmpeg with SRT, and TSDuck.
2. On Intel, installs the VA-API driver, so the **Quick Sync** choices use the GPU (through VA-API). On Debian the encoding driver is in **non-free**: if the installer says no encoder was found, add `non-free` to your apt sources and run it again. Copy outputs never need it.
3. Copies Lynx-Edge to `~/lynx-edge` and keeps your settings when run again.
4. Runs it as the **lynx-edge** systemd service: starts at boot, restarts if it stops (`journalctl -u lynx-edge` for its log). It may use UDP 161 for SNMP without running as root.
5. Opens the ports in `ufw`, if it's on.

On an ARM board there's no Quick Sync: copy outputs are unaffected, and any re-encode uses H.264 software for now.

## Set it up

![Lynx-Edge config portal: input, RTMP and SRT outputs](docs/config.png)


1. Browse to `http://<edge-box>:8081` and open **Config**.
2. **Input:** Leave it as Listener on port 9000 unless you need something else.
3. **Outputs:** Add RTMP or SRT outputs, tick **Enabled**, then **Save and apply**.
   - BATC: `rtmp://rtmp.batc.org.uk/live/<streamname>-<streamkey>` (both from your BATC dashboard).
4. On the Lynx-Tx, set **SRT out** to call `<edge-box>:9000`.

The diagram goes green, leg by leg, as each one comes up. (The screenshots show software H.264, because they were taken on a test box without Quick Sync; on an Intel mini PC, choose the Quick Sync options.)

## Feeding it from OBS or anything else

Anything that sends an **MPEG transport stream over SRT** will do. H.264 or H.265 video, AAC, MP2 or AC-3 sound. Lynx-Edge listens and the sender calls it.

1. **Lynx-Edge:** Config, **Input**: Listener, port 9000, latency 200 ms (more over the internet: about four times the round trip). Leave the passphrase and stream ID empty to start with, then save.
2. **The sender**, here OBS: Settings, Stream, Service **Custom...**, Server:
   ```
   srt://<edge-box>:9000?mode=caller&latency=200000
   ```
   OBS takes the latency in microseconds (200000 is 200 ms). Leave the Stream Key empty. Start Streaming.
   - **ffmpeg:** `ffmpeg -re -i input.mp4 -c copy -f mpegts "srt://<edge-box>:9000?mode=caller&latency=200000"`
   - **A hardware encoder or app:** SRT, caller mode, `<edge-box>` port 9000, MPEG-TS.
3. Within a few seconds the input card goes **LIVE** with the bit rate and the format ("In: H.264 1080p30 · AAC stereo"). Then add your outputs as above.

If the input stays on **WAITING**:

- **Something else has the port.** VLC or another test listener on 9000 stops Lynx-Edge opening it; close it first.
- **The firewall.** Open the SRT port: `sudo ufw allow 9000/udp` (or from the sender's address only).
- **Passphrase or stream ID.** Both must match exactly at each end, or both be empty.
- **The log.** The input card's **Log** button shows what TSDuck makes of each attempt: a refusal, a wrong passphrase, or nothing arriving at all.

A source that isn't Lynx-Tx usually has one programme, so the programme menus show just that one; everything else works the same.

## Watching an SRT output

Add an SRT output in **Listener** mode on a port from 9100 to 9199 (the installer opens that range). Then point any SRT player at the edge box:

- **VLC** on a Mac or PC: Open Network, `srt://<edge-box>:9100`. If it stutters, add `:srt-latency=1000 :network-caching=1500` under Show more options.
- **mpv** on a Mac (Homebrew's mpv has no SRT, so receive with the SRT tools):

  ```bash
  brew install srt mpv
  srt-live-transmit -q "srt://<edge-box>:9100?mode=caller" udp://127.0.0.1:59100 &
  mpv --profile=low-latency --hwdec=videotoolbox udp://127.0.0.1:59100
  ```

  `--hwdec=videotoolbox` matters: without it mpv decodes H.265 in software and struggles above 720p.
- **Apple TV:** Any player app that can call an SRT stream, with the same address.

A listener output serves one viewer at a time, which is what it's for: monitoring. For an audience, use **Public viewing**. Set it to **Copy** for the full transmitted picture and 5.1 sound, or re-encode it to 720p for a lighter feed.

## Public viewing

For an audience: one SRT port, as many viewers as your upload allows, and every viewer gets the stream **exactly as transmitted** (both programmes, 5.1 sound, the programme guide and the time). Nothing is unpacked or rebuilt, so a Lynx Rx watching over the internet sees what it would off air. It also carries other repeaters' streams, so one box can serve a whole group under one name.

![Public viewing on the dashboard](docs/public-viewing.png)

**Set it up** in Config, under **Public viewing**:

- **Public viewing:** On.
- **SRT port:** 8890 is the usual. Forward this one UDP port on your router to the edge box; nothing else needs to face the internet.
- **Public name:** The DNS name viewers use (for example `watch.lynx-datv.uk`). It only builds the viewer URLs on the dashboard.
- **This box's stream name:** For example `gb3jt`. It's fed straight from the input, with no extra hop.
- **Streams from other repeaters:** For example `gb3oo, gb3oo-1, gb3jv:10` (`:10` limits that repeater to ten viewers, its programme streams included).
- **Networks allowed to send a stream in:** Your LAN and SD-WAN, for example `127.0.0.1/32, 192.168.0.0/16`. Nobody else can publish, so nobody can hijack a stream.
- **Viewer limit, all streams:** For every stream together. Every viewer is a full copy of the stream: 20 viewers at 2 Mb/s need 40 Mb/s of upload.
- **Its viewer limit:** This box's own repeater, all its streams together.

**Watching from the edge box's own network:** Many routers don't loop traffic back from their own public address, so viewers on the same network as the edge box can't reach the public name. Point the public name at the edge box's local address in the router's own DNS (on UniFi: Policy Engine, a DNS policy, Host (A) record), allow the viewing port (UDP 8890) from that network to the edge box, and check that rule sits **above** any block rule for that pair of networks. On the edge box's own firewall, 8890 should already be open to all.

**Viewers** open:

```
srt://watch.lynx-datv.uk:8890?streamid=read:gb3jt
```

in ffplay, mpv or any SRT player that sends a stream ID. VLC often drops the `?streamid=` part: it then gets this box's own stream, so `srt://watch.lynx-datv.uk:8890` works for that one.

**Another repeater sends its stream in** by calling the edge box from an allowed network: an SRT output (Lynx-Edge or Lynx-Tx) as **Caller** to the edge box's address, port 8890, stream ID `publish:gb3oo`. A second source for the same stream is refused while the first is sending.

**One programme per stream:** Lynx-Tx sends two programmes (the repeater and the carousel of stills). For simple players and Lynx on Enigma2, also send each programme on its own: add an SRT output per programme, **Caller** to `127.0.0.1` port 8890, **Copy**, with **Programme** set to 1 (stream ID `publish:gb3jt-1`) or 2 (`publish:gb3jt-2`), and add `gb3jt-1, gb3jt-2` to **Streams from other repeaters**. Each carries its own guide and the time; `read:gb3jt` still has everything.

**On the dashboard,** each stream shows its viewer URL (with a Copy button), whether it's on air, and who's watching: address, how long, rate, round trip and lost packets. **Disconnect** drops a viewer (most players reconnect); **Block 1 h** drops them and refuses that address for an hour.

It runs on Linux. Lynx-Edge builds the hub (`hub/lynx_srt_hub.c`, using the SRT library) the first time it's needed; the installer adds what it needs. If another server, such as MediaMTX, already has the port, the hub's log says so.

### Remote receivers

A remote receiver (a Lynx Remote Rx up a mast, or anything that can send SRT) can feed Public viewing from anywhere. Every receiver calls the **receivers' port** by its name, with a **passphrase of its own**, so nothing needs opening where it lives and no port has to be handed out per receiver. Viewers watch it on the viewing port like any other stream:

```
receiver calls:  srt://hub.example.org:9901?streamid=publish:rx-g4xyz&passphrase=ITS-PASSPHRASE
viewers open:    srt://hub.example.org:9900?streamid=read:rx-g4xyz
```

In Config, under **Public viewing**, **+ Receiver** adds one with a new passphrase; give it a stream name, its owner or place, and a viewer limit if wanted. Forward the receivers' port and the control port (UDP) to the box as well as the viewing port. SRT itself refuses a caller without the right passphrase, a second caller is refused while the receiver is connected, and nothing can send to a receiver's stream on the viewing port. (A receiver can still be given a port of its own, as before.)

**The receivers' list.** A viewer that opens the viewing port with the stream ID `list:receivers` gets no video, but one short JSON message per remote receiver (all of them again each second for five seconds, in case one is lost): its stream name, town, locator, whether it is live, the frequency and callsign from its last heartbeat, and its tuner (`minitiouner` or `picotuner` for DVB-S/S2, `knucker` for DVB-T/T2, from 0.40.0). Lynx on a satellite box uses it to list the receivers by itself and show which are live, without pulling any pictures. It never carries an address, an owner's details beyond the callsign in the name, or anything about Wi-Fi.

**The control port** carries each Lynx Remote Rx's heartbeat (lock, frequency, callsign, site, version, MER) and the settings sent back to it. The hub takes a heartbeat only from the address the receiver's passphrase-checked SRT comes from. The dashboard shows it for each receiver.

**Members only: Enigma codes.** On the Receivers page, type a member's callsign, press **Issue code** and Save. Each member gets a code of their own: 35 letters in seven groups of five, carrying this hub's address and control port and 96 random bits, with a check letter so a mistyped code is caught at once. Send it to them yourself; one code does for all their receivers. The hub knows whose receiver is asking from the code it proves it knows (the callsign isn't in the code, so nobody can change theirs into someone else's), and fills in the owner at Approve, fixed. It ignores any join request without a valid code, so nothing shows here for strangers, and neither the hub's address nor any code is in any image or published file. **Cancel** stops new requests with that member's code only; receivers already approved, and their asking again by themselves, aren't affected.

**What is and isn't secret (for BATC).** The amateur transmission itself is never encrypted: anyone with a receiver can watch it off air, and the hub doesn't change that. The security here only guards the doors to the hub:
- A member's **Enigma code** decides which receivers may *ask* to join, and says whose they are. An admin still checks the six-digit code and approves each one by hand.
- Each receiver's **passphrase** encrypts its SRT link to the hub, so nobody else can send pictures under its name. Its **hub key** signs the settings and software updates the hub sends it, so only this hub can change it. Neither protects or hides the radio signal.
- **Watching from the hub needs no passphrase**: viewers open the viewing port by stream name, like any public BATC stream.
- Wi-Fi passwords are kept only on the receiver, never on the hub, and nobody on this page can see them.
- **This page itself** has no accounts, and a hub's receivers' passphrases and keys can be read from it. On a hosted or shared machine, set Config, **Page answers** to *This machine only* and reach it by SSH tunnel, or set a **Page password** (asked of every other machine; never of this one, so a tunnel needs none). The footer warns while a hub's page is open to other machines with no password.
- **Lynxes subscribing** to a receiver through the control port (anyone may) get only what a Lynx shows: its frequency, lock, callsign, place, version and quality figures. Not its session token, Wi-Fi networks, how it is attached, or how its last Update went.

**Adding a receiver: one command.** Copy the join command on the Receivers page (it ends with the Enigma code) and run it on the receiver's Pi, or type the code on the plug-and-play receiver's set-up page. It shows a six-digit code, and the receiver appears at the top of the dashboard under **Receivers asking to join** with a code. If they match, name it and press **Approve**: its passphrase, hub key and settings go to it encrypted (each side makes a fresh X25519 key pair; the code comes from both public keys, so a stranger in the middle would show a different code), and it is managed from here from then on. Approving an existing name gives that receiver new secrets. The hub passes join requests to this page and keeps no secrets of its own for them; at most three waiting per address and 32 in all.

**No one-way streets.** Nothing on this page should need a visit to a receiver. A receiver the hub stops taking (a new passphrase, a new hub key, a rename, a new receivers' port) asks to join again by itself, signed with its hub key; this page still accepts its earlier keys for that, and lets it back in with its current details. A deleted receiver's key is kept a year, so it shows on the dashboard as that receiver and Approve brings it back. A new control port is told to every managed receiver while the old one stays open, until all are heard on the new one (the dashboard shows who it is waiting for). To move this hub, add its new address under *Other addresses* and Save first: receivers learn it and go there once this one stops answering. Receivers roll back an Update that can't reach the hub.

**Its Wi-Fi from here.** Under a managed receiver, **+ Wi-Fi network** adds a network and password (at most 8, first preferred). Save sends them with its settings, passwords encrypted with its hub key. The receiver keeps the network it was set up on too, and if it can't reach this hub for 3 minutes it tries the next known network in range, the last one that worked first.

**Managing a receiver from here.** Tick **Manage it from here** and the receiver gets a hub key. Put its settings block (under the receiver, ready to paste) into the Remote Rx's `/etc/lynx-slave.conf` once; from then on its frequency, symbol rate, name, locator and SRT latency are set on this page, and **Update…** on the dashboard moves it to a new version. The Remote Rx trusts its own key (its repeater's Lynx) and this hub key alike, so either can be withdrawn on its own; whoever controls this box can retune it. Settings carry the time they were saved, so the newest change wins: manage each receiver from one place.

**Owners retuning their own.** With Lynx Control (the `control-page` branch, a separate service) a member signs in to a web page with their Enigma code and changes their own receiver's frequency and symbol rate or bandwidth. It reaches this page as `POST /api/hub/receiver/NAME/tune`, which changes that receiver's tuning and nothing else, disturbs no viewer, and is noted in the log. If this page was open meanwhile, Save here doesn't put the old tuning back; a tuning typed here still wins. Owners look after their Wi-Fi there too (`POST /api/hub/receiver/NAME/wifi`): three networks, Test, Use now, and which one is preferred, as here. A new password is kept in memory until the receiver has filed it, and the network can be tested from then on.

**Admins on Lynx Control.** Issue an admin code under Remote receivers (then Save). Whoever signs in to Lynx Control with it can approve or refuse receivers, issue and cancel members' codes, and retune or update any receiver, and can have a notification when a receiver wants approval. An admin code can't join a receiver, a member's code gives no admin rights, and admin codes can only be issued here. What they change is noted in the log with their callsign. If this page was open meanwhile, Save asks you to reload it first, so that it can't undo their change.

The settings file holds every key, passphrase and code, so from 0.39.0 only the user Lynx-Edge runs as can read it.

**Owners looking after their own Wi-Fi.** The same page lets a member give their receiver up to three networks: add one, change its password, test it, move to it or remove it (`POST /api/hub/receiver/NAME/wifi`). The receiver must be connected. A password goes the way of one typed here: held in memory until the receiver has it, sent encrypted with its hub key, never on disk, never shown again. A network can't be removed, nor the password of the one in use changed, unless another has reached the hub for an hour without a break. Save on this page keeps whatever an owner has changed since it was opened.

**Managing it from a repeater's Lynx instead.** The Lynx subscribes to the receiver on the control port through `lynx_hub_bridge.py` (in the Lynx receiver's repository, `docs/HUB.md`), with the settings signed by the key the two share. The hub passes them on but never holds that key.

**Viewer limits:** The overall limit caps every stream on the hub together. A repeater's own limit (this box's, or `gb3oo:20` in the list) covers all its streams: the whole one and each programme's (`gb3oo-1`, `gb3oo-2`) count together. So 30 overall and 20 on each repeater does what it says.

## Two feeds on one box

A Lynx-Edge has one input. A distribution box taking several repeaters' feeds (Honywood takes GB3OO and GB3JT, each with its own BATC stream) runs one Lynx-Edge per repeater. Install the second beside the first:

```bash
curl -fsSL https://raw.githubusercontent.com/G8YTZ/Lynx-Edge/main/install.sh | LYNX_EDGE_INSTANCE=gb3oo bash
```

It lives in `~/lynx-edge-gb3oo` and runs as the `lynx-edge-gb3oo` service, with its own SRT input, web port and internal ports, chosen by the installer so they never meet the first one's (the second gets input 9000 and web 8082, the third 9001 and 8083, and so on; `LYNX_EDGE_SRT_PORT` and `LYNX_EDGE_GUI_PORT` pick your own). Each one runs on its own, so a feed restarting or misbehaving never touches the others.

**One page for all of them.** The first one's page (8081) has a tab per repeater, named from each input's name (`Lynx-Edge-GB3OO` shows as GB3OO), so only the one web port need be reachable. **Update** on any tab updates every Lynx-Edge on the box. **SNMP** on the first answers for the whole box (see Monitoring). **Public viewing** runs on one of them, normally the first; the others' tabs say so instead of offering its settings.

**A second repeater into Public viewing:** On its tab, add SRT outputs as **Caller** to `127.0.0.1` port 8890, **Copy**: the whole stream (`publish:gb3oo`, All programmes) and one per programme (`publish:gb3oo-1`, Programme 1; `publish:gb3oo-2`, Programme 2). On the Public viewing tab add those names to **Streams from other repeaters**. The signal flow shows these outputs as Public viewing.

### Adding a repeater

1. **On the distribution box:** Install another instance (above).
2. **Router and firewall:** Forward its SRT input port (UDP) to the box, from the repeater's fixed address only, and allow the same on the box: `sudo ufw allow from ADDRESS to any port 9001 proto udp`.
3. **At the repeater:** Lynx-Tx's own **SRT out** as caller to the box's public name and that port (best), or an SRT output from a site Lynx-Edge as **Caller**, **Copy**, All programmes. Latency: four times the round trip, plus the time a burst takes under Lynx-Tx's rate cap: 400 ms with its default cap of 12 Mb/s. Set the same latency on this tab's input.
4. **Its tab on the box:** Its BATC output, and its Public viewing outputs (above). Names by the convention: input `Lynx-Edge-GB3XX`, source label `Lynx-Tx GB3XX`, outputs `BATC GB3XX`, `GB3XX HD`, `GB3XX UHD`, `GB3XX`.
5. **Public viewing:** Add `gb3xx, gb3xx-1, gb3xx-2` to the list, with a limit if wanted (`gb3xx:20`), and raise the overall limit to suit the box's upload.
6. **Lynx on Enigma2:** The repeater needs an `"srt"` entry in Lynx's repeater list (G8YTZ/Lynx-Enigma2, `data/repeaters.json`) before boxes show it.
7. **BATC:** Enable the box's BATC output only once the repeater's own has been switched off: BATC takes a stream key from one place at a time.

## Why Windows is deprecated

**Don't send SRT to another edge server from a Windows Lynx-Edge.** The SRT library in TSDuck's Windows build (libsrt 1.5.7, TSDuck 3.45) drops the connection when fed a bursty stream such as the Lynx-Tx tap, though the network is clean. At GB3OO it caused hundreds of restarts a day; the sender quits cleanly within a second or two of each burst, and the far end refuses the redial while it still holds the old session. Linux's SRT carried the same stream to the same server without a single restart.

- **Send from Linux:** Lynx-Tx's own SRT out straight to the edge server (with its rate cap), or a Linux Lynx-Edge.
- **Don't smooth it with TSDuck's regulate:** It re-times the stream from its clock references, and a variable-rate stream ends up sent too slowly: the sound warbles and breaks up.

## Updating

When a newer version is on GitHub, the dashboard shows an **Update** button. On a box with several Lynx-Edges (a tab per repeater), one click updates them all. Click it: Lynx-Edge downloads the new version, checks it, keeps a backup of the current files in `backup/`, swaps them in and restarts. Your settings are never touched. **Check for updates** at the bottom of the page asks GitHub straight away.

Running the installer (`install.sh`) again does the same, plus any Python, ffmpeg, TSDuck or firewall changes a new version needs.

**Updating to 0.10 or later from the button:** The copies need TSDuck, which only the installer adds. Until you run it, Lynx-Edge carries on with ffmpeg (one programme, no EPG on the copies) and says so in yellow at the bottom of the page. Run the installer once, or install TSDuck from [tsduck.io](https://tsduck.io) and restart the service.

## Bitfocus Companion

Generic HTTP module, POST requests:

| Action | URL |
|---|---|
| Start an output | `http://<edge-box>:8081/api/output/<id>/start` |
| Stop an output | `http://<edge-box>:8081/api/output/<id>/stop` |
| Restart an output | `http://<edge-box>:8081/api/output/<id>/restart` |
| Restart the ingest | `http://<edge-box>:8081/api/input/restart` |

`<id>` is the ID you give each output in Config. Start and stop are remembered across reboots.

## Monitoring (SNMP)

Lynx-Edge has its own SNMP agent built in, so it needs nothing extra. It's read-only (SNMP v1 and v2c, Get, GetNext and GetBulk) and off until you switch it on: **Config, Monitoring (SNMP), On**, then **Save and apply**. The footer then shows `SNMP :161`, or the reason it couldn't start (usually another program, such as snmpd, already using UDP 161: stop that, or choose another port).

The objects are `lynxEdge` in [`mibs/LYNX-MIB.txt`](mibs/LYNX-MIB.txt), the Lynx family's one MIB, at `.1.3.6.1.4.1.8072.9999.1.4`:

| OID | Object |
|---|---|
| `.1.0` | Input state: 1 live, 2 waiting, 3 retrying, 4 stopped |
| `.2.0` | Input bit rate, kbit/s |
| `.3.0` | Input restarts |
| `.4.0` | Input uptime, seconds |
| `.5.0` / `.6.0` | Outputs configured / live |
| `.7.0` | Total output bit rate, kbit/s |
| `.8.0` | Uplink budget, kbit/s (0 = off) |
| `.9.0` | Version |
| `.10.0` | Lynx-Edge uptime, seconds |
| `.11.0` | Free disk space, MB |
| `.12.0` | **Enabled outputs that aren't live: the one to alarm on (0 is healthy)** |
| `.20.1.<col>.<n>` | Output *n* (its position in Config): 2 name, 3 id, 4 type, 5 state, 6 kbit/s, 7 restarts, 8 uptime, 9 enabled |

**The whole box** (a box with a Lynx-Edge per repeater answers for all of them, from the one agent; the objects above are the first one's own):

| OID | Object |
|---|---|
| `.13.0` | Feeds (Lynx-Edges) on the box |
| `.14.0` | **Feeds whose input isn't live, or not answering: alarm on this** |
| `.15.0` | **Enabled outputs not live, every feed together: and this** |
| `.30.1.<col>.<f>` | Feed *f* (tab order): 2 repeater, 3 input state, 4 input kbit/s, 5 restarts, 6 uptime, 7 outputs, 8 live, 9 down, 10 out kbit/s, 11 version, 12 web port |
| `.31.1.<col>.<f>.<n>` | Output *n* of feed *f*: 3 repeater, 4 name, 5 id, 6 type, 7 state, 8 kbit/s, 9 restarts, 10 uptime, 11 enabled |
| `.40.0` | Public viewing: 1 live, 4 stopped (or no hub on the box) |
| `.41.0` / `.42.0` | Viewers now / the limit across all streams |
| `.43.0` / `.44.0` | Streams / streams with a source sending |
| `.45.0` | Sent to viewers, kbit/s |
| `.46.0` | Addresses blocked |
| `.50.1.<col>.<n>` | Stream *n*: 2 name, 3 on air (1 yes, 2 no), 4 viewers, 5 its limit, 6 source kbit/s, 7 source |

Try it from any machine with Net-SNMP:

```bash
snmpwalk -v2c -c public -On <edge-box> .1.3.6.1.4.1.8072.9999.1.4
```

### Home Assistant

Three ready-made files in [`docs/home-assistant/`](docs/home-assistant/), from GB3JT's working set-up, so they're tested rather than written for the README:

| File | What it is | Where it goes |
|---|---|---|
| [`lynx_edge_configuration.yaml`](docs/home-assistant/lynx_edge_configuration.yaml) | The SNMP sensors, and every state in words for the tiles and alarms | Merged into `configuration.yaml` |
| [`lynx_edge_dashboard.yaml`](docs/home-assistant/lynx_edge_dashboard.yaml) | A dashboard section: input, BATC and SRT tiles coloured by state, data rates, free space, and 24-hour graphs | A section of a Sections view |
| [`lynx_edge_alarms.yaml`](docs/home-assistant/lynx_edge_alarms.yaml) | Alarms: an output down, no input from Lynx-Tx, Lynx-Edge not answering, disk nearly full | `automations.yaml` |

To use them:

- **Your callsign:** Search and replace across all three files, matching case: `GB3OO` to yours in capitals, `gb3oo` in lower case. The entity IDs come from the names, and all three files must agree.
- **Your edge box:** Its address replaces `192.168.40.103` (every `CHANGE-ME`).
- **Your outputs:** The output sensors use the output's position on the Config page (BATC 1, SRT 2 in the example). Reorder the outputs and you change the numbers.
- **Merge, don't paste:** If `configuration.yaml` already has `sensor:` or `template:`, add the entries under the existing key.
- **Then:** Developer tools, YAML, Check configuration, and Settings, System, Restart. SNMP sensors only load when Home Assistant starts.

**A whole distribution box** (several repeaters, Public viewing): three more files, from Honywood's working set-up with GB3OO and GB3JT:

![The whole box in Home Assistant: a live diagram of how the repeaters reach BATC and the viewers](docs/home-assistant-box.jpg)

| File | What it is | Where it goes |
|---|---|---|
| [`lynx_edge_box_package.yaml`](docs/home-assistant/lynx_edge_box_package.yaml) | A Home Assistant package: the box-wide SNMP sensors (each feed, each output, Public viewing, viewers per repeater) and their states in words | `config/packages/`, with `homeassistant: packages: !include_dir_named packages` in `configuration.yaml` |
| [`lynx_edge_box_view.yaml`](docs/home-assistant/lynx_edge_box_view.yaml) | A whole view: a live diagram of how the repeaters reach BATC and the viewers, a column per repeater, Public viewing, the box, and 24-hour graphs | A new view, edited in YAML |

**The diagram draws itself.** Lynx-Edge serves it at `http://<box>:8081/diagram.svg`, with every feed on the box, its state and data rate, BATC and Public viewing, coloured as before (green all well, amber a problem that leaves the rest working, red that part down, grey no reply or not in use). A repeater added to the box appears on it with nothing to change in Home Assistant. To show it: Settings, Devices and services, Add integration, **Generic Camera**, with that address as the still image URL and no stream; name the camera entity `camera.lynx_edge_diagram`. The pictures in [`flow/`](docs/home-assistant/flow/) were the hand-built diagram before 0.17.0 and are no longer needed.

Output and stream sensors go by position (the box's feeds in tab order, each feed's outputs in Config order, the streams in Public viewing's order), so adding or reordering moves the numbers on; the package's comments list them.

### The MIB

[`mibs/LYNX-MIB.txt`](mibs/LYNX-MIB.txt) is the Lynx family's one MIB: Lynx-Tx (`.1`), Lynx-Rx (`.2`, reserved), Lynx Deck (`.3`) and Lynx-Edge (`.4`). The master copy lives in [Lynx-DATV-Tx](https://github.com/G8YTZ/Lynx-DATV-Tx), with a family table in its Monitoring Guide. Load it into an SNMP browser to see the names; Home Assistant needs only the numbers.

The branch is Net-SNMP's test branch (`.1.3.6.1.4.1.8072.9999`) until the repeater group has its own Private Enterprise Number from IANA.

## Limits

Every output is a full, separate stream, so the box and the line set how many you can run:

- **Upload bandwidth** is usually the first limit. Each output sends its own copy: three 2 Mb/s outputs need 6 Mb/s. Go over and every output sharing the line suffers (SRT outputs glitch or reconnect, RTMP outputs get dropped by the server).
- **Quick Sync** is the next. Each re-encoded output does its own decode and encode on the GPU. When it runs out, those outputs' speed falls below 1.0x and they drop packets. Copy outputs cost almost nothing.
- **Memory** rarely runs out first: a 4K Quick Sync output uses roughly 400 MB, a copy output tens of MB.

Watch each card's speed and bitrate as you add outputs. As a guide, an Intel N95 manages one 4K re-encode, or two or three re-encodes scaled to 1080p or below, plus any number of copy outputs. A player that buffers heavily (BATC's, for one) can hide an output running slightly slow; a low-latency player shows it as gaps.

## Good to know

- **No login on the web GUI:** Keep port 8081 on your LAN or VPN.
- **Stream keys stay local:** They live in `lynx_edge_config.json`, which is never part of the repository.
- **Speed:** Each card shows ffmpeg's speed. It settles at 1.00x on a live feed; anything that stays below 1.0x means that output can't keep up.
- **Bursts and a slow upload:** The Lynx-Tx tap arrives in clumps about every half second. A site whose upload is slower than a clump (GB3OO's is about 49 Mb/s) clips the top off it: about 0.7% of packets resent, though nothing shows on screen. Lynx-Tx's **rate cap** on SRT out fixes it at the source.
- **Copy outputs** with TSDuck (the usual) carry everything as transmitted, guide and time included. Only without TSDuck do they fall back to ffmpeg, which drops the guide and keeps one programme.

## Licence

MIT. See [LICENSE](LICENSE).

73, Justin G8YTZ
