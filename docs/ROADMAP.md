# Lynx-Edge road map

Agreed with Justin G8YTZ, December 2026.

## How a repeater group uses it

- **Site box** (at the repeater; Windows or Linux): Takes Lynx-Tx locally and sends one SRT stream off site. With a data cap at the site (GB3OO's is 1 TB a month), that one stream is all that leaves.
- **Distribution box** (Linux, where the bandwidth is; Honywood for GB3OO and GB3JT): Takes that stream on its input and does the rest: BATC, other outputs, and Public viewing for the audience.

Which box does what is the user's choice; both run the same software.

## 1. Recording

Moves off the ATEM and onto Lynx-Edge.

- **Where:** On whichever Lynx-Edge the user chooses; most will record on the site box, so a broken internet link never costs a recording. GB3OO records on site.
- **What:** The stream as transmitted, copied, never re-encoded: H.265, every programme and the 5.1 sound, at half the size of today's H.264 recordings.
- **Triggered by input (decided):** One file per transmission. Starts when someone comes on input, stops after about 30 s off. The trigger comes from Companion, as the ATEM recording does now (decided): the repeater still switches its inputs with Ryde receivers and the ATEM, and the SRT mixer in Lynx-Tx is a long way off. Companion calls Lynx-Edge over HTTP to start and stop, passing the callsign. Later, once Lynx-Tx does the switching, the trigger can come from it instead.
- **First stage (decided):** The ATEM recording and its Companion buttons stay exactly as they are. Companion also starts and stops Lynx-Edge, so both record side by side until the Lynx-Edge recordings have proved themselves; only then does the ATEM recording go. A transport stream is playable up to its last packet, so a crash loses a second or two, not the file.
- **Split at 30 minutes** for long transmissions only (nets, tests); the parts are joined end to end (no re-encoding, seconds) when the transmission ends, and deleted once the joined file checks out.
- **Named** by start time and callsign from the logbook: `2026-12-06_0847_G4XAT.ts`.
- **Kept** in a folder on the box with a size or age limit, oldest removed first.
- **Later, if wanted:** Gap-fill sync. The distribution box records the live stream and asks the site box only for the stretches it missed, so nothing crosses a capped link twice.

## 2. Two inputs on the distribution box

Done (v0.13.1): a second Lynx-Edge on the same box, from the installer (`LYNX_EDGE_INSTANCE=gb3oo`), with its own web page, SRT input and internal ports. GB3OO's feed comes in over the public internet as SRT (encrypted with a passphrase), to a port forwarded to the distribution box from GB3OO's fixed address only; no VPN in the path.

## 3. Data used per month

On each output: data sent this month against a cap the user sets (GB3OO: 1 TB), with a warning before it's reached.

## 4. Public viewing on Windows

The hub is Linux only today. Only needed if a Windows box is ever the distribution box.

## 5. One input port for every repeater

Each feed on a distribution box now has its own Lynx-Edge (one per repeater, all configured from one page with a tab each, one Public viewing). That keeps them apart, but each needs its own SRT input port and port forward (9000, 9001...). Past three or four repeaters: one input port, each repeater naming itself by stream ID (`publish:gb3oo`), as viewers already do on 8890.

## 6. BATC without re-encoding

The BATC outputs are the box's real load (an H.264 encode each on the GPU: about four to six repeaters at 1080p on the Honywood NUC). If BATC takes H.265 as transmitted (Enhanced RTMP), they become copies and the limit goes. To ask BATC.

## Also

- Lynx for Enigma2: the Public viewing streams as channels (`srt://watch.lynx-datv.uk:8890?streamid=read:gb3oo`), if the box's player takes SRT with a stream ID.
