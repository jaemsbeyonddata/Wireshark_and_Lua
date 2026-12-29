# IRIG-106 Wireshark Lua dissector

[![Latest release](https://img.shields.io/github/v/release/jaemsbeyonddata/Wireshark_and_Lua)](https://github.com/jaemsbeyonddata/Wireshark_and_Lua/releases/latest)
[![License](https://img.shields.io/github/license/jaemsbeyonddata/Wireshark_and_Lua)](LICENSE)
[![Wireshark](https://img.shields.io/badge/Wireshark-tested%204.2%2C%205.0-1679A7)](#compatibility)

`irig106.lua` is a single-file Wireshark plugin for IRIG-106 telemetry traffic:
Chapter 10/11 recorder data, TmNS (Chapters 24 and 26), and the RTSP sessions
that set up TmNS and media streams. It needs no external Lua modules.

## What it decodes

| Protocol | Filter prefix | Notes |
|---|---|---|
| Chapter 10 network transport | `ch10udp` | UDP transfer header formats 1, 2 and 3; TCP streaming (default port 10620) |
| Chapter 11 recorder data packets | `ch11` | Primary and secondary headers, checksums, and the payload decoders listed below |
| TmNS data messages (Chapter 24) | `tmns` | Message header, ApplicationDefinedFields, packages, Appendix 24-A (Chapter 11 data types), End of Data indicator. Works over UDP and TCP, and TCP streams resync if a capture starts mid-message |
| TmNS RF Network Messages (Chapter 24.3) | `tmns_rfnm` | Decode As only |
| RTSP (RFC 2326 / 7826) | `rtsplua` | Headers, Transport parameters, request/response matching with response time, SDP bodies, interleaved `$` frames, Chapter 26 TMNS/TMNSP transports, request URI fields, `ptp-clock` Range times, Speed and Bandwidth |
| `.ch10` / `.c10` files | `ch10file` | Open raw recordings with File > Open; each Chapter 11 packet becomes one frame |

Chapter 11 payloads decoded in detail:

| Data type | Format |
|---|---|
| 0x01 | Computer Generated F1 (TMATS, shown line by line) |
| 0x09 | PCM Format 1 (minor-frame splitting, optional word display) |
| 0x11 | Time Format 1 (IRIG/GPS/RTC) |
| 0x19 | MIL-STD-1553 Format 1 |
| 0x21 | Analog Format 1 (CSDW only) |
| 0x29 | Discrete Format 1 |
| 0x30 | Message Format 0 |
| 0x38 | ARINC-429 Format 0 |
| 0x40–0x42 | Video (handed to the MPEG-2 TS dissector) |
| 0x50 | UART Format 0 |
| 0x68 | Ethernet Format 0 (handed to the Ethernet dissector) |
| 0x69 | Ethernet Format 1 (ARINC-664) |
| 0x78 | CAN bus Format 0 |

All other data types still show the header, the CSDW (in hex) and the raw body.

## Installation

Copy `irig106.lua` into your personal Lua plugins folder, then restart
Wireshark or use Analyze > Reload Lua Plugins (Ctrl+Shift+L).

| OS | Folder |
|---|---|
| Windows | `%APPDATA%\Wireshark\plugins\` |
| Linux / macOS | `~/.local/lib/wireshark/plugins/` |

Help > About Wireshark > Folders shows the exact path. To load it for a single
run instead:

```sh
wireshark -X lua_script:irig106.lua capture.pcapng
tshark    -X lua_script:irig106.lua -r capture.pcapng -V
```

## How traffic is matched

- **Heuristics**, on by default, detect Chapter 10 and TmNS over UDP on any
  port, plus TmNS over TCP (a Chapter 26 data channel) and RTSP on any TCP port
  that no other dissector has claimed.
- **RTSP** uses TCP ports 554, 8554 and 55554, set by the "RTSP TCP ports"
  preference. Ports you remove from that preference go back to Wireshark's
  built-in RTSP dissector.
- **Ports negotiated in an RTSP SETUP** are bound automatically: TMNS/TMNSP
  transports go to the TmNS decoder, and other transports go to RTP/RTCP,
  Chapter 10 UDP or TmNS, depending on a preference.
- **Fixed ports** can be set under Edit > Preferences > Protocols, or use
  right-click > Decode As... on any stream.

## Display filter examples

```
ch11.chan_id == 3                  one recorder channel
ch11.data_type == 0x09             PCM Format 1 packets
ch11.1553.bsw.me == 1              1553 messages with errors
ch11.hdr_cksum.bad                 corrupt Chapter 11 headers
tmns.mdid == 0x00001234            one TmNS message definition
tmns.flags.eod == 1                end of data
tmns.time_unlocked                 messages whose source is not PTP-locked
tmns.expert.lock_lost              where a source lost PTP time lock
tmns.a24.data_type == 0x19         Appendix 24-A packages carrying 1553
ch10udp.src_port == 5000           source port (also ch10tcp, tmns, rtsplua)
tmns.dst_port == 6000              destination port (same protocols)
tmns.expert.resync                 TmNS TCP stream lost and regained sync
rtsplua.method == "SETUP"          RTSP SETUP requests
rtsplua.status >= 400              RTSP error replies
rtsplua.time > 0.5                 slow RTSP replies
rtsplua.tmns                       Chapter 26 TmNS control messages
rtsplua.tmns.mdid == 7             requests naming MDID 7 in the URI
rtsplua.range.start                PLAYs with a ptp-clock start time
rtsplua.expert.unknown_method      non-standard RTSP methods
rtsplua.media_bound                SETUPs that bound a data or media port
```

The full list, with notes on byte order and spec references, is in the comment
header at the top of `irig106.lua`.

## Compatibility

Tested with TShark 4.2.2 (Lua 5.2) and TShark 5.0.0 (Lua 5.4.6). On both,
every test capture (Chapter 10/11 over UDP and TCP, Appendix 24-A, TmNS over
UDP and TCP, Chapter 26 RTSP sessions, PTP time-lock changes) decodes with no
Lua errors, the same 328 fields register, and the plugin's protocol trees,
Info column and expert messages are identical. Only Wireshark's built-in
TCP and PTP dissectors word a few things differently on 5.0. The file uses
only APIs that have existed since Wireshark 3.6.

Wireshark does not run Lua plugins as root, so start it as a normal user.

## Limitations

- Segmented Chapter 10 UDP packets are shown per datagram, not reassembled.
- PCM frame structure is defined in TMATS, not in the packet, so minor-frame
  boundaries are inferred (or fixed with a preference).
- TmNS package payloads are defined by the MDL, so they are shown raw unless
  they carry a Chapter 11 packet.
- Fields marked `VERIFY` in the source come from figures whose bit numbering
  is ambiguous in the published standard; check them against your copy if
  they matter to you.

## References

RCC/IRIG Standard 106: Chapter 10 (Digital Recording), Chapter 11 (Recorder
Data Packet Format), Chapter 24 (TmNS Message Formats), Chapter 26 (TmNS Data
Message Transfer Protocol); RCC 123-20 (IRIG 106 Chapter 10 Programmers'
Handbook); RFC 2326 / RFC 7826 (RTSP).

## License

Copyright (c) 2026 James Y. Licensed under the GNU General Public License,
version 2 or (at your option) any later version, the same license as
Wireshark. See [LICENSE](LICENSE).
