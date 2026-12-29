# Changelog

All notable changes to `irig106.lua` are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and version numbers
follow [Semantic Versioning](https://semver.org/). The version is the one
`set_plugin_info` reports in Help > About Wireshark > Plugins.

## [Unreleased]

## [1.3.2] - 2026-12-29

### Changed
- The Info column of Chapter 10, Chapter 11 and TmNS packets starts with the
  source and destination ports, as RTSP rows already do.

### Fixed
- Ethernet frames and MPEG-2 TS packets embedded in Chapter 11 packets no
  longer write their own text, such as the inner ports, into the Info column,
  and Chapter 10 video over UDP no longer shows as "MPEG TS" under Protocol.

## [1.3.1] - 2026-12-29

### Changed
- The Info column of RTSP messages starts with the source and destination
  ports, as Wireshark's TCP rows do (`41000 → 554  OPTIONS rtsp://...`).

### Fixed
- RTSP messages showed as "TmNS" when their TCP connection used a port that a
  Chapter 26 SETUP had bound to the TmNS decoder: a server using one port for
  control and data, or a client reusing an earlier data port. They now decode
  as RTSP.
- Reloading a capture could leave an RTSP or TmNS preference port unregistered
  after a SETUP had bound the same port.

## [1.3.0] - 2026-12-29

### Added
- Source and destination UDP/TCP port fields: `src_port` and `dst_port` under
  `ch10udp`, `ch10tcp`, `tmns` and `rtsplua`. Chapter 10 packets over TCP now
  have a `ch10tcp` tree item to hold them.

## [1.2.0] - 2026-12-12

### Added
- Chapter 26 `TmNS_Request_Defined_URI` decoded into fields
  (`rtsplua.tmns.*`): version, requested MDID / PDID / MeasurementID values
  and ranges, delivery MDID and PDID, destination, live or playback,
  original or current timestamps, and DSCP.
- `Range: ptp-clock=` times decoded as absolute times (`rtsplua.range.start`,
  `rtsplua.range.end`), exact to the nanosecond.
- `rtsplua.speed` and `rtsplua.bandwidth` fields, with a warning when one
  request carries both (Ch.26 26.4.1.3).
- PTP time-lock flagging for TmNS. A message with DataSourceTimeLockFlag set
  gets a `tmns.expert.time_unlocked` warning, a `tmns.time_unlocked` field,
  "[Time not locked]" in the Info column, and a link to the frame where the
  unlocked run began (`tmns.time_unlocked.since`). Changes are tracked per
  source address and MDID: `tmns.expert.lock_lost` (warning) and
  `tmns.expert.lock_regained` (note) mark where lock was lost and regained.

### Changed
- `tmns.expert.health` now fires only for DataSourceHealthFlag. It used to
  fire for the time-lock flag too; that case now has its own expert.

### Fixed
- Requests with a method the plugin did not know (for example a conformance
  test's bogus method) were not decoded on an RTSP connection, so their
  replies showed as unmatched. They now decode, with an
  `rtsplua.expert.unknown_method` note.

## [1.1.0] - 2026-12-11

### Added
- TCP heuristic for TmNS data channels (Chapter 26 `TMNS/TMNSP/TCP`), so they
  decode even when the RTSP SETUP that set them up is not in the capture. It
  can be turned off with the TMNS preference "Enable TCP heuristic".
- `rtsplua.tmns` field marking Chapter 26 TmNS control messages.
- `tmns.unsynced` field and `tmns.expert.resync` expert info for TmNS TCP
  streams that lose sync.
- README, LICENSE (GPL-2.0-or-later, the same as Wireshark), `.gitignore`
  and this changelog.

### Changed
- TmNS over TCP is framed by the plugin itself instead of
  `dissect_tcp_pdus`, so a stream that starts mid-message, or loses bytes,
  resynchronises to the next valid header.

### Fixed
- A TmNS TCP capture that started mid-message lost the rest of the
  connection as "TCP segment of a reassembled PDU".
- RTSP responses could be matched to the wrong request when a
  server-initiated request (for example `GET_PARAMETER`) reused a CSeq that
  the client was also using. Matching is now done per direction.
- Ports removed from the "RTSP TCP ports" preference were left with no RTSP
  decoder. Ports 554, 8554 and 7236 now go back to Wireshark's built-in RTSP
  dissector.
- `bits()` returned floats on Lua 5.3 and later (the Lua in Wireshark 4.4 and
  later), which would show as "3.0" if converted to text.

## [1.0.0] - 2026-12-11

First version. It was developed in four snapshots, all labelled 1.0.0 in the
plugin metadata; each one is a separate commit.

### Added
- Chapter 10 network transport: UDP transfer header formats 1, 2 and 3, and
  TCP streaming on port 10620 (`8be79c9`).
- Chapter 11 recorder data packets with header, secondary header and data
  checksum checks, and payload decoders for TMATS, PCM, Time, MIL-STD-1553,
  Analog, Discrete, Message, ARINC-429, Video, UART, Ethernet and CAN
  (`8be79c9`).
- TmNS data messages (Chapter 24): header, ApplicationDefinedFields,
  packages, Appendix 24-A Chapter 11 data types, over UDP and TCP; RF Network
  Messages through Decode As (`8be79c9`).
- Reader for raw `.ch10` / `.c10` recordings (`8be79c9`).
- RTSP control-session dissector (`rtsplua`): headers, Transport parameters,
  CSeq request/response matching with response time, SDP bodies,
  interleaved `$` frames, and automatic binding of negotiated media ports to
  RTP/RTCP, Chapter 10 UDP or TmNS (`e7494f0`).
- Chapter 26 support: `TMNS/TMNSP` transports bind the RTSPDataChannel to the
  TmNS decoder, and port 55554 is an RTSP default (`9faf6fa`).
- End of Data handling: the Chapter 24 EndOfDataFlag and the Chapter 26 End
  of Data Indicator are flagged with expert info and `tmns.flags.eod`
  (`9faf6fa`).

### Fixed
- Transport header parsing no longer assigns to a `for` loop variable, which
  Lua 5.5 makes read-only (`3db9ac9`).
