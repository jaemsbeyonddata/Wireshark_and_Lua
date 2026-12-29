--[[
================================================================================
  irig106.lua  --  Wireshark Lua dissector for IRIG-106 telemetry traffic
================================================================================

  Copyright (c) 2026 James Y
  SPDX-License-Identifier: GPL-2.0-or-later

  This program is free software; you can redistribute it and/or modify it
  under the terms of the GNU General Public License as published by the Free
  Software Foundation; either version 2 of the License, or (at your option)
  any later version. It is distributed WITHOUT ANY WARRANTY; without even the
  implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
  See the LICENSE file or <https://www.gnu.org/licenses/> for details.

  WHAT THIS PLUGIN DECODES
  ------------------------
    1. IRIG-106 Chapter 10 network transport ("Chapter 10 over UDP/TCP")
         * UDP Transfer Header Format 1 (full and segmented packets)
         * UDP Transfer Header Format 2 (legacy, big-endian)
         * UDP Transfer Header Format 3 (source ID + offset-to-packet-start)
         * TCP streaming (back-to-back Chapter 11 packets, default port 10620)
    2. IRIG-106 Chapter 11 recorder data packets (the "Ch10 packet")
         * 24-byte primary header, optional 12-byte secondary header,
           channel-specific data word (CSDW), body, filler, data checksum
         * Header / secondary-header / data checksum verification
         * Payload decoders (see DATA TYPE COVERAGE below)
    3. PCM data (Chapter 11 PCM Format 1, Data Type 0x09)
         * CSDW mode bits, lock status, alignment
         * Per-minor-frame Intra-Packet Header (time stamp + lock status)
         * Minor-frame splitting (automatic inference or fixed size pref)
         * Optional display of unpacked-mode 16-bit PCM words
    4. TmNS (Telemetry Network Standard, IRIG-106 Chapters 21-28)
         * Chapter 24 TmNSMessageHeader (version, flags, MDID, length, time)
         * ApplicationDefinedFields (option-kind TLVs)
         * Standard PackageHeaders and package payloads
         * MessageType 1 = Appendix 24-A ("Guidance for Using Chapter 11 Data
           Types"): Chapter 11 Channel ID / Sequence / Data Type / Data Type
           Version / Packet Flags are unpacked from the MDID, sequence number,
           PDID and PackageStatusFlags, and each PackagePayload is decoded as
           a Chapter 11 packet body (PCM, 1553, Time, ...)
         * Optional: package payloads that carry Chapter 11 packets are
           decoded with the Chapter 11 dissector (Ch11-to-TmNS gateways)
         * Over UDP (one message per datagram, Chapter 26) and TCP
           (back-to-back messages, e.g. LTC delivery); TCP streams resync
           if the capture starts mid-message
         * RF Network Messages (RFNM, Chapter 24.3) via "Decode As"
         * End of Data Indicator (Chapter 26) and EndOfDataFlag called out
    5. RTSP (RFC 2326 / 7826) control sessions used to set up media streams
         * Requests/replies, every header, Transport parameters, CSeq matching
           with response time, SDP bodies, interleaved '$' frames
         * UDP ports negotiated in SETUP replies are bound automatically to
           RTP/RTCP, Chapter 10 UDP or TmNS (preference)
         * Chapter 26 RTSPControlChannel: TMNS/TMNSP transports bind the
           RTSPDataChannel (separate TCP socket or UDP) to the TmNS decoder;
           TmNS_Request_Defined_URI (MDID/PDID/MeasID lists, destination,
           live/playback, timestamps, DSCP), ptp-clock Range times, Speed and
           Bandwidth are decoded into fields
         * Default TCP ports 554, 8554, 55554 plus a heuristic on any TCP port
    6. A file reader so Wireshark can open raw .ch10 / .c10 recordings
       directly (File > Open). Each Chapter 11 packet becomes one frame.

  DATA TYPE COVERAGE (Chapter 11 payloads decoded in detail)
  ----------------------------------------------------------
    0x01 Computer Generated F1 (TMATS setup record, shown line by line)
    0x09 PCM Format 1                    0x11 Time Format 1 (IRIG/GPS/RTC)
    0x19 MIL-STD-1553 Format 1           0x21 Analog Format 1 (CSDW only)
    0x29 Discrete Format 1               0x30 Message Format 0
    0x38 ARINC-429 Format 0              0x40-0x42 Video (MPEG-2 TS handoff)
    0x50 UART Format 0                   0x68 Ethernet Format 0 (-> eth)
    0x69 Ethernet Format 1 (ARINC-664)   0x78 CAN bus Format 0
    All other types: header, CSDW (hex) and raw body are still shown.

  SPECIFICATION REFERENCES (RCC/IRIG Standard 106)
  ------------------------------------------------
    * Chapter 10 (106-20/106-22): Digital Recording Standard -- UDP transfer
      headers (Figs. 10-2, 10-3, 10-6, 10-8; Tables 10-3, 10-4), TCP port.
    * Chapter 11 (106-22): Recorder Data Packet Format Standard -- packet
      header, packet flags, data type and version tables, all payload formats.
    * Chapter 24 (106-23): Message Formats -- TmNSMessageHeader,
      ApplicationDefinedFields, PackageHeader, RFNM.
    * Chapter 26: TmNSDataMessage Transfer Protocol (one message per UDP
      datagram).
    * RCC 123-20: IRIG 106 Chapter 10 Programmers' Handbook.

  BYTE ORDER -- THE ONE THING TO REMEMBER
  ---------------------------------------
    * Chapter 10/11 packets and Ch10 UDP Format 1 & 3 headers are
      LITTLE-ENDIAN. Bit fields are described on 16- or 32-bit LE words.
      That is why the Chapter 11 code below uses tree:add_le() / le_uint().
    * Ch10 UDP Format 2 headers are BIG-ENDIAN.
    * TmNS (Chapter 24) message headers and package headers are BIG-ENDIAN
      (network byte order). Package PAYLOADS are not required to be.

  INSTALLATION
  ------------
    Copy this file into your personal Lua plugins folder and restart
    Wireshark (or Analyze > Reload Lua Plugins, Ctrl+Shift+L):
      Windows : %APPDATA%\Wireshark\plugins\
      Linux   : ~/.local/lib/wireshark/plugins/
      macOS   : ~/.local/lib/wireshark/plugins/
    (Help > About Wireshark > Folders shows the exact path.)
    Or for one run:  wireshark -X lua_script:irig106.lua capture.pcapng
                     tshark    -X lua_script:irig106.lua -r capture.pcapng -V

  HOW TRAFFIC GETS MATCHED
  ------------------------
    * Heuristics (enabled by default) recognise Ch10-over-UDP and TmNS-over-UDP
      on ANY port by validating sync patterns, checksums and lengths, TmNS
      over TCP (a Chapter 26 data channel) on any unclaimed TCP port, and
      RTSP on any unclaimed TCP port.
    * RTSP on TCP 554, 8554, 55554 (pref "RTSP TCP ports"). Ports removed
      from that pref go back to Wireshark's built-in RTSP dissector.
    * Media / data-channel ports negotiated in an RTSP SETUP are bound
      automatically (TmNS for TMNS/TMNSP transports).
    * TCP port 10620 is registered for Ch10 TCP streaming.
    * Fixed ports can be set in Edit > Preferences > Protocols > IRIG106_CH10UDP
      / TMNS, or use right-click > Decode As... (UDP/TCP port) for any stream.

  DISPLAY FILTER EXAMPLES
  -----------------------
    ch11                                  all Chapter 11 packets
    ch11.chan_id == 3                     one recorder channel
    ch11.data_type == 0x09                PCM Format 1 packets
    ch11.pcm.minf == 3                    PCM in minor-frame lock
    ch11.1553.bsw.me == 1                 1553 messages with errors
    ch11.1553.cmd.rt == 5                 1553 traffic to/from RT 5
    ch11.hdr_cksum.bad                    corrupt Chapter 11 headers
    tmns.mdid == 0x00001234               one TmNS message definition
    tmns.pkg.pdid == 0x00000100           one TmNS package definition
    tmns.flags.frag != 0                  fragmented TmNS messages
    tmns.msg_type == 1                    Appendix 24-A (Chapter 11 data) messages
    tmns.flags.eod == 1                   end of data (EOD indicator or last message)
    tmns.time_unlocked                    messages whose source is not PTP-locked
    tmns.expert.lock_lost                 where a source lost PTP time lock
    tmns.expert.lock_regained             where a source got PTP time lock back
    tmns.a24.chan_id == 3                 Appendix 24-A messages for Ch11 channel 3
    tmns.a24.data_type == 0x19            Appendix 24-A packages carrying 1553
    ch10udp.seq                           UDP transfer sequence numbers
    ch10udp.src_port == 5000              source port (also ch10tcp, tmns, rtsplua)
    tmns.dst_port == 6000                 destination port (same protocols)
    rtsplua                               RTSP control messages
    rtsplua.method == "SETUP"             RTSP SETUP requests
    rtsplua.status >= 400                 RTSP error replies
    rtsplua.transport.client_port         negotiated client media ports
    rtsplua.time > 0.5                    slow RTSP replies
    rtsplua.tmns                          Chapter 26 TmNS control messages
    rtsplua.tmns.mdid == 7                requests naming MDID 7 in the URI
    rtsplua.tmns.playback contains "-p"   playback requests
    rtsplua.range.start                   PLAYs with a ptp-clock start time
    rtsplua.expert.unknown_method         non-standard RTSP methods
    rtsplua.media_bound                   SETUPs that bound a data/media port
    tmns.expert.resync                    TmNS TCP stream lost/regained sync

  TESTED WITH: TShark 4.2.2 (Lua 5.2) and TShark 5.0.0 (Lua 5.4.6), with
  identical results. Uses only APIs available since Wireshark 3.6. No external Lua modules are needed (bit fields are
  extracted with plain arithmetic, so this works on Lua 5.1 through 5.4).

  LIMITATIONS / NOTES
  -------------------
    * Segmented Ch10 UDP packets (Format 1 type 1, Format 3 packets that span
      datagrams) are shown per datagram; they are not reassembled.
    * PCM minor/major frame structure (word length, frame length, sync
      pattern) lives in TMATS, not in the packet. Minor-frame boundaries are
      inferred from the intra-packet headers, or can be fixed via a pref.
    * TmNS package payload contents are defined by the MDL instance document;
      they are shown raw unless the payload is a Chapter 11 packet.
    * Field positions flagged "VERIFY" below were taken from figures whose
      bit numbering is ambiguous in the published text; check them against
      your copy of the standard if those fields matter to you.
================================================================================
--]]

-- Plugin metadata shown in Help > About Wireshark > Plugins
if set_plugin_info then
    set_plugin_info({
        version     = "1.3.2",
        description = "IRIG-106 Chapter 10/11 (incl. PCM) and TmNS (Chapter 24) dissectors",
        author      = "",
        repository  = "",
    })
end

--------------------------------------------------------------------------------
-- SECTION 1: Small helpers
--------------------------------------------------------------------------------

-- Extract a bit field from an integer without needing the bit32 / bit library.
--   v     : integer value (e.g. a 32-bit word already read as a Lua number)
--   lo    : position of the least significant bit of the field (0 = LSB)
--   width : number of bits in the field
-- Example: bits(0x0000C000, 14, 2) == 3
-- The outer math.floor keeps the result an integer on Lua 5.3+/5.4 (used by
-- current Wireshark releases), where "%" with a float operand returns a float
-- that would print as "3.0" if ever converted to text.
local function bits(v, lo, width)
    return math.floor(math.floor(v / 2 ^ lo) % 2 ^ width)
end

-- Round n up to the next multiple of a (used for 16/32-bit alignment fill).
local function pad_to(n, a)
    local r = n % a
    if r == 0 then return n end
    return n + (a - r)
end

-- Look up a name in a value table, with a fallback for unknown values.
local function vname(tbl, v, unknown)
    return tbl[v] or unknown or string.format("Unknown (0x%X)", v)
end

-- Sum 16-bit little-endian words in tvb[off, off+len) modulo 2^16.
-- Chapter 11 header and secondary header checksums use this.
local function sum16_le(tvb, off, len)
    local s = 0
    for o = off, off + len - 2, 2 do
        s = (s + tvb(o, 2):le_uint()) % 65536
    end
    return s
end

--------------------------------------------------------------------------------
-- SECTION 2: Value tables taken from the standard
--------------------------------------------------------------------------------

-- Chapter 11, Table "Data Types" (packet header byte 15).
local DATA_TYPES = {
    [0x00] = "Computer Generated F0 (User Defined)",
    [0x01] = "Computer Generated F1 (Setup Record / TMATS)",
    [0x02] = "Computer Generated F2 (Recording Events)",
    [0x03] = "Computer Generated F3 (Recording Index)",
    [0x04] = "Computer Generated F4 (Streaming Configuration)",
    [0x08] = "PCM F0 (Reserved)",
    [0x09] = "PCM F1 (Chapter 4/7/8)",
    [0x0A] = "PCM F2 (DQE)",
    [0x10] = "Time F0 (Reserved)",
    [0x11] = "Time F1 (IRIG/GPS/RTC)",
    [0x12] = "Time F2 (Network Time)",
    [0x18] = "MIL-STD-1553 F0 (Reserved)",
    [0x19] = "MIL-STD-1553 F1 (MIL-STD-1553B)",
    [0x1A] = "MIL-STD-1553 F2 (16PP194)",
    [0x20] = "Analog F0 (Reserved)",
    [0x21] = "Analog F1",
    [0x23] = "Analog F2 (Reserved)",
    [0x24] = "Analog F3 (IF I/Q)",
    [0x28] = "Discrete F0 (Reserved)",
    [0x29] = "Discrete F1",
    [0x30] = "Message F0 (Generic Message)",
    [0x38] = "ARINC-429 F0",
    [0x40] = "Video F0 (MPEG-2 TS, legacy)",
    [0x41] = "Video F1 (deprecated)",
    [0x42] = "Video F2 (MPEG-2/H.264 TS)",
    [0x43] = "Video F3 (deprecated MJPEG)",
    [0x44] = "Video F4 (MJPEG-2000)",
    [0x48] = "Image F0",
    [0x49] = "Image F1 (Still Imagery)",
    [0x4A] = "Image F2 (Dynamic Imagery)",
    [0x50] = "UART F0",
    [0x58] = "IEEE-1394 F0",
    [0x59] = "IEEE-1394 F1",
    [0x60] = "Parallel F0",
    [0x68] = "Ethernet F0 (IEEE 802.3 MAC frames)",
    [0x69] = "Ethernet F1 (ARINC-664 / UDP payload)",
    [0x70] = "TSPI/CTS F0 (GPS NMEA-RTCM)",
    [0x71] = "TSPI/CTS F1 (EAG ACMI)",
    [0x72] = "TSPI/CTS F2 (ACTTS)",
    [0x78] = "CAN Bus F0",
    [0x79] = "Fibre Channel F0",
    [0x7A] = "Fibre Channel F1",
}

-- Short names for the Info column.
local DATA_TYPES_SHORT = {
    [0x00] = "CG F0", [0x01] = "TMATS", [0x02] = "Events", [0x03] = "Index",
    [0x04] = "StreamCfg", [0x09] = "PCM F1", [0x0A] = "PCM F2",
    [0x11] = "Time F1", [0x12] = "Time F2", [0x19] = "1553", [0x1A] = "16PP194",
    [0x21] = "Analog", [0x24] = "Analog IQ", [0x29] = "Discrete",
    [0x30] = "Message", [0x38] = "ARINC-429", [0x40] = "Video F0",
    [0x42] = "Video F2", [0x44] = "Video F4", [0x50] = "UART",
    [0x68] = "Eth F0", [0x69] = "Eth F1", [0x78] = "CAN",
}

-- Chapter 11, "Data Type Version" (packet header byte 12). Tells you which
-- edition of the standard the packet was written against.
local DATA_TYPE_VERSIONS = {
    [0x01] = "Initial release (RCC 106-04)",
    [0x02] = "RCC 106-05", [0x03] = "RCC 106-07", [0x04] = "RCC 106-09",
    [0x05] = "RCC 106-11", [0x06] = "RCC 106-13", [0x07] = "RCC 106-15",
    [0x08] = "RCC 106-17", [0x09] = "RCC 106-19", [0x0A] = "RCC 106-22",
}

-- Packet flags bits 3-2: format of the time in the secondary header.
local SEC_TIME_FORMATS = {
    [0] = "Chapter 4 binary weighted time",
    [1] = "IEEE-1588 time",
    [2] = "Extended Relative Time Counter (ERTC, 1 ns)",
    [3] = "Reserved",
}

-- Packet flags bits 1-0: size of the data checksum at the end of the packet.
local DATA_CKSUM_TYPES = {
    [0] = "No data checksum", [1] = "8-bit checksum",
    [2] = "16-bit checksum",  [3] = "32-bit checksum",
}
local DATA_CKSUM_BYTES = { [0] = 0, [1] = 1, [2] = 2, [3] = 4 }

-- Computer Generated F1 CSDW bits 7-0 (RCCVER): edition of TMATS/Chapter 10.
local RCC_VERSIONS = {
    [0x07] = "RCC 106-07", [0x08] = "RCC 106-09", [0x09] = "RCC 106-11",
    [0x0A] = "RCC 106-13", [0x0B] = "RCC 106-15", [0x0C] = "RCC 106-17",
    [0x0D] = "RCC 106-19", [0x0E] = "RCC 106-22",
}

-- PCM lock status (CSDW bits 27-24 and IPDH bits 15-12).
local PCM_MINOR_STATUS = {
    [0] = "Reserved / not locked", [1] = "Reserved",
    [2] = "Minor frame check",     [3] = "Minor frame lock",
}
local PCM_MAJOR_STATUS = {
    [0] = "Major frame not locked", [1] = "Reserved",
    [2] = "Major frame check",      [3] = "Major frame lock",
}

-- MIL-STD-1553 CSDW bits 31-30: which bit of the message the time tag marks.
local M1553_TTB = {
    [0] = "Last bit of last word", [1] = "First bit of first word",
    [2] = "Last bit of first (command) word", [3] = "Reserved",
}

-- Time Format 1 CSDW fields.
local TIME_SRC = { [0] = "Internal", [1] = "External", [2] = "Internal from RMM", [15] = "None" }
local TIME_FMT = {
    [0] = "IRIG-B", [1] = "IRIG-A", [2] = "IRIG-G", [3] = "Real-Time Clock",
    [4] = "UTC time from GPS", [5] = "Native GPS time", [15] = "None (payload invalid)",
}
local TIME_DATE_FMT = { [0] = "IRIG day-of-year", [1] = "Month and year" }

-- Ethernet F0 frame ID word.
local ETH_CONTENT = { [0] = "Full MAC frame (incl. FCS)", [1] = "Payload only", [2] = "Reserved", [3] = "Reserved" }
local ETH_SPEED = { [0] = "Auto", [1] = "10 Mbps", [2] = "100 Mbps", [3] = "1 Gbps", [4] = "10 Gbps" }
local ETH_TTB = {
    [0] = "First bit of destination MAC", [1] = "Last bit of FCS",
    [2] = "First bit of payload", [3] = "Last bit of payload",
}

-- Analog CSDW MODE field.
local ANALOG_MODE = { [0] = "Packed", [1] = "Unpacked, LSB padded", [2] = "Reserved", [3] = "Unpacked, MSB padded" }

-- Message F0 CSDW type field (complete vs. segmented).
local MSG_TYPE = { [0] = "Complete message(s)", [1] = "First segment", [2] = "Last segment", [3] = "Middle segment" }

-- Ch10 UDP transfer header.
local UDP_FORMATS = { [1] = "Format 1", [2] = "Format 2 (legacy)", [3] = "Format 3" }
local UDP_MSG_TYPES = { [0] = "Full Chapter 11 packets", [1] = "Segmented packet" }
local UDP_F3_SRCID_BITS = { [0] = 0, [1] = 4, [2] = 8, [3] = 12, [4] = 16 }

-- TmNS (Chapter 24) tables.
local TMNS_MSG_TYPES = { [0] = "TmNSDataMessage", [1] = "TmNSDataMessage per Appendix 24-A (Chapter 11 data types)" }
local TMNS_FRAG = { [0] = "Complete message", [1] = "First fragment", [2] = "Middle fragment", [3] = "Last fragment" }
local TMNS_OPT_KINDS = {
    [0x00] = "End of Options", [0x01] = "No Operation",
    [0x82] = "DataSource Configuration", [0x83] = "DataSource Error",
    [0x85] = "Destination Address", [0x86] = "Fragment Byte Offset",
    [0x87] = "Package Count", [0x88] = "Ingress Timestamp", [0x89] = "Egress Timestamp",
}
local RFNM_TLV_TYPES = {
    [1] = "TxOp Assignment", [2] = "TxOp ID Acknowledgement Report",
    [3] = "MAC Queue Status Report", [5] = "Heartbeat", [6] = "Link Metric",
    [10] = "TE Queue Status Report", [11] = "Link Transmit Statistics Report",
}

--------------------------------------------------------------------------------
-- SECTION 3: Protocol objects
--------------------------------------------------------------------------------
--  ch10udp : the network transport wrapper (UDP Formats 1/2/3, TCP stream)
--  ch11    : one Chapter 11 recorder data packet (the common building block)
--  tmns    : TmNS Chapter 24 TmNSDataMessage
--  rfnm    : TmNS Chapter 24.3 RF Network Message
--  ch10file: thin wrapper used when a raw .ch10 file is opened
local p_udp   = Proto("ch10udp",  "IRIG 106 Chapter 10 Network Transport")
local p_ch11  = Proto("ch11",     "IRIG 106 Chapter 11 Packet")
local p_tmns  = Proto("tmns",     "IRIG 106 TmNS Data Message (Chapter 24)")
local p_rfnm  = Proto("tmns_rfnm","IRIG 106 TmNS RF Network Message (Chapter 24.3)")
local p_file  = Proto("ch10file", "IRIG 106 Chapter 10 File Record")

--------------------------------------------------------------------------------
-- SECTION 4: Preferences (Edit > Preferences > Protocols > ...)
--------------------------------------------------------------------------------
p_udp.prefs.udp_port   = Pref.uint("Ch10 UDP port", 0,
    "Fixed UDP port for Chapter 10 streaming (0 = rely on heuristic / Decode As)")
p_udp.prefs.tcp_port   = Pref.uint("Ch10 TCP streaming port", 10620,
    "TCP port for Chapter 10 streaming (Chapter 10 server mode default is 10620)")
p_udp.prefs.heuristic  = Pref.bool("Enable UDP heuristic", true,
    "Detect Chapter 10 UDP transfer headers on any UDP port")

p_ch11.prefs.verify_data_cksum = Pref.bool("Verify data checksum", true,
    "Compute and compare the optional 8/16/32-bit data checksum")
p_ch11.prefs.pcm_frame_bytes = Pref.uint("PCM minor frame size (bytes)", 0,
    "Bytes of PCM data per minor frame AFTER each intra-packet header, before " ..
    "alignment fill. 0 = infer automatically from the intra-packet headers.")
p_ch11.prefs.pcm_show_words = Pref.bool("Show PCM words (unpacked mode)", true,
    "List the 16-bit words of each minor frame when the packet is in unpacked mode")
p_ch11.prefs.pcm_max_words = Pref.uint("Max PCM words listed per minor frame", 64,
    "Limit on listed words per minor frame (keeps the tree responsive)")
p_ch11.prefs.tmats_max_lines = Pref.uint("Max TMATS lines listed", 5000,
    "Limit on the number of TMATS attribute lines shown")
p_ch11.prefs.eth_subdissect = Pref.bool("Dissect Ethernet F0 frames", true,
    "Hand full MAC frames inside Ethernet Format 0 packets to Wireshark's Ethernet dissector")
p_ch11.prefs.video_subdissect = Pref.bool("Dissect Video MPEG-2 TS", true,
    "Hand Video F0/F2 transport stream packets to Wireshark's MP2T dissector")

p_tmns.prefs.udp_port  = Pref.uint("TmNS UDP port", 0,
    "Fixed UDP port carrying TmNSDataMessages (0 = rely on heuristic / Decode As)")
p_tmns.prefs.tcp_port  = Pref.uint("TmNS TCP port", 0,
    "Fixed TCP port carrying back-to-back TmNSDataMessages (0 = Decode As only)")
p_tmns.prefs.heuristic = Pref.bool("Enable UDP heuristic", true,
    "Detect TmNSDataMessages on any UDP port (checks version, type, reserved bits, length)")
p_tmns.prefs.tcp_heuristic = Pref.bool("Enable TCP heuristic", true,
    "Detect a TmNS TCP data channel (Chapter 26 RTSPDataChannel) on any TCP port, so it " ..
    "is decoded even when the RTSP SETUP that negotiated it is not in the capture")
p_tmns.prefs.a24_len_mode = Pref.enum("Appendix 24-A PackageLength meaning", 0,
    "Appendix 24-A maps the Chapter 11 Data Length into PackageLength. Choose whether " ..
    "PackageLength counts the 12-byte PackageHeader (standard Chapter 24 rule) or only " ..
    "the Chapter 11 body. Auto picks whichever makes the packages tile the message exactly.",
    { { 1, "Auto-detect", 0 }, { 2, "Header + payload (standard rule)", 1 },
      { 3, "Payload only (Chapter 11 Data Length)", 2 } }, false)
p_tmns.prefs.ch11_payloads = Pref.bool("Decode Chapter 11 packets in package payloads", true,
    "If a package payload starts with the 0xEB25 sync pattern, decode it as a Chapter 11 packet")

--------------------------------------------------------------------------------
-- SECTION 5: Protocol fields
--------------------------------------------------------------------------------
-- Naming: every field's filter name starts with the protocol name so the
-- filters listed in the header comment work.  Masks on a field make Wireshark
-- show the familiar "..11 .... = Name: value" bit diagram.

local yesno   = { [0] = "No", [1] = "Yes" }

------------------------------- ch10udp ----------------------------------------
local fu = {
    src_port = ProtoField.uint16("ch10udp.src_port", "Source port", base.DEC),
    dst_port = ProtoField.uint16("ch10udp.dst_port", "Destination port", base.DEC),
    -- Format 1 / Format 3 first byte (little-endian word, bits 3-0)
    format   = ProtoField.uint32("ch10udp.format", "Format", base.DEC, UDP_FORMATS, 0x0000000F),
    msgtype  = ProtoField.uint32("ch10udp.type", "Type of message", base.DEC, UDP_MSG_TYPES, 0x000000F0),
    seq      = ProtoField.uint32("ch10udp.seq", "UDP message sequence number", base.DEC, nil, 0xFFFFFF00),
    -- Format 1 segmented extras
    seg_chan = ProtoField.uint16("ch10udp.seg.chan_id", "Channel ID", base.DEC),
    seg_cseq = ProtoField.uint8 ("ch10udp.seg.chan_seq", "Channel sequence number", base.DEC),
    seg_rsvd = ProtoField.uint8 ("ch10udp.seg.reserved", "Reserved", base.HEX),
    seg_off  = ProtoField.uint32("ch10udp.seg.offset", "Segment offset", base.DEC),
    seg_data = ProtoField.bytes ("ch10udp.seg.data", "Segment data"),
    -- Format 2 (big-endian)
    f2_word1 = ProtoField.uint32("ch10udp.f2.word1", "Header word 1", base.HEX),
    f2_size  = ProtoField.uint32("ch10udp.f2.pkt_size", "Packet size (32-bit words)", base.DEC, nil, 0x00FFFFFF),
    f2_word2 = ProtoField.uint32("ch10udp.f2.word2", "Header word 2", base.HEX),
    f2_word3 = ProtoField.uint32("ch10udp.f2.word3", "Header word 3", base.HEX),
    f2_chan  = ProtoField.uint32("ch10udp.f2.chan", "Channel number", base.DEC, nil, 0x0000FFFF),
    -- Format 3 (little-endian)
    f3_srclen= ProtoField.uint32("ch10udp.f3.srcid_len", "Source ID length code", base.DEC, nil, 0x000000F0),
    f3_rsvd  = ProtoField.uint32("ch10udp.f3.reserved", "Reserved", base.HEX, nil, 0x0000FF00),
    f3_offset= ProtoField.uint32("ch10udp.f3.offset", "Offset to packet start", base.DEC, nil, 0xFFFF0000),
    f3_word2 = ProtoField.uint32("ch10udp.f3.word2", "Source ID / sequence word", base.HEX),
    f3_srcid = ProtoField.uint32("ch10udp.f3.srcid", "Source ID", base.DEC),
    f3_seq   = ProtoField.uint32("ch10udp.f3.seq", "Datagram sequence number", base.DEC),
    f3_cont  = ProtoField.bytes ("ch10udp.f3.continuation", "Continuation of previous packet"),
    trailing = ProtoField.bytes ("ch10udp.trailing", "Trailing / partial data"),
}
p_udp.fields = fu

--------------------------------- ch11 -----------------------------------------
local f = {
    -- Primary header (24 bytes) ------------------------------------------------
    sync      = ProtoField.uint16("ch11.sync", "Packet sync pattern", base.HEX),
    chan_id   = ProtoField.uint16("ch11.chan_id", "Channel ID", base.DEC),
    pkt_len   = ProtoField.uint32("ch11.pkt_len", "Packet length", base.DEC),
    data_len  = ProtoField.uint32("ch11.data_len", "Data length", base.DEC),
    dtv       = ProtoField.uint8 ("ch11.data_type_ver", "Data type version", base.HEX, DATA_TYPE_VERSIONS),
    seq       = ProtoField.uint8 ("ch11.seq", "Sequence number", base.DEC),
    flags     = ProtoField.uint8 ("ch11.flags", "Packet flags", base.HEX),
    fl_sec    = ProtoField.uint8 ("ch11.flags.sec_hdr", "Secondary header present", base.DEC, yesno, 0x80),
    fl_ipts   = ProtoField.uint8 ("ch11.flags.ipts_src", "IPTS time source", base.DEC,
                    { [0] = "Packet header RTC", [1] = "Secondary header time" }, 0x40),
    fl_rtcerr = ProtoField.uint8 ("ch11.flags.rtc_sync_err", "RTC sync error", base.DEC, yesno, 0x20),
    fl_ovf    = ProtoField.uint8 ("ch11.flags.overflow", "Data overflow", base.DEC, yesno, 0x10),
    fl_tfmt   = ProtoField.uint8 ("ch11.flags.sec_time_fmt", "Secondary header time format", base.DEC, SEC_TIME_FORMATS, 0x0C),
    fl_cksum  = ProtoField.uint8 ("ch11.flags.data_cksum", "Data checksum", base.DEC, DATA_CKSUM_TYPES, 0x03),
    data_type = ProtoField.uint8 ("ch11.data_type", "Data type", base.HEX, DATA_TYPES),
    rtc       = ProtoField.uint64("ch11.rtc", "Relative time counter (10 MHz)", base.DEC),
    rtc_sec   = ProtoField.double("ch11.rtc_sec", "RTC in seconds"),
    hdr_cksum = ProtoField.uint16("ch11.hdr_cksum", "Header checksum", base.HEX),
    hdr_bad   = ProtoField.bool  ("ch11.hdr_cksum.bad", "Header checksum bad"),
    -- Secondary header (12 bytes) ----------------------------------------------
    sec_hdr   = ProtoField.bytes ("ch11.sec", "Secondary header"),
    sec_rsvd  = ProtoField.uint16("ch11.sec.reserved", "Reserved", base.HEX),
    sec_cksum = ProtoField.uint16("ch11.sec.cksum", "Secondary header checksum", base.HEX),
    -- Time representations (used by secondary header AND intra-packet stamps) --
    t_abs     = ProtoField.absolute_time("ch11.time.abs", "Absolute time", base.UTC),
    t_ertc    = ProtoField.uint64("ch11.time.ertc", "ERTC (ns)", base.DEC),
    t_ch4_us  = ProtoField.uint16("ch11.time.ch4.usec", "Microseconds", base.DEC),
    t_ch4_rsv = ProtoField.uint16("ch11.time.ch4.reserved", "Reserved", base.HEX),
    t_ch4_hi  = ProtoField.uint16("ch11.time.ch4.high", "High-order time", base.HEX),
    t_ch4_lo  = ProtoField.uint16("ch11.time.ch4.low", "Low-order time", base.HEX),
    t_ch4_sec = ProtoField.double("ch11.time.ch4.seconds", "Time of year (s)"),
    ipts_rtc  = ProtoField.uint64("ch11.ipts.rtc", "Intra-packet time stamp (RTC)", base.DEC),
    ipts_dlt  = ProtoField.double("ch11.ipts.delta_us", "Offset from packet RTC (us)"),
    -- Body ----------------------------------------------------------------------
    csdw      = ProtoField.uint32("ch11.csdw", "Channel-specific data word", base.HEX),
    body      = ProtoField.bytes ("ch11.body", "Packet body"),
    filler    = ProtoField.bytes ("ch11.filler", "Filler"),
    dcksum    = ProtoField.uint32("ch11.data_cksum", "Data checksum", base.HEX),
    dcksum_bad= ProtoField.bool  ("ch11.data_cksum.bad", "Data checksum bad"),

    -- Computer Generated F1 (TMATS) -------------------------------------------
    tm_frmt   = ProtoField.uint32("ch11.tmats.frmt", "Setup record format", base.DEC,
                    { [0] = "ASCII (Chapter 9)", [1] = "XML (Chapter 9)" }, 0x00000200),
    tm_srcc   = ProtoField.uint32("ch11.tmats.srcc", "Setup record configuration change", base.DEC,
                    { [0] = "Unchanged", [1] = "Changed" }, 0x00000100),
    tm_ver    = ProtoField.uint32("ch11.tmats.rccver", "RCC version", base.HEX, RCC_VERSIONS, 0x000000FF),
    tm_text   = ProtoField.string("ch11.tmats.text", "TMATS setup record"),
    tm_line   = ProtoField.string("ch11.tmats.line", "Attribute"),

    -- PCM Format 1 ---------------------------------------------------------------
    pcm_iph   = ProtoField.uint32("ch11.pcm.iph", "IPH (intra-packet headers present)", base.DEC, yesno, 0x40000000),
    pcm_ma    = ProtoField.uint32("ch11.pcm.ma", "MA (first word starts a major frame)", base.DEC, yesno, 0x20000000),
    pcm_mi    = ProtoField.uint32("ch11.pcm.mi", "MI (first word starts a minor frame)", base.DEC, yesno, 0x10000000),
    pcm_minf  = ProtoField.uint32("ch11.pcm.minf", "Minor frame status", base.DEC, PCM_MINOR_STATUS, 0x0C000000),
    pcm_majf  = ProtoField.uint32("ch11.pcm.majf", "Major frame status", base.DEC, PCM_MAJOR_STATUS, 0x03000000),
    pcm_align = ProtoField.uint32("ch11.pcm.align", "Alignment", base.DEC, { [0] = "16-bit", [1] = "32-bit" }, 0x00200000),
    pcm_thru  = ProtoField.uint32("ch11.pcm.throughput", "Throughput mode", base.DEC, yesno, 0x00100000),
    pcm_pack  = ProtoField.uint32("ch11.pcm.packed", "Packed mode", base.DEC, yesno, 0x00080000),
    pcm_unpk  = ProtoField.uint32("ch11.pcm.unpacked", "Unpacked mode", base.DEC, yesno, 0x00040000),
    pcm_sync  = ProtoField.uint32("ch11.pcm.sync_offset", "Sync offset (words)", base.DEC, nil, 0x0003FFFF),
    pcm_frame = ProtoField.bytes ("ch11.pcm.frame", "Minor frame"),
    pcm_fidx  = ProtoField.uint32("ch11.pcm.frame_index", "Minor frame index in packet", base.DEC),
    pcm_ipdh  = ProtoField.uint16("ch11.pcm.ipdh", "Intra-packet data header", base.HEX),
    pcm_ipdh_min = ProtoField.uint16("ch11.pcm.ipdh.minf", "Minor frame status", base.DEC, PCM_MINOR_STATUS, 0xC000),
    pcm_ipdh_maj = ProtoField.uint16("ch11.pcm.ipdh.majf", "Major frame status", base.DEC, PCM_MAJOR_STATUS, 0x3000),
    pcm_ipdh_pad = ProtoField.uint16("ch11.pcm.ipdh.fill", "IPDH fill (32-bit alignment)", base.HEX),
    pcm_data  = ProtoField.bytes ("ch11.pcm.data", "PCM data"),
    pcm_word  = ProtoField.uint16("ch11.pcm.word", "Word", base.HEX),
    pcm_fill  = ProtoField.bytes ("ch11.pcm.fill", "Alignment fill"),
    pcm_fsize = ProtoField.uint32("ch11.pcm.frame_size", "Minor frame data size (bytes)", base.DEC),

    -- MIL-STD-1553 Format 1 ------------------------------------------------------
    m_ttb     = ProtoField.uint32("ch11.1553.ttb", "Time tag bits", base.DEC, M1553_TTB, 0xC0000000),
    m_count   = ProtoField.uint32("ch11.1553.msg_count", "Message count", base.DEC, nil, 0x00FFFFFF),
    m_msg     = ProtoField.bytes ("ch11.1553.msg", "1553 message"),
    m_bsw     = ProtoField.uint16("ch11.1553.bsw", "Block status word", base.HEX),
    m_bsw_bid = ProtoField.uint16("ch11.1553.bsw.bus", "Bus", base.DEC, { [0] = "A", [1] = "B" }, 0x2000),
    m_bsw_me  = ProtoField.uint16("ch11.1553.bsw.me", "Message error", base.DEC, yesno, 0x1000),
    m_bsw_rr  = ProtoField.uint16("ch11.1553.bsw.rtrt", "RT-to-RT transfer", base.DEC, yesno, 0x0800),
    m_bsw_fe  = ProtoField.uint16("ch11.1553.bsw.fe", "Format error", base.DEC, yesno, 0x0400),
    m_bsw_tm  = ProtoField.uint16("ch11.1553.bsw.timeout", "Response timeout", base.DEC, yesno, 0x0200),
    m_bsw_le  = ProtoField.uint16("ch11.1553.bsw.le", "Word count error", base.DEC, yesno, 0x0020),
    m_bsw_se  = ProtoField.uint16("ch11.1553.bsw.se", "Sync type error", base.DEC, yesno, 0x0010),
    m_bsw_we  = ProtoField.uint16("ch11.1553.bsw.we", "Invalid word error", base.DEC, yesno, 0x0008),
    m_gap     = ProtoField.uint16("ch11.1553.gap", "Gap times word", base.HEX),
    m_gap1    = ProtoField.uint16("ch11.1553.gap1", "GAP1 (0.1 us)", base.DEC, nil, 0x00FF),
    m_gap2    = ProtoField.uint16("ch11.1553.gap2", "GAP2 (0.1 us)", base.DEC, nil, 0xFF00),
    m_len     = ProtoField.uint16("ch11.1553.length", "Message length (bytes)", base.DEC),
    m_cmd     = ProtoField.uint16("ch11.1553.cmd", "Command word", base.HEX),
    m_cmd_rt  = ProtoField.uint16("ch11.1553.cmd.rt", "RT address", base.DEC, nil, 0xF800),
    m_cmd_tr  = ProtoField.uint16("ch11.1553.cmd.tr", "T/R", base.DEC, { [0] = "Receive", [1] = "Transmit" }, 0x0400),
    m_cmd_sa  = ProtoField.uint16("ch11.1553.cmd.sa", "Subaddress / mode", base.DEC, nil, 0x03E0),
    m_cmd_wc  = ProtoField.uint16("ch11.1553.cmd.wc", "Word count / mode code", base.DEC, nil, 0x001F),
    m_stat    = ProtoField.uint16("ch11.1553.status", "Status word", base.HEX),
    m_st_rt   = ProtoField.uint16("ch11.1553.status.rt", "RT address", base.DEC, nil, 0xF800),
    m_st_me   = ProtoField.uint16("ch11.1553.status.me", "Message error", base.DEC, nil, 0x0400),
    m_st_ins  = ProtoField.uint16("ch11.1553.status.instr", "Instrumentation", base.DEC, nil, 0x0200),
    m_st_sr   = ProtoField.uint16("ch11.1553.status.srq", "Service request", base.DEC, nil, 0x0100),
    m_st_bcr  = ProtoField.uint16("ch11.1553.status.bcast", "Broadcast command received", base.DEC, nil, 0x0010),
    m_st_busy = ProtoField.uint16("ch11.1553.status.busy", "Busy", base.DEC, nil, 0x0008),
    m_st_ssf  = ProtoField.uint16("ch11.1553.status.ssf", "Subsystem flag", base.DEC, nil, 0x0004),
    m_st_dba  = ProtoField.uint16("ch11.1553.status.dbca", "Dynamic bus control acceptance", base.DEC, nil, 0x0002),
    m_st_tf   = ProtoField.uint16("ch11.1553.status.tf", "Terminal flag", base.DEC, nil, 0x0001),
    m_data    = ProtoField.uint16("ch11.1553.data", "Data word", base.HEX),
    m_extra   = ProtoField.uint16("ch11.1553.extra", "Unclassified word", base.HEX),

    -- Time Format 1 ---------------------------------------------------------------
    tf_its    = ProtoField.uint32("ch11.time.its", "IRIG time source (ITS)", base.HEX, nil, 0x0000F000),
    tf_date   = ProtoField.uint32("ch11.time.date_fmt", "Date format", base.DEC, TIME_DATE_FMT, 0x00000200),
    tf_leap   = ProtoField.uint32("ch11.time.leap", "Leap year", base.DEC, yesno, 0x00000100),
    tf_fmt    = ProtoField.uint32("ch11.time.fmt", "Time format", base.DEC, TIME_FMT, 0x000000F0),
    tf_src    = ProtoField.uint32("ch11.time.src", "Time source", base.DEC, TIME_SRC, 0x0000000F),
    tf_value  = ProtoField.string("ch11.time.value", "Decoded time"),

    -- Ethernet Format 0 -------------------------------------------------------------
    e_fmt     = ProtoField.uint32("ch11.eth.format", "Format", base.DEC, { [0] = "IEEE 802.3 MAC frame" }, 0xF0000000),
    e_ttb     = ProtoField.uint32("ch11.eth.ttb", "Time tag bits", base.DEC, ETH_TTB, 0x0E000000),
    e_count   = ProtoField.uint32("ch11.eth.frame_count", "Number of frames", base.DEC, nil, 0x0000FFFF),
    e_frame   = ProtoField.bytes ("ch11.eth.frame", "Ethernet frame"),
    e_fid     = ProtoField.uint32("ch11.eth.fid", "Frame ID word", base.HEX),
    e_fce     = ProtoField.uint32("ch11.eth.fce", "Frame CRC error", base.DEC, yesno, 0x80000000),
    e_fe      = ProtoField.uint32("ch11.eth.fe", "Frame error", base.DEC, yesno, 0x40000000),
    e_content = ProtoField.uint32("ch11.eth.content", "Content", base.DEC, ETH_CONTENT, 0x30000000),
    e_speed   = ProtoField.uint32("ch11.eth.speed", "Speed", base.DEC, ETH_SPEED, 0x0F000000),
    e_netid   = ProtoField.uint32("ch11.eth.netid", "Network ID", base.DEC, nil, 0x00FF0000),
    e_dce     = ProtoField.uint32("ch11.eth.dce", "Data CRC error", base.DEC, yesno, 0x00008000),
    e_le      = ProtoField.uint32("ch11.eth.le", "Length error", base.DEC, yesno, 0x00004000),
    e_len     = ProtoField.uint32("ch11.eth.length", "Frame length", base.DEC, nil, 0x00003FFF),
    e_data    = ProtoField.bytes ("ch11.eth.data", "Frame data"),

    -- Ethernet Format 1 (ARINC-664) -------------------------------------------------
    e1_iphlen = ProtoField.uint32("ch11.eth1.iph_len", "IPH length", base.DEC, nil, 0xFFFF0000),
    e1_count  = ProtoField.uint32("ch11.eth1.msg_count", "Number of messages", base.DEC, nil, 0x0000FFFF),
    e1_mlen   = ProtoField.uint32("ch11.eth1.msg_len", "Message length", base.DEC, nil, 0xFFFF0000),
    e1_err    = ProtoField.uint32("ch11.eth1.err", "Error bits", base.HEX, nil, 0x0000FF00),
    e1_flags  = ProtoField.uint32("ch11.eth1.flags", "Flags", base.DEC, { [0] = "Actual data", [1] = "Simulation" }, 0x000000FF),
    e1_vl     = ProtoField.uint32("ch11.eth1.vl", "Virtual link", base.DEC, nil, 0x0000FFFF),
    e1_srcip  = ProtoField.ipv4  ("ch11.eth1.src_ip", "Source IP"),
    e1_dstip  = ProtoField.ipv4  ("ch11.eth1.dst_ip", "Destination IP"),
    e1_sport  = ProtoField.uint32("ch11.eth1.src_port", "Source UDP port", base.DEC, nil, 0xFFFF0000),
    e1_dport  = ProtoField.uint32("ch11.eth1.dst_port", "Destination UDP port", base.DEC, nil, 0x0000FFFF),

    -- ARINC-429 Format 0 -------------------------------------------------------------
    a_count   = ProtoField.uint32("ch11.a429.msg_count", "Word count", base.DEC, nil, 0x0000FFFF),
    a_ipdh    = ProtoField.uint32("ch11.a429.ipdh", "Intra-packet data header", base.HEX),
    a_bus     = ProtoField.uint32("ch11.a429.bus", "Bus number", base.DEC, nil, 0xFF000000),
    a_fe      = ProtoField.uint32("ch11.a429.fe", "Format error", base.DEC, yesno, 0x00800000),
    a_pe      = ProtoField.uint32("ch11.a429.pe", "Parity error", base.DEC, yesno, 0x00400000),
    a_bs      = ProtoField.uint32("ch11.a429.speed", "Bus speed", base.DEC, { [0] = "Low (12.5 kHz)", [1] = "High (100 kHz)" }, 0x00200000),
    a_gap     = ProtoField.uint32("ch11.a429.gap", "Gap time (0.1 us)", base.DEC, nil, 0x000FFFFF),
    a_word    = ProtoField.uint32("ch11.a429.word", "ARINC-429 word", base.HEX),
    a_label   = ProtoField.string("ch11.a429.label", "Label (octal, bit-reversed as on the wire)"),
    a_sdi     = ProtoField.uint32("ch11.a429.sdi", "SDI", base.DEC, nil, 0x00000300),
    a_data    = ProtoField.uint32("ch11.a429.data", "Data", base.HEX, nil, 0x1FFFFC00),
    a_ssm     = ProtoField.uint32("ch11.a429.ssm", "SSM", base.DEC, nil, 0x60000000),
    a_par     = ProtoField.uint32("ch11.a429.parity", "Parity", base.DEC, nil, 0x80000000),

    -- Discrete Format 1 --------------------------------------------------------------
    d_len     = ProtoField.uint32("ch11.discrete.length", "Bits per event (0 = 32)", base.DEC, nil, 0x000000F8),
    d_align   = ProtoField.uint32("ch11.discrete.align", "Alignment", base.DEC, { [0] = "LSB", [1] = "MSB" }, 0x00000002),
    d_rec     = ProtoField.uint32("ch11.discrete.record", "Record mode", base.DEC,
                    { [0] = "On state change", [1] = "On time interval" }, 0x00000001),
    d_state   = ProtoField.uint32("ch11.discrete.state", "Discrete state", base.HEX),

    -- Analog Format 1 -----------------------------------------------------------------
    an_same   = ProtoField.uint32("ch11.analog.same", "SAME (one CSDW for all subchannels)", base.DEC, yesno, 0x10000000),
    an_factor = ProtoField.uint32("ch11.analog.factor", "Sample factor (rate = 1/2^n)", base.DEC, nil, 0x0F000000),
    an_tot    = ProtoField.uint32("ch11.analog.totchan", "Total channels", base.DEC, nil, 0x00FF0000),
    an_sub    = ProtoField.uint32("ch11.analog.subchan", "Subchannel", base.DEC, nil, 0x0000FF00),
    an_len    = ProtoField.uint32("ch11.analog.length", "Bits per sample", base.DEC, nil, 0x000000FC),
    an_mode   = ProtoField.uint32("ch11.analog.mode", "Mode", base.DEC, ANALOG_MODE, 0x00000003),

    -- Message Format 0 -----------------------------------------------------------------
    g_type    = ProtoField.uint32("ch11.msg.type", "Type", base.DEC, MSG_TYPE, 0x00030000),
    g_count   = ProtoField.uint32("ch11.msg.counter", "Counter", base.DEC, nil, 0x0000FFFF),
    g_id      = ProtoField.uint32("ch11.msg.id", "Message ID word", base.HEX),
    g_de      = ProtoField.uint32("ch11.msg.de", "Data error", base.DEC, yesno, 0x80000000),
    g_fe      = ProtoField.uint32("ch11.msg.fe", "Format error", base.DEC, yesno, 0x40000000),
    g_sub     = ProtoField.uint32("ch11.msg.subchan", "Subchannel", base.DEC, nil, 0x3FFF0000),
    g_len     = ProtoField.uint32("ch11.msg.length", "Message length", base.DEC, nil, 0x0000FFFF),
    g_data    = ProtoField.bytes ("ch11.msg.data", "Message data"),

    -- UART Format 0 ---------------------------------------------------------------------
    u_iph     = ProtoField.uint32("ch11.uart.iph", "Intra-packet time stamps", base.DEC, yesno, 0x80000000),
    u_id      = ProtoField.uint32("ch11.uart.id", "UART ID word", base.HEX),
    u_pe      = ProtoField.uint32("ch11.uart.pe", "Parity error", base.DEC, yesno, 0x80000000),
    u_sub     = ProtoField.uint32("ch11.uart.subchan", "Subchannel", base.DEC, nil, 0x3FFF0000),
    u_len     = ProtoField.uint32("ch11.uart.length", "Data length", base.DEC, nil, 0x0000FFFF),
    u_text    = ProtoField.string("ch11.uart.text", "Data (as text)"),

    -- CAN bus Format 0 -------------------------------------------------------------------
    c_count   = ProtoField.uint32("ch11.can.msg_count", "Message count", base.DEC, nil, 0x0000FFFF),
    c_ipmh    = ProtoField.uint32("ch11.can.ipmh", "Intra-packet message header", base.HEX),
    c_de      = ProtoField.uint32("ch11.can.de", "Data error", base.DEC, yesno, 0x80000000),
    c_fe      = ProtoField.uint32("ch11.can.fe", "Format error", base.DEC, yesno, 0x40000000),
    c_sub     = ProtoField.uint32("ch11.can.subchan", "Subchannel", base.DEC, nil, 0x00FF0000),
    c_len     = ProtoField.uint32("ch11.can.length", "Message length (ID word + data)", base.DEC, nil, 0x0000000F),
    c_idw     = ProtoField.uint32("ch11.can.idw", "ID word", base.HEX),
    c_ide     = ProtoField.uint32("ch11.can.ide", "IDE", base.DEC, { [0] = "11-bit standard ID", [1] = "29-bit extended ID" }, 0x80000000),
    c_rtr     = ProtoField.uint32("ch11.can.rtr", "RTR", base.DEC, yesno, 0x40000000),
    c_id      = ProtoField.uint32("ch11.can.id", "CAN ID", base.HEX, nil, 0x1FFFFFFF),
    c_data    = ProtoField.bytes ("ch11.can.data", "CAN data"),

    -- Generic helpers --------------------------------------------------------------------
    item_fill = ProtoField.bytes ("ch11.item_fill", "Fill"),
    raw       = ProtoField.bytes ("ch11.raw", "Data"),
}
p_ch11.fields = f

--------------------------------- tmns -----------------------------------------
local ft = {
    src_port = ProtoField.uint16("tmns.src_port", "Source port", base.DEC),
    dst_port = ProtoField.uint16("tmns.dst_port", "Destination port", base.DEC),
    word0    = ProtoField.uint32("tmns.word0", "Header word 0", base.HEX),
    version  = ProtoField.uint32("tmns.version", "MessageVersion", base.DEC, nil, 0xF0000000),
    owc      = ProtoField.uint32("tmns.option_word_count", "OptionWordCount", base.DEC, nil, 0x0F000000),
    rsvd     = ProtoField.uint32("tmns.reserved", "Reserved", base.HEX, nil, 0x00F00000),
    mtype    = ProtoField.uint32("tmns.msg_type", "MessageType", base.DEC, TMNS_MSG_TYPES, 0x000F0000),
    flags    = ProtoField.uint16("tmns.flags", "MessageFlags", base.HEX),
    fl_rsvd  = ProtoField.uint16("tmns.flags.reserved", "Reserved", base.HEX, nil, 0xFF00),
    fl_std   = ProtoField.uint16("tmns.flags.std_pkg_hdr", "StandardPackageHeaderFlag", base.DEC,
                 { [0] = "Non-standard / no package headers", [1] = "All packages use standard PackageHeader" }, 0x0080),
    fl_pb    = ProtoField.uint16("tmns.flags.playback", "PlaybackDataFlag", base.DEC, { [0] = "Live", [1] = "Playback" }, 0x0040),
    fl_frag  = ProtoField.uint16("tmns.flags.frag", "MessageFragmentationFlags", base.DEC, TMNS_FRAG, 0x0030),
    fl_sim   = ProtoField.uint16("tmns.flags.simulated", "DataSourceAcquiredDataFlag", base.DEC, { [0] = "Acquired", [1] = "Simulated" }, 0x0008),
    fl_lock  = ProtoField.uint16("tmns.flags.time_lock", "DataSourceTimeLockFlag", base.DEC,
                 { [0] = "Locked to IEEE-1588 master", [1] = "Not locked" }, 0x0004),
    fl_hlth  = ProtoField.uint16("tmns.flags.health", "DataSourceHealthFlag", base.DEC, { [0] = "No error", [1] = "Error" }, 0x0002),
    fl_eod   = ProtoField.uint16("tmns.flags.eod", "EndOfDataFlag", base.DEC, { [0] = "Normal", [1] = "End of data" }, 0x0001),
    mdid     = ProtoField.uint32("tmns.mdid", "MessageDefinitionID", base.HEX),
    mdsn     = ProtoField.uint32("tmns.mdsn", "MessageDefinitionSequenceNumber", base.DEC),
    mlen     = ProtoField.uint32("tmns.msg_len", "MessageLength", base.DEC),
    mtime    = ProtoField.absolute_time("tmns.time", "MessageTimestamp (PTP/TAI, shown as-is)", base.UTC),
    mtime_s  = ProtoField.uint32("tmns.time.sec", "Seconds", base.DEC),
    mtime_ns = ProtoField.uint32("tmns.time.nsec", "Nanoseconds", base.DEC),
    adf      = ProtoField.bytes ("tmns.adf", "ApplicationDefinedFields"),
    opt_kind = ProtoField.uint8 ("tmns.opt.kind", "Option kind", base.HEX, TMNS_OPT_KINDS),
    opt_len  = ProtoField.uint8 ("tmns.opt.len", "Option length", base.DEC),
    opt_data = ProtoField.bytes ("tmns.opt.data", "Option data"),
    opt_u32  = ProtoField.uint32("tmns.opt.value", "Value", base.DEC),
    opt_ip4  = ProtoField.ipv4  ("tmns.opt.dst_ipv4", "Destination IPv4"),
    opt_ip6  = ProtoField.ipv6  ("tmns.opt.dst_ipv6", "Destination IPv6"),
    opt_time = ProtoField.absolute_time("tmns.opt.time", "Timestamp (TAI)", base.UTC),
    payload  = ProtoField.bytes ("tmns.payload", "TmNSMessagePayload"),
    pkg      = ProtoField.bytes ("tmns.pkg", "Package"),
    pdid     = ProtoField.uint32("tmns.pkg.pdid", "PackageDefinitionID", base.HEX),
    plen     = ProtoField.uint16("tmns.pkg.len", "PackageLength", base.DEC),
    prsvd    = ProtoField.uint8 ("tmns.pkg.reserved", "Reserved", base.HEX),
    pstat    = ProtoField.uint8 ("tmns.pkg.status", "PackageStatusFlags", base.HEX),
    ptdelta  = ProtoField.uint32("tmns.pkg.time_delta", "PackageTimeDelta (ns)", base.DEC),
    ptime    = ProtoField.absolute_time("tmns.pkg.time", "Package time (MessageTimestamp + delta)", base.UTC),
    ppayload = ProtoField.bytes ("tmns.pkg.payload", "PackagePayload"),
    ppad     = ProtoField.bytes ("tmns.pkg.pad", "Padding"),
    trailing = ProtoField.bytes ("tmns.trailing", "Message padding / trailing bytes"),
    unsynced = ProtoField.bytes ("tmns.unsynced", "Data before the next TmNSMessageHeader (stream out of sync)"),
    -- Generated: PTP time-lock tracking per data source (source address + MDID).
    unlocked = ProtoField.bool  ("tmns.time_unlocked", "DataSource time not locked to IEEE-1588 master"),
    unl_since= ProtoField.framenum("tmns.time_unlocked.since", "Not locked since frame"),
    lock_prev= ProtoField.framenum("tmns.time_lock.prev", "Previous message from this source (before the lock change)"),
    -- Appendix 24-A (MessageType 1): Chapter 11 fields carried in TmNS fields
    a_mdid_usr = ProtoField.uint32("tmns.a24.mdid_user", "MDID user-defined bits", base.HEX, nil, 0xFFFF0000),
    a_chan     = ProtoField.uint32("tmns.a24.chan_id", "Chapter 11 Channel ID", base.DEC, nil, 0x0000FFFF),
    a_seq      = ProtoField.uint32("tmns.a24.seq", "Chapter 11 Sequence Number", base.DEC, nil, 0x000000FF),
    a_pdid_usr = ProtoField.uint32("tmns.a24.pdid_user", "PDID user-defined bits", base.HEX, nil, 0xFFFF0000),
    a_dtype    = ProtoField.uint32("tmns.a24.data_type", "Chapter 11 Data Type", base.HEX, DATA_TYPES, 0x0000FF00),
    a_dtv      = ProtoField.uint32("tmns.a24.data_type_ver", "Chapter 11 Data Type Version", base.HEX, DATA_TYPE_VERSIONS, 0x000000FF),
    a_lenmode  = ProtoField.string("tmns.a24.len_mode", "PackageLength interpretation"),
}
p_tmns.fields = ft

--------------------------------- rfnm -----------------------------------------
local fr = {
    mlen   = ProtoField.uint16("tmns_rfnm.len", "Message length (remaining bytes)", base.DEC),
    dst    = ProtoField.uint16("tmns_rfnm.dst", "Destination RF MAC address", base.HEX),
    src    = ProtoField.uint16("tmns_rfnm.src", "Source RF MAC address", base.HEX),
    seq    = ProtoField.uint32("tmns_rfnm.seq", "Message sequence number", base.DEC),
    tlv    = ProtoField.bytes ("tmns_rfnm.tlv", "TLV"),
    ttype  = ProtoField.uint8 ("tmns_rfnm.tlv.type", "Type", base.DEC, RFNM_TLV_TYPES),
    tlen   = ProtoField.uint8 ("tmns_rfnm.tlv.len", "Length", base.DEC),
    tval   = ProtoField.bytes ("tmns_rfnm.tlv.value", "Value"),
    freq   = ProtoField.uint16("tmns_rfnm.txop.freq", "Center frequency (x250 kHz)", base.DEC),
    txid   = ProtoField.uint16("tmns_rfnm.txop.id", "TxOp ID", base.DEC),
    txto   = ProtoField.uint8 ("tmns_rfnm.txop.timeout", "TxOp timeout", base.DEC),
    txst   = ProtoField.uint32("tmns_rfnm.txop.start_us", "TxOp start subseconds (us)", base.DEC),
    txsp   = ProtoField.uint32("tmns_rfnm.txop.stop_us", "TxOp stop subseconds (us)", base.DEC),
    hbto   = ProtoField.uint16("tmns_rfnm.heartbeat.timeout", "Heartbeat timeout", base.DEC),
}
p_rfnm.fields = fr

--------------------------------------------------------------------------------
-- SECTION 6: Expert info (shows up in Analyze > Expert Information)
--------------------------------------------------------------------------------
local ex = {
    hdr_cksum = ProtoExpert.new("ch11.expert.hdr_cksum", "Chapter 11 header checksum mismatch",
                    expert.group.CHECKSUM, expert.severity.ERROR),
    sec_cksum = ProtoExpert.new("ch11.expert.sec_cksum", "Chapter 11 secondary header checksum mismatch",
                    expert.group.CHECKSUM, expert.severity.ERROR),
    data_cksum= ProtoExpert.new("ch11.expert.data_cksum", "Chapter 11 data checksum mismatch",
                    expert.group.CHECKSUM, expert.severity.ERROR),
    truncated = ProtoExpert.new("ch11.expert.truncated", "Chapter 11 packet truncated / continues elsewhere",
                    expert.group.MALFORMED, expert.severity.WARN),
    bad_len   = ProtoExpert.new("ch11.expert.bad_len", "Inconsistent Chapter 11 lengths",
                    expert.group.MALFORMED, expert.severity.ERROR),
    rtc_err   = ProtoExpert.new("ch11.expert.rtc_sync", "RTC sync error flagged by recorder",
                    expert.group.SEQUENCE, expert.severity.WARN),
    overflow  = ProtoExpert.new("ch11.expert.overflow", "Data overflow flagged by recorder",
                    expert.group.SEQUENCE, expert.severity.WARN),
    pcm_lock  = ProtoExpert.new("ch11.expert.pcm_lock", "PCM not in minor frame lock",
                    expert.group.SEQUENCE, expert.severity.NOTE),
    m1553_err = ProtoExpert.new("ch11.expert.1553_err", "MIL-STD-1553 message error",
                    expert.group.RESPONSE_CODE, expert.severity.WARN),
    bus_err   = ProtoExpert.new("ch11.expert.bus_err", "Bus/frame error flagged in intra-packet header",
                    expert.group.RESPONSE_CODE, expert.severity.WARN),
}
p_ch11.experts = ex

local ext = {
    len       = ProtoExpert.new("tmns.expert.len", "MessageLength does not match available data",
                    expert.group.MALFORMED, expert.severity.WARN),
    pkg_len   = ProtoExpert.new("tmns.expert.pkg_len", "PackageLength exceeds message payload",
                    expert.group.MALFORMED, expert.severity.ERROR),
    eod       = ProtoExpert.new("tmns.expert.eod", "End of data",
                    expert.group.SEQUENCE, expert.severity.CHAT),
    health    = ProtoExpert.new("tmns.expert.health", "DataSource reports an error",
                    expert.group.SEQUENCE, expert.severity.NOTE),
    unlocked  = ProtoExpert.new("tmns.expert.time_unlocked", "DataSource time not locked to the IEEE-1588 (PTP) master",
                    expert.group.SEQUENCE, expert.severity.WARN),
    lock_lost = ProtoExpert.new("tmns.expert.lock_lost", "DataSource lost PTP time lock",
                    expert.group.SEQUENCE, expert.severity.WARN),
    lock_back = ProtoExpert.new("tmns.expert.lock_regained", "DataSource regained PTP time lock",
                    expert.group.SEQUENCE, expert.severity.NOTE),
    resync    = ProtoExpert.new("tmns.expert.resync", "TCP stream out of sync: bytes skipped to the next message header",
                    expert.group.SEQUENCE, expert.severity.WARN),
}
p_tmns.experts = ext

-- UDP/TCP ports of the packet being dissected. Take these before decoding any
-- payload: an Ethernet frame inside a Chapter 11 packet goes to Wireshark's own
-- dissectors, which overwrite pinfo.src_port / dst_port with the inner ports.
local function get_ports(pinfo)
    return { src = pinfo.src_port, dst = pinfo.dst_port }
end

-- Show those ports as generated items (they are not bytes of this protocol).
local function add_ports(tree, fields, ports)
    if ports.src == 0 and ports.dst == 0 then return end   -- not over UDP/TCP
    tree:add(fields.src_port, ports.src):set_generated()
    tree:add(fields.dst_port, ports.dst):set_generated()
end

-- "src → dst  " to start the Info column with, as Wireshark's TCP/UDP rows do.
local function ports_text(ports)
    if ports.src == 0 and ports.dst == 0 then return "" end   -- not over UDP/TCP
    return string.format("%d → %d  ", ports.src, ports.dst)
end

-- Start the Info column with the ports. One TCP segment
-- can bring several calls (the end of a reassembled message, then the rest);
-- Wireshark keeps the earlier call's text, so do not repeat the ports after it.
local function start_info(pinfo, ports)
    pinfo.cols.info = ""
    local text = ports_text(ports)
    if text ~= "" and not tostring(pinfo.cols.info):find(text, 1, true) then
        pinfo.cols.info:append(text)
    end
end

-- Hand embedded data to one of Wireshark's dissectors, keeping the Protocol and
-- Info columns on the outer packet. The inner dissector may fence its Info text,
-- which would make it survive the restore, so the fence is cleared first.
local function call_embedded(dissector, tvb, pinfo, tree)
    local proto_col, info_col = tostring(pinfo.cols.protocol), tostring(pinfo.cols.info)
    dissector:call(tvb, pinfo, tree)
    pinfo.cols.protocol:clear_fence()
    pinfo.cols.info:clear_fence()
    pinfo.cols.protocol, pinfo.cols.info = proto_col, info_col
end

--------------------------------------------------------------------------------
-- SECTION 7: Time stamp helpers (secondary header and intra-packet stamps)
--------------------------------------------------------------------------------
--
-- An 8-byte time stamp appears in two places:
--   * the secondary header (bytes 24..31 of the packet), and
--   * every intra-packet header (IPH) inside the body.
-- Packet flags bit 6 says what an intra-packet stamp contains:
--   0 -> the 48-bit RTC in the low 6 bytes (upper 2 bytes zero)
--   1 -> the same format as the secondary header (flags bits 3-2)
--
-- Every helper returns a number on a common scale (100 ns ticks) so callers
-- can compare stamps (e.g. PCM frame inference checks they increase).

-- Decode an 8-byte absolute time in secondary-header format `fmt`.
local function add_abs_time(tree, tvb, off, fmt)
    if fmt == 1 then
        -- IEEE-1588: low 32-bit LE word = nanoseconds, high word = seconds.
        local ns  = tvb(off, 4):le_uint()
        local sec = tvb(off + 4, 4):le_uint()
        tree:add(f.t_abs, tvb(off, 8), NSTime(sec, ns))
            :append_text(" [IEEE-1588 seconds+ns, PTP/TAI epoch]")
        return sec * 1e7 + ns / 100
    elseif fmt == 2 then
        -- ERTC: 64-bit free running counter, 1 ns resolution (RTC = ERTC/100).
        local v = tvb(off, 8):le_uint64()
        tree:add(f.t_ertc, tvb(off, 8), v)
        return v:tonumber() / 100
    else
        -- Chapter 4 binary weighted time (fmt 0). Words in file order:
        --   word0 microseconds, word1 reserved, word2 high-order, word3 low-order
        -- High/low together are the time-of-year in 10 ms units.
        -- VERIFY: word order follows the 106-22 Fig. 11-4 text description.
        local t = tree:add(tvb(off, 8), "Chapter 4 binary time")
        local us = tvb(off, 2):le_uint()
        local hi = tvb(off + 4, 2):le_uint()
        local lo = tvb(off + 6, 2):le_uint()
        t:add_le(f.t_ch4_us,  tvb(off, 2))
        t:add_le(f.t_ch4_rsv, tvb(off + 2, 2))
        t:add_le(f.t_ch4_hi,  tvb(off + 4, 2))
        t:add_le(f.t_ch4_lo,  tvb(off + 6, 2))
        local secs = (hi * 65536 + lo) * 0.01 + us * 1e-6
        t:add(f.t_ch4_sec, tvb(off, 8), secs)
        t:append_text(string.format(": %.6f s into the year", secs))
        return secs * 1e7
    end
end

-- Decode an intra-packet time stamp (8 bytes) according to the packet context.
local function add_ipts(tree, tvb, off, ctx)
    if not ctx.sec_ipts then
        local v = tvb(off, 6):le_uint64()
        local n = v:tonumber()
        local it = tree:add(f.ipts_rtc, tvb(off, 8), v)
        it:append_text(string.format(" (%.7f s)", n / 1e7))
        if ctx.rtc then
            tree:add(f.ipts_dlt, tvb(off, 8), (n - ctx.rtc) / 10):set_generated()
        end
        return n
    end
    return add_abs_time(tree, tvb, off, ctx.time_fmt)
end

-- Read an intra-packet stamp as a comparable number without adding to tree.
local function peek_ipts(tvb, off, ctx)
    if not ctx.sec_ipts then
        return tvb(off, 6):le_uint64():tonumber()
    elseif ctx.time_fmt == 1 then
        return tvb(off + 4, 4):le_uint() * 1e7 + tvb(off, 4):le_uint() / 100
    elseif ctx.time_fmt == 2 then
        return tvb(off, 8):le_uint64():tonumber() / 100
    else
        return ((tvb(off + 4, 2):le_uint() * 65536 + tvb(off + 6, 2):le_uint()) * 0.01
                + tvb(off, 2):le_uint() * 1e-6) * 1e7
    end
end

--------------------------------------------------------------------------------
-- SECTION 8: Chapter 11 payload decoders
--------------------------------------------------------------------------------
-- Each decoder has the signature
--      decoder(tvb, pinfo, tree, off, len, ctx) -> summary string (Info column)
-- where [off, off+len) is the packet BODY: it starts with the 4-byte CSDW
-- and is exactly "Data length" bytes long (filler and checksum excluded).
-- ctx carries per-packet facts (time format, RTC, channel, ...).

local decoders = {}
local decode_ch11_body        -- defined in Section 9, used by TmNS Appendix 24-A

-- Small helper: show any bytes left over after a structured decode.
local function add_leftover(tree, tvb, o, last)
    if o < last then tree:add(f.raw, tvb(o, last - o)):append_text(" (unparsed)") end
end

------------------------------------------------------------------------------
-- 0x01  Computer Generated Format 1 : Setup record (TMATS, IRIG-106 Ch. 9)
------------------------------------------------------------------------------
--  CSDW  31..10 reserved | 9 FRMT (0 ASCII / 1 XML) | 8 SRCC | 7..0 RCCVER
--  Body  the TMATS text: "CODE:value;" attribute lines, e.g. G\DSI-1:...;
decoders[0x01] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.tm_frmt, tvb(off, 4))
    tree:add_le(f.tm_srcc, tvb(off, 4))
    tree:add_le(f.tm_ver,  tvb(off, 4))
    local toff, tlen = off + 4, len - 4
    if tlen <= 0 then return "TMATS (empty)" end
    -- raw() gives the exact bytes (string() may re-encode invalid UTF-8 and
    -- change lengths, which would break the offset bookkeeping below).
    local text = tvb(toff, tlen):raw()
    local tt = tree:add(f.tm_text, tvb(toff, tlen), "")
    tt:set_text(string.format("TMATS setup record (%d bytes)", tlen))
    -- Walk the text line by line so every attribute is its own tree item
    -- (and can be used as a filter, e.g. ch11.tmats.line contains "R-1\\").
    local maxl, nlines, pos = p_ch11.prefs.tmats_max_lines, 0, 1
    while pos <= #text do
        local e = text:find("\n", pos, true) or #text
        local line = text:sub(pos, e):gsub("[\r\n]+$", "")
        if #line > 0 then
            nlines = nlines + 1
            if nlines > maxl then
                tt:add(tvb(toff + pos - 1, tlen - pos + 1), "... (more lines; raise the TMATS line limit pref)")
                break
            end
            tt:add(f.tm_line, tvb(toff + pos - 1, e - pos + 1), (line:gsub("[%c\128-\255]", ".")))
        end
        pos = e + 1
    end
    -- Pull the program name (G\PN) into the Info column if present.
    local pn = text:match("G\\PN:([^;]*);")
    return pn and ("TMATS program " .. pn) or "TMATS setup record"
end

------------------------------------------------------------------------------
-- 0x09  PCM Format 1  (IRIG-106 Chapter 4 / 7 / 8 PCM streams)
------------------------------------------------------------------------------
--  CSDW (32-bit LE):
--    31     reserved
--    30     IPH   1 = every minor frame is preceded by an intra-packet header
--    29     MA    first word of packet is the start of a major frame
--    28     MI    first word of packet is the start of a minor frame
--    27..26 MINF  minor frame lock status   (11 lock, 10 check)
--    25..24 MAJF  major frame lock status   (11 lock, 10 check, 00 not locked)
--    23..22 reserved
--    21     alignment   0 = 16-bit, 1 = 32-bit
--    20     throughput mode (raw bit stream, no IPH, no frame sync)
--    19     packed mode     (frames bit-packed, IPH per frame)
--    18     unpacked mode   (each PCM word right-justified in 16 bits)
--    17..0  sync offset (word offset into the major frame)
--
--  Intra-packet header per minor frame (packed / unpacked modes):
--     8 bytes  time stamp
--     2 bytes  IPDH: 15..14 minor frame status, 13..12 major frame status
--     (+2 bytes zero fill when in 32-bit alignment -> IPH is 12 bytes)
--  then the minor frame (including its sync pattern), filled to the
--  alignment boundary.
--
--  The minor frame size is NOT in the packet (it is in TMATS). We either use
--  the preference, or infer it: try N = many..2 frames per packet and accept
--  the largest N for which every candidate IPH looks valid (reserved IPDH bits
--  zero, RTC upper bytes zero, time stamps non-decreasing and near the
--  packet RTC). N = 1 (one frame) is the fallback.

local function pcm_infer_frame_step(tvb, doff, dlen, iph_len, align, ctx)
    local min_step = iph_len + align
    local max_n = math.floor(dlen / min_step)
    if max_n > 4096 then max_n = 4096 end
    for n = max_n, 2, -1 do
        if dlen % n == 0 then
            local step = dlen / n
            if (step - iph_len) % align == 0 then
                local ok, prev = true, nil
                for k = 0, n - 1 do
                    local o = doff + k * step
                    -- reserved IPDH bits 11..0 must be zero
                    if bits(tvb(o + 8, 2):le_uint(), 0, 12) ~= 0 then ok = false break end
                    if iph_len == 12 and tvb(o + 10, 2):le_uint() ~= 0 then ok = false break end
                    if not ctx.sec_ipts then
                        -- RTC stamps: top 2 bytes zero and within +/-10 s of header RTC
                        if tvb(o + 6, 2):le_uint() ~= 0 then ok = false break end
                    end
                    local t = peek_ipts(tvb, o, ctx)
                    if not ctx.sec_ipts and ctx.rtc and math.abs(t - ctx.rtc) > 1e8 then ok = false break end
                    if prev and t < prev then ok = false break end
                    prev = t
                end
                if ok then return step end
            end
        end
    end
    return dlen          -- single frame
end

decoders[0x09] = function(tvb, pinfo, tree, off, len, ctx)
    local csdw = tvb(off, 4):le_uint()
    for _, fld in ipairs({ f.pcm_iph, f.pcm_ma, f.pcm_mi, f.pcm_minf, f.pcm_majf,
                           f.pcm_align, f.pcm_thru, f.pcm_pack, f.pcm_unpk, f.pcm_sync }) do
        tree:add_le(fld, tvb(off, 4))
    end
    local has_iph  = bits(csdw, 30, 1) == 1
    local minf     = bits(csdw, 26, 2)
    local align32  = bits(csdw, 21, 1) == 1
    local thru     = bits(csdw, 20, 1) == 1
    local packed   = bits(csdw, 19, 1) == 1
    local unpacked = bits(csdw, 18, 1) == 1
    local mode = thru and "Throughput" or (packed and "Packed") or (unpacked and "Unpacked") or "Mode?"
    if has_iph and minf ~= 3 then
        tree:add_proto_expert_info(ex.pcm_lock, "PCM minor frame status: " .. vname(PCM_MINOR_STATUS, minf))
    end

    local doff, dlen = off + 4, len - 4
    if dlen <= 0 then return "PCM " .. mode .. " (no data)" end

    -- Throughput mode: just a raw bit stream, no frame structure in the packet.
    if not has_iph then
        tree:add(f.pcm_data, tvb(doff, dlen)):append_text(" (throughput bit stream)")
        return string.format("PCM %s, %d bytes", mode, dlen)
    end

    local iph_len = align32 and 12 or 10
    local align   = align32 and 4 or 2
    local step, how
    local pref = p_ch11.prefs.pcm_frame_bytes
    if pref > 0 then
        step = iph_len + pad_to(pref, align)
        how = "from preference"
    else
        step = pcm_infer_frame_step(tvb, doff, dlen, iph_len, align, ctx)
        how = "inferred"
    end
    tree:add(f.pcm_fsize, tvb(off, 4), step - iph_len):append_text(" (" .. how .. ", incl. fill)"):set_generated()

    local o, last, k = doff, doff + dlen, 0
    while o + iph_len <= last do
        local flen = math.min(step, last - o)
        local ft_ = tree:add(f.pcm_frame, tvb(o, flen))
        ft_:set_text(string.format("Minor frame %d", k))
        ft_:add(f.pcm_fidx, tvb(o, flen), k):set_generated()
        -- Intra-packet header
        local ih = ft_:add(tvb(o, iph_len), "Intra-packet header")
        add_ipts(ih, tvb, o, ctx)
        local ipdh = tvb(o + 8, 2):le_uint()
        local dt = ih:add_le(f.pcm_ipdh, tvb(o + 8, 2))
        dt:add_le(f.pcm_ipdh_min, tvb(o + 8, 2))
        dt:add_le(f.pcm_ipdh_maj, tvb(o + 8, 2))
        if iph_len == 12 then ih:add_le(f.pcm_ipdh_pad, tvb(o + 10, 2)) end
        ft_:append_text(string.format(" [%s / %s]",
            vname(PCM_MINOR_STATUS, bits(ipdh, 14, 2)), vname(PCM_MAJOR_STATUS, bits(ipdh, 12, 2))))
        -- Frame data
        local fdo, fdl = o + iph_len, flen - iph_len
        if fdl > 0 then
            local dt2 = ft_:add(f.pcm_data, tvb(fdo, fdl))
            -- In unpacked mode each PCM word sits in its own 16-bit LE word,
            -- so listing words is meaningful. (Packed data is a bit stream.)
            if unpacked and p_ch11.prefs.pcm_show_words then
                local nw = math.floor(fdl / 2)
                local maxw = p_ch11.prefs.pcm_max_words
                for w = 0, math.min(nw, maxw) - 1 do
                    dt2:add_le(f.pcm_word, tvb(fdo + 2 * w, 2)):prepend_text(string.format("[%d] ", w + 1))
                end
                if nw > maxw then dt2:add(tvb(fdo, fdl), string.format("... %d more words", nw - maxw)) end
            end
        end
        o, k = o + step, k + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("PCM %s, %d minor frame(s), %s", mode, k, vname(PCM_MINOR_STATUS, minf))
end

------------------------------------------------------------------------------
-- 0x11  Time Format 1  (IRIG / GPS / RTC time sample, BCD encoded)
------------------------------------------------------------------------------
--  CSDW  15..12 ITS | 9 date format | 8 leap year | 7..4 FMT | 3..0 SRC
--  Day-of-year format (3 x 16-bit LE words):
--    w0: 14..12 tens of sec | 11..8 sec | 7..4 hundreds of ms | 3..0 tens of ms
--    w1: 13..12 tens of hrs | 11..8 hrs | 6..4 tens of min | 3..0 min
--    w2:  9..8 hundreds of days | 7..4 tens of days | 3..0 days
--  Month/year format (4 words): w0, w1 as above, then
--    w2: 12 tens of month | 11..8 month | 7..4 tens of day | 3..0 day
--    w3: 13..12 thousands of yr | 11..8 hundreds | 7..4 tens | 3..0 units
decoders[0x11] = function(tvb, pinfo, tree, off, len, ctx)
    local csdw = tvb(off, 4):le_uint()
    for _, fld in ipairs({ f.tf_its, f.tf_date, f.tf_leap, f.tf_fmt, f.tf_src }) do
        tree:add_le(fld, tvb(off, 4))
    end
    local dmy = bits(csdw, 9, 1) == 1
    local need = dmy and 8 or 6
    if len - 4 < need then return "Time F1 (short)" end
    local w0 = tvb(off + 4, 2):le_uint()
    local w1 = tvb(off + 6, 2):le_uint()
    local w2 = tvb(off + 8, 2):le_uint()
    local ms   = bits(w0, 4, 4) * 100 + bits(w0, 0, 4) * 10
    local sec  = bits(w0, 12, 3) * 10 + bits(w0, 8, 4)
    local min  = bits(w1, 4, 3) * 10 + bits(w1, 0, 4)
    local hr   = bits(w1, 12, 2) * 10 + bits(w1, 8, 4)
    local s
    if not dmy then
        local day = bits(w2, 8, 2) * 100 + bits(w2, 4, 4) * 10 + bits(w2, 0, 4)
        s = string.format("Day %03d %02d:%02d:%02d.%03d", day, hr, min, sec, ms)
    else
        local w3 = tvb(off + 10, 2):le_uint()
        local day = bits(w2, 4, 4) * 10 + bits(w2, 0, 4)
        local mon = bits(w2, 12, 1) * 10 + bits(w2, 8, 4)
        local yr  = bits(w3, 12, 2) * 1000 + bits(w3, 8, 4) * 100 + bits(w3, 4, 4) * 10 + bits(w3, 0, 4)
        s = string.format("%04d-%02d-%02d %02d:%02d:%02d.%03d", yr, mon, day, hr, min, sec, ms)
    end
    tree:add(f.tf_value, tvb(off + 4, need), s)
    if off + 4 + need < off + len then          -- reserved word(s) / fill
        tree:add(f.item_fill, tvb(off + 4 + need, len - 4 - need))
    end
    return string.format("Time %s (%s, %s)", s, vname(TIME_FMT, bits(csdw, 4, 4)), vname(TIME_SRC, bits(csdw, 0, 4)))
end

------------------------------------------------------------------------------
-- 0x19  MIL-STD-1553 Format 1
------------------------------------------------------------------------------
--  CSDW  31..30 TTB | 29..24 reserved | 23..0 message count
--  Per message:
--     8 bytes  IPTS
--     2 bytes  Block Status Word
--                13 bus (A/B) | 12 message error | 11 RT-RT | 10 format err
--                 9 response timeout | 5 word count err | 4 sync err | 3 invalid word
--     2 bytes  Gap times   15..8 GAP2 | 7..0 GAP1   (0.1 us units)
--     2 bytes  Length (bytes of 1553 words that follow)
--     N bytes  the 1553 words in bus order (command, data, status ...)
--
--  The word sequence depends on the transfer type, so we label words:
--     BC->RT   : CMD, DATA x n, STATUS
--     RT->BC   : CMD, STATUS, DATA x n
--     RT->RT   : RX CMD, TX CMD, TX STATUS, DATA x n, RX STATUS
--     Mode code: CMD, STATUS (+ one data word for codes >= 16)
local function add_cmd_word(tree, tvb, o, label)
    local t = tree:add_le(f.m_cmd, tvb(o, 2))
    if label ~= "" then t:prepend_text(label .. " ") end
    t:add_le(f.m_cmd_rt, tvb(o, 2)); t:add_le(f.m_cmd_tr, tvb(o, 2))
    t:add_le(f.m_cmd_sa, tvb(o, 2)); t:add_le(f.m_cmd_wc, tvb(o, 2))
end
local function add_status_word(tree, tvb, o, label)
    local t = tree:add_le(f.m_stat, tvb(o, 2))
    if label ~= "" then t:prepend_text(label .. " ") end
    for _, fld in ipairs({ f.m_st_rt, f.m_st_me, f.m_st_ins, f.m_st_sr, f.m_st_bcr,
                           f.m_st_busy, f.m_st_ssf, f.m_st_dba, f.m_st_tf }) do
        t:add_le(fld, tvb(o, 2))
    end
end

decoders[0x19] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.m_ttb, tvb(off, 4))
    tree:add_le(f.m_count, tvb(off, 4))
    local nmsg = bits(tvb(off, 4):le_uint(), 0, 24)
    local o, last, done, errs = off + 4, off + len, 0, 0
    while done < nmsg and o + 14 <= last do
        local bsw  = tvb(o + 8, 2):le_uint()
        local mlen = tvb(o + 12, 2):le_uint()
        local total = 14 + mlen
        local avail = math.min(total, last - o)
        local mt = tree:add(f.m_msg, tvb(o, avail))
        add_ipts(mt, tvb, o, ctx)
        local bt = mt:add_le(f.m_bsw, tvb(o + 8, 2))
        for _, fld in ipairs({ f.m_bsw_bid, f.m_bsw_me, f.m_bsw_rr, f.m_bsw_fe, f.m_bsw_tm,
                               f.m_bsw_le, f.m_bsw_se, f.m_bsw_we }) do
            bt:add_le(fld, tvb(o + 8, 2))
        end
        local gt = mt:add_le(f.m_gap, tvb(o + 10, 2))
        gt:add_le(f.m_gap1, tvb(o + 10, 2)); gt:add_le(f.m_gap2, tvb(o + 10, 2))
        mt:add_le(f.m_len, tvb(o + 12, 2))

        -- Build the expected word labels for this transfer type.
        local wo, wend = o + 14, o + avail
        local labels = {}
        local desc = "?"
        if wend - wo >= 2 then
            local cmd  = tvb(wo, 2):le_uint()
            local rt, tr = bits(cmd, 11, 5), bits(cmd, 10, 1)
            local sa, wc = bits(cmd, 5, 5), bits(cmd, 0, 5)
            local rtrt = bits(bsw, 11, 1) == 1
            local n = (wc == 0) and 32 or wc
            local function push(lbl, cnt) for _ = 1, (cnt or 1) do labels[#labels + 1] = lbl end end
            if rtrt then
                local cmd2 = (wend - wo >= 4) and tvb(wo + 2, 2):le_uint() or 0
                push("RXCMD"); push("TXCMD"); push("TXSTAT"); push("DATA", n); push("RXSTAT")
                desc = string.format("RT%d->RT%d SA%d WC%d", bits(cmd2, 11, 5), rt, sa, n)
            elseif sa == 0 or sa == 31 then
                push("CMD")
                if wc >= 16 and tr == 0 then push("DATA") end
                push("STAT")
                if wc >= 16 and tr == 1 then push("DATA") end
                desc = string.format("RT%d mode code %d", rt, wc)
            elseif tr == 1 then
                push("CMD"); push("STAT"); push("DATA", n)
                desc = string.format("RT%d T SA%d WC%d", rt, sa, n)
            else
                push("CMD"); push("DATA", n); push("STAT")
                desc = string.format("RT%d R SA%d WC%d", rt, sa, n)
            end
        end
        local i, dnum = 1, 0
        while wo + 2 <= wend do
            local lbl = labels[i]
            if lbl == "CMD" or lbl == "RXCMD" or lbl == "TXCMD" then
                add_cmd_word(mt, tvb, wo, lbl == "CMD" and "" or (lbl == "RXCMD" and "Receive" or "Transmit"))
            elseif lbl == "STAT" or lbl == "TXSTAT" or lbl == "RXSTAT" then
                add_status_word(mt, tvb, wo, lbl == "STAT" and "" or (lbl == "TXSTAT" and "Transmit" or "Receive"))
            elseif lbl == "DATA" then
                dnum = dnum + 1
                mt:add_le(f.m_data, tvb(wo, 2)):prepend_text(string.format("[%d] ", dnum))
            else
                mt:add_le(f.m_extra, tvb(wo, 2))
            end
            wo, i = wo + 2, i + 1
        end
        local bus = bits(bsw, 13, 1) == 1 and "B" or "A"
        mt:set_text(string.format("1553 message %d: %s, bus %s%s", done, desc, bus,
            (bits(bsw, 12, 1) == 1) and " [ERROR]" or ""))
        if bits(bsw, 12, 1) == 1 or bits(bsw, 9, 1) == 1 then
            errs = errs + 1
            mt:add_proto_expert_info(ex.m1553_err)
        end
        o = o + total
        done = done + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("1553 %d msg(s)%s", done, errs > 0 and (", " .. errs .. " error(s)") or "")
end

------------------------------------------------------------------------------
-- 0x21  Analog Format 1  (CSDW decoded; samples shown raw)
------------------------------------------------------------------------------
decoders[0x21] = function(tvb, pinfo, tree, off, len, ctx)
    for _, fld in ipairs({ f.an_same, f.an_factor, f.an_tot, f.an_sub, f.an_len, f.an_mode }) do
        tree:add_le(fld, tvb(off, 4))
    end
    -- With SAME=0 there is one CSDW per subchannel; we don't try to split them.
    add_leftover(tree, tvb, off + 4, off + len)
    local c = tvb(off, 4):le_uint()
    return string.format("Analog %d ch, %d-bit", bits(c, 16, 8), bits(c, 2, 6))
end

------------------------------------------------------------------------------
-- 0x29  Discrete Format 1
------------------------------------------------------------------------------
--  CSDW  7..3 bits per event | 1 alignment | 0 record mode
--  Body  repeated { 8-byte time stamp, 32-bit discrete state }
decoders[0x29] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.d_len, tvb(off, 4)); tree:add_le(f.d_align, tvb(off, 4)); tree:add_le(f.d_rec, tvb(off, 4))
    local o, last, n = off + 4, off + len, 0
    while o + 12 <= last do
        local et = tree:add(tvb(o, 12), string.format("Event %d", n))
        add_ipts(et, tvb, o, ctx)
        et:add_le(f.d_state, tvb(o + 8, 4))
        et:append_text(string.format(": state 0x%08X", tvb(o + 8, 4):le_uint()))
        o, n = o + 12, n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("Discrete %d event(s)", n)
end

------------------------------------------------------------------------------
-- 0x30  Message Format 0  (generic serial messages)
------------------------------------------------------------------------------
--  CSDW  17..16 type (complete / first / middle / last segment) | 15..0 counter
--  Per message: 8-byte IPTS, ID word (31 DE | 30 FE | 29..16 subchannel |
--               15..0 length), data, fill to 16-bit boundary
decoders[0x30] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.g_type, tvb(off, 4)); tree:add_le(f.g_count, tvb(off, 4))
    local o, last, n = off + 4, off + len, 0
    while o + 12 <= last do
        local id = tvb(o + 8, 4):le_uint()
        local ml = bits(id, 0, 16)
        local total = math.min(12 + pad_to(ml, 2), last - o)
        local mt = tree:add(tvb(o, total), string.format("Message %d: subchannel %d, %d bytes", n, bits(id, 16, 14), ml))
        add_ipts(mt, tvb, o, ctx)
        local it = mt:add_le(f.g_id, tvb(o + 8, 4))
        for _, fld in ipairs({ f.g_de, f.g_fe, f.g_sub, f.g_len }) do it:add_le(fld, tvb(o + 8, 4)) end
        if bits(id, 30, 2) ~= 0 then mt:add_proto_expert_info(ex.bus_err) end
        local dl = math.min(ml, total - 12)
        if dl > 0 then mt:add(f.g_data, tvb(o + 12, dl)) end
        o, n = o + 12 + pad_to(ml, 2), n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("Message %d msg(s)", n)
end

------------------------------------------------------------------------------
-- 0x38  ARINC-429 Format 0
------------------------------------------------------------------------------
--  CSDW  15..0 number of ARINC words
--  Per word: IPDH (31..24 bus | 23 FE | 22 PE | 21 speed | 19..0 gap, 0.1 us)
--            then the 32-bit ARINC word:
--            31 parity | 30..29 SSM | 28..10 data | 9..8 SDI | 7..0 label
--  The label is conventionally written in octal with its bit order reversed
--  (ARINC transmits the label MSB first), so we show that form.
local function a429_label(w)
    local b, r = bits(w, 0, 8), 0
    for i = 0, 7 do r = r * 2 + bits(b, i, 1) end
    return string.format("%03o", r)
end
decoders[0x38] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.a_count, tvb(off, 4))
    local o, last, n = off + 4, off + len, 0
    while o + 8 <= last do
        local ipdh = tvb(o, 4):le_uint()
        local w    = tvb(o + 4, 4):le_uint()
        local lbl  = a429_label(w)
        local wt = tree:add(tvb(o, 8), string.format("Word %d: bus %d, label %s, 0x%08X", n, bits(ipdh, 24, 8), lbl, w))
        local ht = wt:add_le(f.a_ipdh, tvb(o, 4))
        for _, fld in ipairs({ f.a_bus, f.a_fe, f.a_pe, f.a_bs, f.a_gap }) do ht:add_le(fld, tvb(o, 4)) end
        local dt = wt:add_le(f.a_word, tvb(o + 4, 4))
        dt:add(f.a_label, tvb(o + 4, 1), lbl)
        for _, fld in ipairs({ f.a_sdi, f.a_data, f.a_ssm, f.a_par }) do dt:add_le(fld, tvb(o + 4, 4)) end
        if bits(ipdh, 22, 2) ~= 0 then wt:add_proto_expert_info(ex.bus_err) end
        o, n = o + 8, n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("ARINC-429 %d word(s)", n)
end

------------------------------------------------------------------------------
-- 0x40 / 0x41 / 0x42  Video (MPEG-2 transport stream)
------------------------------------------------------------------------------
--  The body after the CSDW is a sequence of 188-byte TS packets, optionally
--  each preceded by an 8-byte intra-packet time stamp. We detect which by
--  checking for the 0x47 TS sync byte and hand each TS packet to "mp2t".
local video_decoder = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.csdw, tvb(off, 4)):append_text(" (video CSDW, not decoded bit-by-bit)")
    local o, last = off + 4, off + len
    local stride, ts_off
    if (last - o) >= 188 and tvb(o, 1):uint() == 0x47 then stride, ts_off = 188, 0
    elseif (last - o) >= 196 and tvb(o + 8, 1):uint() == 0x47 then stride, ts_off = 196, 8
    else add_leftover(tree, tvb, o, last) return "Video (unrecognised body)" end
    local mp2t = Dissector.get("mp2t")
    local n = 0
    while o + stride <= last do
        if ts_off == 8 then add_ipts(tree, tvb, o, ctx) end
        if p_ch11.prefs.video_subdissect and mp2t then
            call_embedded(mp2t, tvb(o + ts_off, 188):tvb(), pinfo, tree)
        else
            tree:add(f.raw, tvb(o + ts_off, 188)):append_text(" (TS packet)")
        end
        o, n = o + stride, n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("Video %d TS packet(s)", n)
end
decoders[0x40] = video_decoder
decoders[0x41] = video_decoder
decoders[0x42] = video_decoder

------------------------------------------------------------------------------
-- 0x50  UART Format 0
------------------------------------------------------------------------------
--  CSDW  31 IPH (time stamps present)
--  Per item: [8-byte IPTS if IPH] + UART ID word
--            (31 parity err | 29..16 subchannel | 15..0 length) + data + fill
decoders[0x50] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.u_iph, tvb(off, 4))
    local iph = bits(tvb(off, 4):le_uint(), 31, 1) == 1
    local hl = iph and 12 or 4
    local o, last, n = off + 4, off + len, 0
    while o + hl <= last do
        local ido = o + (iph and 8 or 0)
        local id = tvb(ido, 4):le_uint()
        local dl = bits(id, 0, 16)
        local total = math.min(hl + pad_to(dl, 2), last - o)
        local ut = tree:add(tvb(o, total), string.format("UART item %d: subchannel %d, %d bytes", n, bits(id, 16, 14), dl))
        if iph then add_ipts(ut, tvb, o, ctx) end
        local it = ut:add_le(f.u_id, tvb(ido, 4))
        it:add_le(f.u_pe, tvb(ido, 4)); it:add_le(f.u_sub, tvb(ido, 4)); it:add_le(f.u_len, tvb(ido, 4))
        local avail = math.min(dl, total - hl)
        if avail > 0 then
            ut:add(f.raw, tvb(o + hl, avail))
            ut:add(f.u_text, tvb(o + hl, avail), (tvb(o + hl, avail):raw():gsub("[%c\128-\255]", ".")))
        end
        o, n = o + hl + pad_to(dl, 2), n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("UART %d item(s)", n)
end

------------------------------------------------------------------------------
-- 0x68  Ethernet Format 0  (IEEE 802.3 MAC frames)
------------------------------------------------------------------------------
--  CSDW  31..28 format | 27..25 TTB | 15..0 number of frames
--  Per frame: 8-byte IPTS, Frame ID word
--     31 FCS error | 30 frame error | 29..28 content | 27..24 speed
--     23..16 network ID | 15 data CRC error | 14 length error | 13..0 length
--  then the frame bytes, plus one fill byte if the length is odd.
decoders[0x68] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.e_fmt, tvb(off, 4)); tree:add_le(f.e_ttb, tvb(off, 4)); tree:add_le(f.e_count, tvb(off, 4))
    local nf = bits(tvb(off, 4):le_uint(), 0, 16)
    local eth = Dissector.get("eth_withfcs")
    local o, last, n = off + 4, off + len, 0
    while n < nf and o + 12 <= last do
        local fid = tvb(o + 8, 4):le_uint()
        local fl = bits(fid, 0, 14)
        local content = bits(fid, 28, 2)
        local total = math.min(12 + pad_to(fl, 2), last - o)
        local et = tree:add(f.e_frame, tvb(o, total))
        et:set_text(string.format("Ethernet frame %d: net %d, %d bytes, %s", n, bits(fid, 16, 8), fl, vname(ETH_CONTENT, content)))
        add_ipts(et, tvb, o, ctx)
        local it = et:add_le(f.e_fid, tvb(o + 8, 4))
        for _, fld in ipairs({ f.e_fce, f.e_fe, f.e_content, f.e_speed, f.e_netid, f.e_dce, f.e_le, f.e_len }) do
            it:add_le(fld, tvb(o + 8, 4))
        end
        if bits(fid, 30, 2) ~= 0 or bits(fid, 14, 2) ~= 0 then et:add_proto_expert_info(ex.bus_err) end
        local avail = math.min(fl, total - 12)
        if avail > 0 then
            if content == 0 and p_ch11.prefs.eth_subdissect and eth then
                -- Hand the MAC frame to Wireshark's own Ethernet dissector; it
                -- will in turn decode IP/UDP/... underneath. The inner
                -- dissectors rewrite the summary columns, so save/restore them
                -- to keep the packet list showing the OUTER Chapter 10 packet.
                -- (Address columns are filled from pinfo.src/dst at the end
                -- of dissection, so we restore the address objects.)
                local a = { pinfo.src, pinfo.dst, pinfo.net_src, pinfo.net_dst, pinfo.dl_src, pinfo.dl_dst }
                call_embedded(eth, tvb(o + 12, avail):tvb(), pinfo, et)
                pinfo.src, pinfo.dst, pinfo.net_src, pinfo.net_dst, pinfo.dl_src, pinfo.dl_dst =
                    a[1], a[2], a[3], a[4], a[5], a[6]
            else
                et:add(f.e_data, tvb(o + 12, avail))
            end
        end
        o, n = o + 12 + pad_to(fl, 2), n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("Ethernet %d frame(s)", n)
end

------------------------------------------------------------------------------
-- 0x69  Ethernet Format 1  (ARINC-664 / AFDX, UDP payloads)
------------------------------------------------------------------------------
--  CSDW  31..16 IPH length (28) | 15..0 number of messages
--  IPH (28 bytes): 8-byte IPTS + five 32-bit words
--     w1  31..16 msg length | 15..8 error | 7..0 flags
--     w2  15..0 virtual link
--     w3  source IP     w4  destination IP
--     w5  31..16 source UDP port | 15..0 destination UDP port
decoders[0x69] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.e1_iphlen, tvb(off, 4)); tree:add_le(f.e1_count, tvb(off, 4))
    local csdw = tvb(off, 4):le_uint()
    local iphl = bits(csdw, 16, 16); if iphl < 28 then iphl = 28 end
    local nm = bits(csdw, 0, 16)
    local o, last, n = off + 4, off + len, 0
    while n < nm and o + iphl <= last do
        local ml = bits(tvb(o + 8, 4):le_uint(), 16, 16)
        local total = math.min(iphl + pad_to(ml, 2), last - o)
        local mt = tree:add(tvb(o, total), string.format("ARINC-664 message %d: VL %d, %d bytes", n,
            bits(tvb(o + 12, 4):le_uint(), 0, 16), ml))
        add_ipts(mt, tvb, o, ctx)
        mt:add_le(f.e1_mlen, tvb(o + 8, 4)); mt:add_le(f.e1_err, tvb(o + 8, 4)); mt:add_le(f.e1_flags, tvb(o + 8, 4))
        mt:add_le(f.e1_vl, tvb(o + 12, 4))
        mt:add_le(f.e1_srcip, tvb(o + 16, 4)); mt:add_le(f.e1_dstip, tvb(o + 20, 4))
        mt:add_le(f.e1_sport, tvb(o + 24, 4)); mt:add_le(f.e1_dport, tvb(o + 24, 4))
        local avail = math.min(ml, total - iphl)
        if avail > 0 then mt:add(f.raw, tvb(o + iphl, avail)) end
        o, n = o + iphl + pad_to(ml, 2), n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("ARINC-664 %d msg(s)", n)
end

------------------------------------------------------------------------------
-- 0x78  CAN bus Format 0
------------------------------------------------------------------------------
--  CSDW  15..0 number of messages
--  Per message: 8-byte IPTS, IPMH (31 DE | 30 FE | 23..16 subchannel |
--               3..0 length = 4..12), ID word (31 IDE | 30 RTR | 28..0 ID),
--               0..8 data bytes, fill to 16-bit boundary
decoders[0x78] = function(tvb, pinfo, tree, off, len, ctx)
    tree:add_le(f.c_count, tvb(off, 4))
    local nm = bits(tvb(off, 4):le_uint(), 0, 16)
    local o, last, n = off + 4, off + len, 0
    while n < nm and o + 16 <= last do
        local ipmh = tvb(o + 8, 4):le_uint()
        local ml = bits(ipmh, 0, 4)                    -- ID word + data
        if ml < 4 then ml = 4 end
        local total = math.min(12 + pad_to(ml, 2), last - o)
        local idw = tvb(o + 12, 4):le_uint()
        local ext = bits(idw, 31, 1) == 1
        local id = ext and bits(idw, 0, 29) or bits(idw, 0, 11)
        local mt = tree:add(tvb(o, total), string.format("CAN message %d: ID 0x%X%s, %d data bytes", n, id,
            ext and " (ext)" or "", ml - 4))
        add_ipts(mt, tvb, o, ctx)
        local ht = mt:add_le(f.c_ipmh, tvb(o + 8, 4))
        for _, fld in ipairs({ f.c_de, f.c_fe, f.c_sub, f.c_len }) do ht:add_le(fld, tvb(o + 8, 4)) end
        local it = mt:add_le(f.c_idw, tvb(o + 12, 4))
        for _, fld in ipairs({ f.c_ide, f.c_rtr, f.c_id }) do it:add_le(fld, tvb(o + 12, 4)) end
        local dl = math.min(ml - 4, total - 16)
        if dl > 0 then mt:add(f.c_data, tvb(o + 16, dl)) end
        if bits(ipmh, 30, 2) ~= 0 then mt:add_proto_expert_info(ex.bus_err) end
        o, n = o + 12 + pad_to(ml, 2), n + 1
    end
    add_leftover(tree, tvb, o, last)
    return string.format("CAN %d msg(s)", n)
end

--------------------------------------------------------------------------------
-- SECTION 9: The Chapter 11 packet dissector
--------------------------------------------------------------------------------
--
--   Byte  Field                     Notes (all little-endian)
--   ----  ------------------------  ------------------------------------------
--    0    Sync pattern  (2)         always 0xEB25 (bytes 25 EB on the wire)
--    2    Channel ID    (2)         0 = recorder-generated (TMATS, events...)
--    4    Packet length (4)         whole packet incl. filler and checksum,
--                                   always a multiple of 4
--    8    Data length   (4)         CSDW + payload (excl. filler/checksum)
--   12    Data type version (1)     which 106 edition (0x0A = 106-22)
--   13    Sequence number (1)       per channel, wraps 255 -> 0
--   14    Packet flags (1)          see SEC_TIME_FORMATS etc.
--   15    Data type (1)             see DATA_TYPES
--   16    RTC (6)                   48-bit, 10 MHz relative time counter
--   22    Header checksum (2)       16-bit sum of the 11 preceding words
--   ---- optional secondary header (flags bit 7) ----
--   24    Time (8)                  format per flags bits 3-2
--   32    Reserved (2)
--   34    Secondary checksum (2)    16-bit sum of the 5 preceding words
--   ---- body ----
--   24/36 CSDW (4) + payload        "Data length" bytes in total
--         Filler (0..n)             pads packet to a 4-byte multiple
--         Data checksum (0/1/2/4)   per flags bits 1-0, covers the body+filler
--
-- dissect_ch11_packet() decodes ONE packet starting at `offset` and returns
-- the number of bytes it consumed (0 if there is no valid sync at offset).

-- Decode a Chapter 11 packet BODY (CSDW + payload) of data type `dtype`.
-- Shared by the full-packet dissector and by TmNS Appendix 24-A packages,
-- whose PackagePayload is exactly such a body. Returns an Info summary.
decode_ch11_body = function(tvb, pinfo, tree, body_off, body_len, dtype, ctx)
    local summary = DATA_TYPES_SHORT[dtype] or string.format("Type 0x%02X", dtype)
    local bt = tree:add(f.body, tvb(body_off, body_len))
    bt:set_text(string.format("Packet body: %s (%d bytes)", vname(DATA_TYPES, dtype), body_len))
    bt:add_le(f.csdw, tvb(body_off, 4))
    local dec = decoders[dtype]
    if dec then
        -- pcall: a malformed body must never kill the whole dissection.
        local ok, res = pcall(dec, tvb, pinfo, bt, body_off, body_len, ctx)
        if ok then
            summary = res or summary
        else
            bt:add_expert_info(PI_MALFORMED, PI_ERROR, "Payload decode error: " .. tostring(res))
        end
    elseif body_len > 4 then
        bt:add(f.raw, tvb(body_off + 4, body_len - 4))
    end
    return summary
end

local function dissect_ch11_packet(tvb, pinfo, tree, offset)
    local avail = tvb:len() - offset
    if avail < 4 or tvb(offset, 2):le_uint() ~= 0xEB25 then return 0, nil end
    if avail < 24 then
        local t = tree:add(p_ch11, tvb(offset, avail))
        t:append_text(" (header truncated)")
        t:add_proto_expert_info(ex.truncated)
        return avail, "partial header"
    end

    local chan     = tvb(offset + 2, 2):le_uint()
    local pkt_len  = tvb(offset + 4, 4):le_uint()
    local data_len = tvb(offset + 8, 4):le_uint()
    local flags    = tvb(offset + 14, 1):uint()
    local dtype    = tvb(offset + 15, 1):uint()
    local seqn     = tvb(offset + 13, 1):uint()
    local rtc64    = tvb(offset + 16, 6):le_uint64()

    local present  = math.min(pkt_len, avail)
    if present < 24 then present = 24 end         -- bogus length: still show header
    local pt = tree:add(p_ch11, tvb(offset, present))
    pt:append_text(string.format(", Ch %d, %s, Seq %d, Len %d",
        chan, vname(DATA_TYPES, dtype), seqn, pkt_len))

    ------------------------------ primary header -----------------------------
    local ht = pt:add(tvb(offset, 24), "Packet header")
    ht:add_le(f.sync,     tvb(offset, 2))
    ht:add_le(f.chan_id,  tvb(offset + 2, 2))
    ht:add_le(f.pkt_len,  tvb(offset + 4, 4))
    ht:add_le(f.data_len, tvb(offset + 8, 4))
    ht:add   (f.dtv,      tvb(offset + 12, 1))
    ht:add   (f.seq,      tvb(offset + 13, 1))
    local flt = ht:add(f.flags, tvb(offset + 14, 1))
    for _, fld in ipairs({ f.fl_sec, f.fl_ipts, f.fl_rtcerr, f.fl_ovf, f.fl_tfmt, f.fl_cksum }) do
        flt:add(fld, tvb(offset + 14, 1))
    end
    ht:add(f.data_type, tvb(offset + 15, 1))
    ht:add(f.rtc, tvb(offset + 16, 6), rtc64)
    ht:add(f.rtc_sec, tvb(offset + 16, 6), rtc64:tonumber() / 1e7):set_generated()
    local hc = ht:add_le(f.hdr_cksum, tvb(offset + 22, 2))
    local calc = sum16_le(tvb, offset, 22)
    local stored = tvb(offset + 22, 2):le_uint()
    if calc == stored then
        hc:append_text(" [correct]")
    else
        hc:append_text(string.format(" [INCORRECT, should be 0x%04X]", calc))
        ht:add(f.hdr_bad, tvb(offset + 22, 2), true):set_generated()
        hc:add_proto_expert_info(ex.hdr_cksum)
    end
    if bits(flags, 5, 1) == 1 then ht:add_proto_expert_info(ex.rtc_err) end
    if bits(flags, 4, 1) == 1 then ht:add_proto_expert_info(ex.overflow) end

    -- Per-packet context handed to the payload decoders.
    local ctx = {
        chan     = chan,
        dtype    = dtype,
        rtc      = rtc64:tonumber(),
        sec_ipts = bits(flags, 6, 1) == 1,
        time_fmt = bits(flags, 2, 2),
    }

    ------------------------------ secondary header ---------------------------
    local body_off = offset + 24
    if bits(flags, 7, 1) == 1 then
        if present >= 36 then
            local st = pt:add(f.sec_hdr, tvb(offset + 24, 12))
            st:set_text("Secondary header (" .. vname(SEC_TIME_FORMATS, ctx.time_fmt) .. ")")
            add_abs_time(st, tvb, offset + 24, ctx.time_fmt)
            st:add_le(f.sec_rsvd, tvb(offset + 32, 2))
            local sc = st:add_le(f.sec_cksum, tvb(offset + 34, 2))
            local scalc = sum16_le(tvb, offset + 24, 10)
            if scalc == tvb(offset + 34, 2):le_uint() then
                sc:append_text(" [correct]")
            else
                sc:append_text(string.format(" [INCORRECT, should be 0x%04X]", scalc))
                sc:add_proto_expert_info(ex.sec_cksum)
            end
        end
        body_off = offset + 36
    end

    ------------------------------ sanity on lengths --------------------------
    local hdr_total = body_off - offset
    local ck_bytes  = DATA_CKSUM_BYTES[bits(flags, 0, 2)]
    if pkt_len < hdr_total + data_len + ck_bytes or pkt_len % 4 ~= 0 then
        pt:add_proto_expert_info(ex.bad_len,
            string.format("Packet length %d inconsistent with header %d + data %d + checksum %d",
                pkt_len, hdr_total, data_len, ck_bytes))
    end
    if pkt_len > avail then
        pt:add_proto_expert_info(ex.truncated,
            string.format("Only %d of %d bytes present in this frame", avail, pkt_len))
    end

    ------------------------------ body -----------------------------------------
    local summary = DATA_TYPES_SHORT[dtype] or string.format("Type 0x%02X", dtype)
    local body_avail = math.max(0, math.min(data_len, offset + present - body_off))
    if body_avail >= 4 then
        summary = decode_ch11_body(tvb, pinfo, pt, body_off, body_avail, dtype, ctx)
    end

    ------------------------------ filler + data checksum -----------------------
    local pkt_end = offset + present
    local body_end = body_off + body_avail
    local cks_off = offset + pkt_len - ck_bytes
    if pkt_len <= avail then
        if cks_off > body_end then pt:add(f.filler, tvb(body_end, cks_off - body_end)) end
        if ck_bytes > 0 and cks_off >= body_off then
            local stored_d
            if ck_bytes == 1 then stored_d = tvb(cks_off, 1):uint()
            else stored_d = (ck_bytes == 2) and tvb(cks_off, 2):le_uint() or tvb(cks_off, 4):le_uint() end
            local dc = pt:add(f.dcksum, tvb(cks_off, ck_bytes), stored_d)
            if p_ch11.prefs.verify_data_cksum then
                -- Sum of 8/16/32-bit units from the start of the body (CSDW)
                -- up to the checksum, i.e. body + filler.
                local s, mod = 0, 2 ^ (8 * ck_bytes)
                for o = body_off, cks_off - ck_bytes, ck_bytes do
                    local v
                    if ck_bytes == 1 then v = tvb(o, 1):uint()
                    elseif ck_bytes == 2 then v = tvb(o, 2):le_uint()
                    else v = tvb(o, 4):le_uint() end
                    s = (s + v) % mod
                end
                if s == stored_d then dc:append_text(" [correct]")
                else
                    dc:append_text(string.format(" [INCORRECT, calculated 0x%X]", s))
                    pt:add(f.dcksum_bad, tvb(cks_off, ck_bytes), true):set_generated()
                    dc:add_proto_expert_info(ex.data_cksum)
                end
            end
        end
    end

    return present, string.format("Ch%d %s", chan, summary)
end

-- Dissect as many back-to-back Chapter 11 packets as are in tvb[offset..].
-- Returns bytes consumed and a list of Info-column summaries.
local function dissect_ch11_stream(tvb, pinfo, tree, offset)
    local o, infos = offset, {}
    while o + 4 <= tvb:len() do
        local used, info = dissect_ch11_packet(tvb, pinfo, tree, o)
        if used == 0 then break end
        infos[#infos + 1] = info
        o = o + used
    end
    return o - offset, infos
end

-- The public "ch11" dissector: a tvb that holds one or more Chapter 11
-- packets. Other dissectors (or "Decode As") can call it by name.
function p_ch11.dissector(tvb, pinfo, tree)
    if tvb:len() < 4 or tvb(0, 2):le_uint() ~= 0xEB25 then return 0 end
    pinfo.cols.protocol = "CH11"
    local ports = get_ports(pinfo)
    local used, infos = dissect_ch11_stream(tvb, pinfo, tree, 0)
    pinfo.cols.info = ports_text(ports) .. table.concat(infos, " | ")
    if used < tvb:len() then tree:add(f.raw, tvb(used)):append_text(" (trailing)") end
    return tvb:len()
end

--------------------------------------------------------------------------------
-- SECTION 10: Chapter 10 network transport (UDP Formats 1/2/3, TCP)
--------------------------------------------------------------------------------
--
--  Format 1, full packets (4-byte LE header):
--     31..8 UDP message sequence number | 7..4 type (0 full, 1 segmented) | 3..0 format=1
--     followed by one or more complete Chapter 11 packets.
--  Format 1, segmented (12-byte LE header):
--     word1 as above (type = 1)
--     word2 31..24 reserved | 23..16 channel sequence | 15..0 channel ID
--     word3 segment offset (byte offset of this piece in the original packet)
--  Format 2 (legacy, BIG-endian, 12-byte header):
--     word1 31..8 sequence | 7..4 type | 3..0 format=2
--     word2 23..0 packet size in 32-bit words (31..24 = part of segment offset)
--     word3 15..0 channel number (31..16 = rest of segment offset)
--  Format 3 (8-byte LE header):
--     word1 31..16 offset to first packet start | 15..8 reserved |
--           7..4 source-ID length code | 3..0 format=3
--     word2 source ID (0..16 bits) + datagram sequence number (rest)
--     Offset: 0 = no packet starts here, 1 = unknown, 2 = jumbogram w/o start
--     in first 64 KB, >= 8 = byte offset of the first packet start.

local function ch10udp_dissect(tvb, pinfo, tree)
    local len = tvb:len()
    if len < 4 then return 0 end
    pinfo.cols.protocol = "CH10-UDP"
    local b0 = tvb(0, 1):uint()
    local fmt_le = bits(b0, 0, 4)
    local fmt_be = bits(tvb(3, 1):uint(), 0, 4)
    if fmt_le ~= 1 and fmt_le ~= 3 and not (fmt_be == 2 and len >= 12) then return 0 end
    local t = tree:add(p_udp, tvb())
    local ports = get_ports(pinfo)
    add_ports(t, fu, ports)
    local ptext = ports_text(ports)
    local info, payload_off

    if fmt_le == 1 then
        ------------------------------- Format 1 ------------------------------------
        local w = tvb(0, 4):le_uint()
        local mtype, seq = bits(w, 4, 4), bits(w, 8, 24)
        t:add_le(fu.format, tvb(0, 4)); t:add_le(fu.msgtype, tvb(0, 4)); t:add_le(fu.seq, tvb(0, 4))
        if mtype == 1 then
            if len < 12 then return len end
            t:add_le(fu.seg_chan, tvb(4, 2))
            t:add   (fu.seg_cseq, tvb(6, 1))
            t:add   (fu.seg_rsvd, tvb(7, 1))
            t:add_le(fu.seg_off,  tvb(8, 4))
            local soff = tvb(8, 4):le_uint()
            t:append_text(string.format(", Format 1 segmented, Seq %d, Ch %d, offset %d", seq, tvb(4, 2):le_uint(), soff))
            pinfo.cols.info = ptext .. string.format("Ch10 UDP F1 seq=%d segment ch=%d offset=%d", seq, tvb(4, 2):le_uint(), soff)
            if len > 12 then
                if soff == 0 and tvb(12, 2):le_uint() == 0xEB25 then
                    dissect_ch11_packet(tvb, pinfo, tree, 12)   -- first segment: header visible
                else
                    t:add(fu.seg_data, tvb(12))
                end
            end
            return len
        end
        t:append_text(string.format(", Format 1, Seq %d", seq))
        info = string.format("Ch10 UDP F1 seq=%d", seq)
        payload_off = 4

    elseif fmt_le == 3 then
        ------------------------------- Format 3 ------------------------------------
        if len < 8 then return 0 end
        local w = tvb(0, 4):le_uint()
        local code, poff = bits(w, 4, 4), bits(w, 16, 16)
        t:add_le(fu.format, tvb(0, 4)); t:add_le(fu.f3_srclen, tvb(0, 4))
        t:add_le(fu.f3_rsvd, tvb(0, 4)); t:add_le(fu.f3_offset, tvb(0, 4))
        local w2 = tvb(4, 4):le_uint()
        local sbits = UDP_F3_SRCID_BITS[code] or 0
        -- VERIFY: Source ID is taken from the most significant bits of word 2
        -- and the sequence number from the remaining low bits (Fig. 10-8
        -- draws Source ID first, i.e. MSB side).
        local srcid = (sbits > 0) and bits(w2, 32 - sbits, sbits) or 0
        local dseq  = bits(w2, 0, 32 - sbits)
        local w2t = t:add_le(fu.f3_word2, tvb(4, 4))
        if sbits > 0 then w2t:add(fu.f3_srcid, tvb(4, 4), srcid) end
        w2t:add(fu.f3_seq, tvb(4, 4), dseq)
        t:append_text(string.format(", Format 3, Src %d, Seq %d", srcid, dseq))
        info = string.format("Ch10 UDP F3 src=%d seq=%d", srcid, dseq)
        if poff == 0 or poff == 2 then
            if len > 8 then t:add(fu.f3_cont, tvb(8)) end
            pinfo.cols.info = ptext .. info .. " (continuation, no packet start)"
            return len
        elseif poff == 1 then
            payload_off = 8      -- unknown: try right after the header
        else
            if poff > 8 and poff <= len then t:add(fu.f3_cont, tvb(8, poff - 8)) end
            payload_off = poff
        end

    elseif fmt_be == 2 and len >= 12 then
        ------------------------------- Format 2 (big-endian) -----------------------
        local w = tvb(0, 4):uint()
        local wt = t:add(fu.f2_word1, tvb(0, 4))
        wt:add(fu.format, tvb(0, 4)); wt:add(fu.msgtype, tvb(0, 4)); wt:add(fu.seq, tvb(0, 4))
        local w2 = t:add(fu.f2_word2, tvb(4, 4)); w2:add(fu.f2_size, tvb(4, 4))
        local w3 = t:add(fu.f2_word3, tvb(8, 4)); w3:add(fu.f2_chan, tvb(8, 4))
        t:append_text(string.format(", Format 2, Seq %d", bits(w, 8, 24)))
        info = string.format("Ch10 UDP F2 seq=%d", bits(w, 8, 24))
        payload_off = 12
    else
        return 0
    end

    -- Decode the Chapter 11 packet(s) that follow the transfer header.
    local used, infos = 0, {}
    if payload_off < len then
        used, infos = dissect_ch11_stream(tvb, pinfo, tree, payload_off)
        if payload_off + used < len then
            tree:add(fu.trailing, tvb(payload_off + used))
        end
    end
    pinfo.cols.info = ptext .. info .. ": " .. table.concat(infos, " | ")
    return len
end
p_udp.dissector = ch10udp_dissect

-- Heuristic: decide whether an arbitrary UDP datagram is Ch10 streaming.
-- We insist on a valid format code AND a Chapter 11 sync with a correct
-- header checksum where a packet must start, which makes false positives
-- very unlikely.
local function ch11_header_ok(tvb, o)
    if tvb:len() < o + 24 then return false end
    if tvb(o, 2):le_uint() ~= 0xEB25 then return false end
    return sum16_le(tvb, o, 22) == tvb(o + 22, 2):le_uint()
end

local function ch10udp_heuristic(tvb, pinfo, tree)
    if not p_udp.prefs.heuristic or tvb:len() < 28 then return false end
    local w = tvb(0, 4):le_uint()
    local fmt, mtype = bits(w, 0, 4), bits(w, 4, 4)
    local ok = false
    if fmt == 1 and mtype == 0 then ok = ch11_header_ok(tvb, 4)
    elseif fmt == 1 and mtype == 1 then
        ok = tvb(8, 4):le_uint() == 0 and ch11_header_ok(tvb, 12)
    elseif fmt == 3 then
        local poff = bits(w, 16, 16)
        ok = bits(w, 8, 8) == 0 and poff >= 8 and ch11_header_ok(tvb, poff)
    elseif bits(tvb(3, 1):uint(), 0, 4) == 2 then
        ok = ch11_header_ok(tvb, 12)
    end
    if not ok then return false end
    pinfo.conversation = p_udp       -- remember for the rest of this flow
    ch10udp_dissect(tvb, pinfo, tree)
    return true
end

-- TCP streaming: a byte stream of back-to-back Chapter 11 packets.
-- dissect_tcp_pdus() handles reassembly across TCP segments using the
-- packet length field at offset 4.
local function ch11_tcp_pdu_len(tvb, pinfo, offset)
    return tvb(offset + 4, 4):le_uint()
end
local p_tcp = Proto("ch10tcp", "IRIG 106 Chapter 10 TCP Stream")
local ftc = {
    src_port = ProtoField.uint16("ch10tcp.src_port", "Source port", base.DEC),
    dst_port = ProtoField.uint16("ch10tcp.dst_port", "Destination port", base.DEC),
}
p_tcp.fields = ftc

function p_tcp.dissector(tvb, pinfo, tree)
    if tvb:len() >= 2 and tvb(0, 2):le_uint() ~= 0xEB25 then return 0 end
    local ports = get_ports(pinfo)
    start_info(pinfo, ports)
    local function pdu(ptvb, ppinfo, ptree)
        ppinfo.cols.protocol = "CH10-TCP"
        add_ports(ptree:add(p_tcp, ptvb()), ftc, ports)
        local _, info = dissect_ch11_packet(ptvb, ppinfo, ptree, 0)
        if info then ppinfo.cols.info:append(info .. " ") end
        return ptvb:len()
    end
    dissect_tcp_pdus(tvb, tree, 24, ch11_tcp_pdu_len, pdu, true)
    return tvb:len()
end

--------------------------------------------------------------------------------
-- SECTION 11: TmNS TmNSDataMessage (IRIG-106 Chapter 24)
--------------------------------------------------------------------------------
--
--  TmNSMessageHeader (BIG-endian), 24 bytes + 4*OptionWordCount:
--
--   0                   1                   2                   3
--   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
--  +-------+-------+-------+-------+-------------------------------+
--  |MsgVer |OptWCnt| Rsvd  |MsgType|         MessageFlags          |
--  +-------+-------+-------+-------+-------------------------------+
--  |                     MessageDefinitionID                       |
--  +---------------------------------------------------------------+
--  |                MessageDefinitionSequenceNumber                |
--  +---------------------------------------------------------------+
--  |                MessageLength (bytes, incl. header+padding)    |
--  +---------------------------------------------------------------+
--  |             MessageTimestamp: seconds (IEEE-1588)             |
--  +---------------------------------------------------------------+
--  |             MessageTimestamp: nanoseconds                     |
--  +---------------------------------------------------------------+
--  |      ApplicationDefinedFields (OptionWordCount x 32 bits)     |
--  +---------------------------------------------------------------+
--  |   Packages ...                                                |
--
--  MessageFlags (bit 15 = MSB): 15..8 reserved | 7 StandardPackageHeader |
--   6 Playback | 5..4 Fragmentation | 3 Simulated | 2 TimeNotLocked |
--   1 HealthError | 0 EndOfData
--
--  Standard PackageHeader (BIG-endian), 12 bytes:
--  +---------------------------------------------------------------+
--  |                     PackageDefinitionID                       |
--  +-------------------------------+---------------+---------------+
--  |  PackageLength (hdr+payload)  |   Reserved    | StatusFlags   |
--  +-------------------------------+---------------+---------------+
--  |            PackageTimeDelta (ns after MessageTimestamp)       |
--  +---------------------------------------------------------------+
--  Each package starts and ends on a 32-bit boundary; PackageLength
--  excludes that padding.

-- Add nanoseconds to an NSTime safely (handles carry into seconds).
local function nstime_plus_ns(sec, ns, add_ns)
    local total = ns + add_ns
    return NSTime(sec + math.floor(total / 1e9), total % 1e9)
end

-- ApplicationDefinedFields: option-kind list in TCP-option style.
--   kind 0x00..0x7F : single byte (0x00 End of options / padding, 0x01 NOP)
--   kind 0x80..0xFF : kind, length (total incl. kind+len), data
local function dissect_tmns_options(tvb, tree, off, len)
    local o, last = off, off + len
    while o < last do
        local kind = tvb(o, 1):uint()
        if kind < 0x80 then
            local ot = tree:add(ft.opt_kind, tvb(o, 1))
            if kind == 0x00 then
                -- End of options; everything after is padding.
                if o + 1 < last then tree:add(tvb(o + 1, last - o - 1), "Option padding") end
                return
            end
            o = o + 1
        else
            if o + 2 > last then break end
            local olen = tvb(o + 1, 1):uint()
            if olen < 2 or o + olen > last then
                tree:add(tvb(o, last - o), "Malformed option")
                return
            end
            local ot = tree:add(tvb(o, olen), vname(TMNS_OPT_KINDS, kind, string.format("Option 0x%02X", kind)))
            ot:add(ft.opt_kind, tvb(o, 1)); ot:add(ft.opt_len, tvb(o + 1, 1))
            local dlen = olen - 2
            if dlen > 0 then
                local d = tvb(o + 2, dlen)
                if (kind == 0x86 or kind == 0x87) and dlen == 4 then
                    ot:add(ft.opt_u32, d); ot:append_text(": " .. d:uint())
                elseif kind == 0x85 and dlen == 4 then
                    ot:add(ft.opt_ip4, d)
                elseif kind == 0x85 and dlen == 16 then
                    ot:add(ft.opt_ip6, d)
                elseif (kind == 0x88 or kind == 0x89) and dlen >= 6 then
                    -- Length 8 per spec = kind+len+6? Show what is present:
                    -- 32-bit seconds then nanoseconds (if room).
                    local s  = tvb(o + 2, 4):uint()
                    local ns = (dlen >= 8) and tvb(o + 6, 4):uint() or 0
                    ot:add(ft.opt_time, d, NSTime(s, ns))
                else
                    ot:add(ft.opt_data, d)
                end
            end
            o = o + olen
        end
    end
end

--------------------------------------------------------------------------------
-- Appendix 24-A: "Guidance for Using Chapter 11 Data Types" (MessageType 1)
--------------------------------------------------------------------------------
-- No new wire layout: the standard header and PackageHeaders are reused, but
-- their fields carry Chapter 11 values:
--
--   TmNS field                      <- Chapter 11 field
--   ------------------------------  -------------------------------------------
--   MessageDefinitionID  [15..0]    <- Channel ID          ([31..16] user defined)
--   MessageDefinitionSeqNum [7..0]  <- Sequence Number
--   MessageLength                   <- Packet Length
--   MessageTimestamp                <- secondary-header PTP (IEEE-1588) time
--   PackageDefinitionID  [15..8]    <- Data Type           ([31..16] user defined)
--   PackageDefinitionID  [7..0]     <- Data Type Version
--   PackageLength (16 bits)         <- Data Length (limited to 16 bits)
--   PackageStatusFlags (8 bits)     <- Packet Flags (same bit meanings)
--   PackagePayload                  <- packet body: CSDW + data, Chapter 11 rules
--   packages padded to start/end on 32-bit boundaries
--
-- So each package is decoded as a Chapter 11 body with the normal Chapter 11
-- payload decoders (PCM, 1553, ...). The packet-flag bits 6 and 3..2 in the
-- status flags say how intra-packet time stamps are encoded. There is no
-- 48-bit RTC in the TmNS header, so RTC-based stamps are shown without an
-- "offset from packet RTC".
--
-- Whether PackageLength counts the 12-byte header (standard Chapter 24 rule)
-- or only the Chapter 11 Data Length is not spelled out, so by default we try
-- both and keep the one that tiles the message payload exactly.

local function a24_tiles(tvb, o, present, hdr_counted)
    local n = 0
    while o + 12 <= present do
        local plen = tvb(o + 4, 2):uint()
        local body = hdr_counted and (plen - 12) or plen
        if body < 4 then return false end
        o = o + pad_to(12 + body, 4)
        n = n + 1
    end
    return n > 0 and o == present
end

local function dissect_a24_packages(tvb, pinfo, msg_tree, pt, o, present, tsec, tns, mdid, mdsn)
    local mode = p_tmns.prefs.a24_len_mode
    local hdr_counted, how
    if mode == 1 then hdr_counted, how = true, "header + payload (preference)"
    elseif mode == 2 then hdr_counted, how = false, "payload only (preference)"
    elseif a24_tiles(tvb, o, present, true) then hdr_counted, how = true, "header + payload (auto-detected)"
    elseif a24_tiles(tvb, o, present, false) then hdr_counted, how = false, "payload only (auto-detected)"
    else hdr_counted, how = true, "header + payload (default; neither choice tiles the message)" end
    pt:add(ft.a_lenmode, tvb(o, 0), how):set_generated()

    local chan = mdid % 65536
    local npk, infos = 0, {}
    while o + 12 <= present do
        local pdid  = tvb(o, 4):uint()
        local plen  = tvb(o + 4, 2):uint()
        local pflag = tvb(o + 7, 1):uint()
        local dtype, dtv = bits(pdid, 8, 8), bits(pdid, 0, 8)
        local body  = hdr_counted and (plen - 12) or plen
        if body < 0 then break end
        local total = 12 + body
        local span  = math.min(pad_to(total, 4), present - o)
        local pk = pt:add(ft.pkg, tvb(o, span))
        pk:set_text(string.format("Package %d (App 24-A): %s, %s, %d-byte body",
            npk, vname(DATA_TYPES, dtype), vname(DATA_TYPE_VERSIONS, dtv, "version 0x" .. string.format("%02X", dtv)), body))
        local pd = pk:add(ft.pdid, tvb(o, 4))
        pd:add(ft.a_pdid_usr, tvb(o, 4)); pd:add(ft.a_dtype, tvb(o, 4)); pd:add(ft.a_dtv, tvb(o, 4))
        pk:add(ft.plen, tvb(o + 4, 2)):append_text(hdr_counted and " (incl. 12-byte header)" or " (= Chapter 11 Data Length)")
        pk:add(ft.prsvd, tvb(o + 6, 1))
        -- PackageStatusFlags carry the Chapter 11 Packet Flags verbatim.
        local sf = pk:add(ft.pstat, tvb(o + 7, 1))
        sf:append_text(" (Chapter 11 Packet Flags)")
        for _, fld in ipairs({ f.fl_sec, f.fl_ipts, f.fl_rtcerr, f.fl_ovf, f.fl_tfmt, f.fl_cksum }) do
            sf:add(fld, tvb(o + 7, 1))
        end
        if bits(pflag, 5, 1) == 1 then sf:add_proto_expert_info(ex.rtc_err) end
        if bits(pflag, 4, 1) == 1 then sf:add_proto_expert_info(ex.overflow) end
        pk:add(ft.ptdelta, tvb(o + 8, 4))
        pk:add(ft.ptime, tvb(o + 8, 4), nstime_plus_ns(tsec, tns, tvb(o + 8, 4):uint())):set_generated()
        if o + total > present then pk:add_proto_expert_info(ext.pkg_len) end

        local blen = math.min(body, present - o - 12)
        if blen >= 4 then
            local ctx = {
                chan     = chan,
                dtype    = dtype,
                rtc      = nil,                         -- no RTC in TmNS header
                sec_ipts = bits(pflag, 6, 1) == 1,
                time_fmt = bits(pflag, 2, 2),
            }
            local summary = decode_ch11_body(tvb, pinfo, pk, o + 12, blen, dtype, ctx)
            infos[#infos + 1] = summary
            pk:append_text(" -> " .. summary)
        elseif blen > 0 then
            pk:add(ft.ppayload, tvb(o + 12, blen))
        end
        if span > total then pk:add(ft.ppad, tvb(o + total, span - total)) end
        o = o + pad_to(total, 4)
        npk = npk + 1
    end
    if o < present then msg_tree:add(ft.trailing, tvb(o, present - o)) end
    msg_tree:append_text(string.format(" [App 24-A: Ch %d, Seq %d]", chan, mdsn % 256))
    local summary = (#infos > 0) and ("-> Ch" .. chan .. " " .. table.concat(infos, " | ")) or ""
    return o, npk, summary
end

-- PTP time-lock tracking (DataSourceTimeLockFlag, MessageFlags bit 2).
-- Keyed by source address + MDID. Filled on the first pass in frame order and
-- remembered per message, so later redissections show the same result.
local tmns_lock_state = {}   -- key -> { unlocked = bool, since = frame, last = frame }
local tmns_lock_seen  = {}   -- frame:offset:key:seq -> { prev, since, change = "lost"|"back"|nil }

local function tmns_lock_check(tvb, pinfo, mdid, mdsn, unlocked)
    local key = tostring(pinfo.src) .. ":" .. tostring(pinfo.src_port) .. ":" .. mdid
    local id = string.format("%d:%d:%s:%d", pinfo.number, tvb:offset(), key, mdsn)
    if tmns_lock_seen[id] or pinfo.visited then return tmns_lock_seen[id] end
    local st = tmns_lock_state[key]
    local rec = { prev = st and st.last or nil }
    if unlocked then
        if st and st.unlocked then rec.since = st.since
        else
            rec.since = pinfo.number
            if st then rec.change = "lost" end
        end
    elseif st and st.unlocked then
        rec.change, rec.since = "back", st.since
    end
    tmns_lock_state[key] = { unlocked = unlocked, since = unlocked and rec.since or nil, last = pinfo.number }
    tmns_lock_seen[id] = rec
    return rec
end

function p_tmns.init()
    tmns_lock_state, tmns_lock_seen = {}, {}
end

-- Decode one TmNSDataMessage that starts at tvb offset 0.
local function dissect_tmns_message(tvb, pinfo, tree, ports)
    local len = tvb:len()
    if len < 24 then return 0 end
    -- Only MessageVersion 1 is defined; refuse anything else so a port bound
    -- to TmNS does not paint garbage as TmNS.
    if bits(tvb(0, 1):uint(), 4, 4) ~= 1 then return 0 end
    pinfo.cols.protocol = "TmNS"
    local w0    = tvb(0, 4):uint()
    local ver   = bits(w0, 28, 4)
    local owc   = bits(w0, 24, 4)
    local mtype = bits(w0, 16, 4)
    local flags = bits(w0, 0, 16)
    local mdid  = tvb(4, 4):uint()
    local mdsn  = tvb(8, 4):uint()
    local mlen  = tvb(12, 4):uint()
    local tsec  = tvb(16, 4):uint()
    local tns   = tvb(20, 4):uint()
    local present = math.min(mlen, len)
    if present < 24 then present = 24 end

    local t = tree:add(p_tmns, tvb(0, present))
    t:append_text(string.format(", MDID 0x%08X, Seq %d, Len %d", mdid, mdsn, mlen))
    add_ports(t, ft, ports)

    -- Header ------------------------------------------------------------------
    local h = t:add(tvb(0, 24 + owc * 4 <= present and 24 + owc * 4 or 24), "TmNSMessageHeader")
    local w0t = h:add(ft.word0, tvb(0, 4))
    w0t:add(ft.version, tvb(0, 4)); w0t:add(ft.owc, tvb(0, 4))
    w0t:add(ft.rsvd, tvb(0, 4));    w0t:add(ft.mtype, tvb(0, 4))
    local fl = h:add(ft.flags, tvb(2, 2))
    for _, fld in ipairs({ ft.fl_rsvd, ft.fl_std, ft.fl_pb, ft.fl_frag, ft.fl_sim, ft.fl_lock, ft.fl_hlth, ft.fl_eod }) do
        fl:add(fld, tvb(2, 2))
    end
    local a24 = (mtype == 1)
    local mt_ = h:add(ft.mdid, tvb(4, 4))
    local ms_ = h:add(ft.mdsn, tvb(8, 4))
    if a24 then
        -- Appendix 24-A: MDID low 16 bits = Ch11 Channel ID (upper 16 user
        -- defined); sequence number low 8 bits = Ch11 Sequence Number.
        mt_:add(ft.a_mdid_usr, tvb(4, 4)); mt_:add(ft.a_chan, tvb(4, 4))
        ms_:add(ft.a_seq, tvb(8, 4))
    end
    local ml = h:add(ft.mlen, tvb(12, 4))
    if mlen ~= len and mlen > len then
        ml:add_proto_expert_info(ext.len, string.format("MessageLength %d but only %d bytes available", mlen, len))
    end
    local tt = h:add(ft.mtime, tvb(16, 8), NSTime(tsec, tns))
    tt:add(ft.mtime_s, tvb(16, 4)); tt:add(ft.mtime_ns, tvb(20, 4))
    if bits(flags, 1, 1) == 1 then h:add_proto_expert_info(ext.health) end

    -- PTP time lock. The EoD Indicator carries no source time, so skip it.
    local unlocked = bits(flags, 2, 1) == 1
    local lk = nil
    if not (flags == 0x0001 and mdid == 0 and mlen == 24) then
        lk = tmns_lock_check(tvb, pinfo, mdid, mdsn, unlocked)
    end
    if unlocked then
        local ui = h:add(ft.unlocked, tvb(2, 2), true):set_generated()
        ui:add_proto_expert_info(ext.unlocked)
        t:append_text(" [Time not locked]")
        if lk and lk.since then h:add(ft.unl_since, lk.since):set_generated() end
    end
    if lk then
        if lk.change and lk.prev then h:add(ft.lock_prev, lk.prev):set_generated() end
        if lk.change == "lost" then
            h:add_proto_expert_info(ext.lock_lost, string.format(
                "MDID 0x%08X lost PTP time lock (was locked in frame %d)", mdid, lk.prev))
        elseif lk.change == "back" then
            h:add_proto_expert_info(ext.lock_back, string.format(
                "MDID 0x%08X regained PTP time lock (not locked since frame %d)", mdid, lk.since))
        end
    end

    -- End of data (Chapter 24 EndOfDataFlag; Chapter 26 section 26.4.2.2).
    -- The standalone "End of Data Indicator" a source sends before closing an
    -- RTSPDataChannel is exactly:
    --   MessageFlags 0x0001 (only EndOfDataFlag), MDID 0, sequence 0,
    --   MessageLength 24, MessageTimestamp 0, no option words, no packages.
    -- A source may instead set EndOfDataFlag on its last real message.
    local is_eod_indicator = (flags == 0x0001 and mdid == 0 and mdsn == 0 and mlen == 24
                              and tsec == 0 and tns == 0 and owc == 0)
    if bits(flags, 0, 1) == 1 then
        if is_eod_indicator then
            t:set_text("IRIG 106 TmNS End of Data Indicator (Chapter 26)")
            h:add_proto_expert_info(ext.eod, "End of Data Indicator: source is about to close the data channel")
        else
            h:add_proto_expert_info(ext.eod, "EndOfDataFlag set: last message of this delivery")
        end
    end

    local o = 24
    if owc > 0 and 24 + owc * 4 <= present then
        local at = h:add(ft.adf, tvb(24, owc * 4))
        at:set_text(string.format("ApplicationDefinedFields (%d words)", owc))
        dissect_tmns_options(tvb, at, 24, owc * 4)
        o = 24 + owc * 4
    end

    -- Payload / packages --------------------------------------------------------
    local frag  = bits(flags, 4, 2)
    local stdph = bits(flags, 7, 1) == 1
    local npk, a24sum = 0, ""
    if o < present then
        local pt = t:add(ft.payload, tvb(o, present - o))
        pt:set_text(string.format("TmNSMessagePayload (%d bytes)", present - o))
        if a24 and frag == 0 then
            o, npk, a24sum = dissect_a24_packages(tvb, pinfo, t, pt, o, present, tsec, tns, mdid, mdsn)
        elseif stdph and frag == 0 then
            -- Walk standard packages.
            local ch11 = p_tmns.prefs.ch11_payloads
            while o + 12 <= present do
                local pdid = tvb(o, 4):uint()
                local plen = tvb(o + 4, 2):uint()
                if plen < 12 then break end
                local span = math.min(pad_to(plen, 4), present - o)
                local pk = pt:add(ft.pkg, tvb(o, span))
                pk:set_text(string.format("Package %d: PDID 0x%08X, %d bytes", npk, pdid, plen))
                pk:add(ft.pdid, tvb(o, 4))
                pk:add(ft.plen, tvb(o + 4, 2))
                pk:add(ft.prsvd, tvb(o + 6, 1))
                pk:add(ft.pstat, tvb(o + 7, 1))
                pk:add(ft.ptdelta, tvb(o + 8, 4))
                pk:add(ft.ptime, tvb(o + 8, 4), nstime_plus_ns(tsec, tns, tvb(o + 8, 4):uint())):set_generated()
                if o + plen > present then
                    pk:add_proto_expert_info(ext.pkg_len)
                end
                local pay_len = math.min(plen, present - o) - 12
                if pay_len > 0 then
                    local po = o + 12
                    local pp = pk:add(ft.ppayload, tvb(po, pay_len))
                    -- Gateway case: payload is a Chapter 11 packet.
                    if ch11 and pay_len >= 24 and tvb(po, 2):le_uint() == 0xEB25 then
                        local sub = tvb(po, pay_len):tvb()
                        local _, infos = dissect_ch11_stream(sub, pinfo, pp, 0)
                        if #infos > 0 then pk:append_text(" -> " .. table.concat(infos, ", ")) end
                    end
                end
                if span > plen then pk:add(ft.ppad, tvb(o + plen, span - plen)) end
                o = o + pad_to(plen, 4)
                npk = npk + 1
            end
            if o < present then t:add(ft.trailing, tvb(o, present - o)) end
        end
        -- Otherwise (fragment, or MDL-defined headers): payload left raw.
    end

    if is_eod_indicator then
        pinfo.cols.info:append("End of Data Indicator ")
        return present
    end
    pinfo.cols.info:append(string.format("%s%s%sMDID=0x%08X Seq=%d Len=%d %s%s%s%s ",
        bits(flags, 0, 1) == 1 and "[End of Data] " or "",
        unlocked and "[Time not locked] " or "",
        a24 and "[App 24-A] " or "", mdid, mdsn, mlen,
        frag ~= 0 and ("[" .. TMNS_FRAG[frag] .. "] ") or "",
        npk > 0 and (npk .. " pkg ") or "",
        bits(flags, 6, 1) == 1 and "[Playback] " or "", a24sum))
    return present
end

function p_tmns.dissector(tvb, pinfo, tree)
    local ports = get_ports(pinfo)
    start_info(pinfo, ports)
    local o = 0
    -- A UDP datagram holds one message; loop anyway in case of concatenation.
    while o + 24 <= tvb:len() do
        local used = dissect_tmns_message(tvb(o):tvb(), pinfo, tree, ports)
        if used <= 0 then break end
        o = o + pad_to(used, 4)
    end
    return tvb:len()
end

-- Upper bound on a believable MessageLength when framing a TCP stream. The
-- field is 32 bits, but a corrupt value must not make TCP buffer gigabytes.
local TMNS_TCP_MAX_LEN = 16 * 1024 * 1024

-- Does a plausible TmNSMessageHeader start at off? Checks MessageVersion 1,
-- a defined MessageType, the reserved nibble and reserved flag bits, and a
-- MessageLength that is a multiple of 4 and covers the header and options.
local function tmns_header_ok(tvb, off, max_len)
    if tvb:len() - off < 24 then return false end
    local w0 = tvb(off, 4):uint()
    if bits(w0, 28, 4) ~= 1 then return false end
    if bits(w0, 20, 4) ~= 0 then return false end
    if bits(w0, 16, 4) > 1 then return false end
    if bits(w0, 8, 8) ~= 0 then return false end
    local mlen = tvb(off + 12, 4):uint()
    if mlen < 24 or mlen % 4 ~= 0 or mlen > (max_len or TMNS_TCP_MAX_LEN) then return false end
    return 24 + bits(w0, 24, 4) * 4 <= mlen
end

-- Could the fewer than 24 bytes left at off be the start of a header?
local function tmns_header_prefix_ok(tvb, off)
    local n = tvb:len() - off
    if n < 1 or bits(tvb(off, 1):uint(), 4, 4) ~= 1 then return false end
    if n >= 2 and tvb(off + 1, 1):uint() > 1 then return false end
    if n >= 3 and tvb(off + 2, 1):uint() ~= 0 then return false end
    return true
end

-- TCP: back-to-back messages; MessageLength (offset 12, BE) frames them.
-- Framing is done here rather than with dissect_tcp_pdus() so the stream can
-- resynchronise: if the capture starts in the middle of a message (or bytes
-- were lost), dissect_tcp_pdus would read a garbage length and swallow the
-- rest of the connection as "TCP segment of a reassembled PDU".
local p_tmns_tcp = Proto("tmns_tcp", "IRIG 106 TmNS over TCP")

-- Set by the RTSP section. A data port bound from a SETUP can also carry an RTSP
-- control connection (the server may use one port for both, or a client may reuse
-- the number later), so RTSP that arrives here is passed on. No TmNS header can be
-- mistaken for it: a TmNS message starts with byte 0x1?, RTSP with a letter or '$'.
local rtsp_takeover   -- function(tvb, pinfo, tree) -> bytes used, or nil if not RTSP

function p_tmns_tcp.dissector(tvb, pinfo, tree)
    local len = tvb:len()
    if len == 0 then return 0 end
    local used = rtsp_takeover(tvb, pinfo, tree)
    if used then return used end
    pinfo.cols.protocol = "TmNS"
    local ports = get_ports(pinfo)
    start_info(pinfo, ports)
    local off = 0
    while off < len do
        local rem = len - off
        if rem < 24 and tmns_header_prefix_ok(tvb, off) then
            pinfo.desegment_offset, pinfo.desegment_len = off, DESEGMENT_ONE_MORE_SEGMENT
            return len
        elseif tmns_header_ok(tvb, off) then
            local mlen = tvb(off + 12, 4):uint()
            if rem < mlen then
                pinfo.desegment_offset, pinfo.desegment_len = off, mlen - rem
                return len
            end
            dissect_tmns_message(tvb(off, mlen):tvb(), pinfo, tree, ports)
            off = off + mlen
        else
            -- Out of sync: look for the next header that is either followed by
            -- another header, or runs to / past the end of the data we have.
            local nxt
            for o = off + 1, len - 1 do
                if tmns_header_ok(tvb, o) then
                    local e = o + tvb(o + 12, 4):uint()
                    if e >= len or tmns_header_ok(tvb, e) or tmns_header_prefix_ok(tvb, e) then
                        nxt = o
                        break
                    end
                elseif len - o < 24 and tmns_header_prefix_ok(tvb, o) then
                    nxt = o
                    break
                end
            end
            local skip = (nxt or len) - off
            local t = tree:add(p_tmns_tcp, tvb(off, skip))
            t:set_text(string.format("IRIG 106 TmNS over TCP: %d bytes before the next message header", skip))
            add_ports(t, ft, ports)
            t:add(ft.unsynced, tvb(off, skip))
            t:add_proto_expert_info(ext.resync, string.format("%d bytes skipped to resynchronise", skip))
            pinfo.cols.info:append(string.format("[%d bytes out of sync] ", skip))
            off = off + skip
        end
    end
    return len
end

-- UDP heuristic for TmNS: a plausible header whose MessageLength equals the
-- datagram length (Chapter 26 sends one message per datagram).
local function tmns_heuristic(tvb, pinfo, tree)
    if not p_tmns.prefs.heuristic or tvb:len() < 24 then return false end
    if not tmns_header_ok(tvb, 0, tvb:len()) or tvb(12, 4):uint() ~= tvb:len() then return false end
    pinfo.conversation = p_tmns
    p_tmns.dissector(tvb, pinfo, tree)
    return true
end

-- TCP heuristic for a TmNS data channel (Chapter 26 TMNS/TMNSP/TCP). Only
-- consulted for TCP payloads that no port claimed. Needs a plausible header
-- at the start of the segment, and if the segment holds more than that one
-- message, a plausible header right after it as well.
local function tmns_tcp_heuristic(tvb, pinfo, tree)
    if not p_tmns.prefs.tcp_heuristic or not tmns_header_ok(tvb, 0) then return false end
    local mlen = tvb(12, 4):uint()
    if mlen < tvb:len() and not (tmns_header_ok(tvb, mlen) or tmns_header_prefix_ok(tvb, mlen)) then
        return false
    end
    pinfo.conversation = p_tmns_tcp
    p_tmns_tcp.dissector(tvb, pinfo, tree)
    return true
end

--------------------------------------------------------------------------------
-- SECTION 12: TmNS RF Network Message (Chapter 24.3) -- Decode As only
--------------------------------------------------------------------------------
--  Header (BIG-endian, 10 bytes): MessageLength(16, bytes that follow this
--  field) | Destination RF MAC(16) | Source RF MAC(16) | Sequence(32)
--  Payload: TLVs, Type(8) Length(8, total TLV bytes) Value...
function p_rfnm.dissector(tvb, pinfo, tree)
    if tvb:len() < 10 then return 0 end
    pinfo.cols.protocol = "TmNS-RFNM"
    local mlen = tvb(0, 2):uint()
    local total = math.min(2 + mlen, tvb:len())
    local t = tree:add(p_rfnm, tvb(0, total))
    t:add(fr.mlen, tvb(0, 2)); t:add(fr.dst, tvb(2, 2)); t:add(fr.src, tvb(4, 2)); t:add(fr.seq, tvb(6, 4))
    local o, names = 10, {}
    while o + 2 <= total do
        local ty, tl = tvb(o, 1):uint(), tvb(o + 1, 1):uint()
        if tl < 2 or o + tl > total then break end
        local tv = t:add(fr.tlv, tvb(o, tl))
        tv:set_text(string.format("TLV: %s (len %d)", vname(RFNM_TLV_TYPES, ty), tl))
        tv:add(fr.ttype, tvb(o, 1)); tv:add(fr.tlen, tvb(o + 1, 1))
        if ty == 1 and tl == 13 then
            -- TxOp Assignment: freq16, rsvd8, id16, timeout8, start20, stop20
            tv:add(fr.freq, tvb(o + 2, 2))
            tv:add(fr.txid, tvb(o + 5, 2))
            tv:add(fr.txto, tvb(o + 7, 1))
            local v = tvb(o + 8, 5):uint64():tonumber()       -- 40 bits = start20|stop20
            tv:add(fr.txst, tvb(o + 8, 3), math.floor(v / 2 ^ 20))
            tv:add(fr.txsp, tvb(o + 10, 3), v % 2 ^ 20)
        elseif ty == 5 and tl == 4 then
            tv:add(fr.hbto, tvb(o + 2, 2))
        elseif tl > 2 then
            tv:add(fr.tval, tvb(o + 2, tl - 2))
        end
        names[#names + 1] = vname(RFNM_TLV_TYPES, ty, "TLV " .. ty)
        o = o + tl
    end
    pinfo.cols.info = string.format("RFNM 0x%04X -> 0x%04X seq=%d %s",
        tvb(4, 2):uint(), tvb(2, 2):uint(), tvb(6, 4):uint(), table.concat(names, ", "))
    return total
end

--------------------------------------------------------------------------------
-- SECTION 13: Reading raw .ch10 recordings directly (File > Open)
--------------------------------------------------------------------------------
--  A Chapter 10 data file is just Chapter 11 packets back to back (the first
--  one is TMATS). This FileHandler presents each packet as a frame whose
--  time stamp is the packet RTC (relative seconds, 10 MHz -> ns).
--  The frames use link type USER15; this plugin registers its dissector for
--  that encapsulation. (If you also use USER15 for something else via the
--  DLT_USER preferences, change WTAP_ENCAP below.)
local WTAP_ENCAP = wtap_encaps and wtap_encaps.USER15

local function ch10_file_next(file)
    -- Returns (offset, header_string) of the next packet, resynchronising on
    -- the sync pattern if the file is damaged.
    local pos = file:seek()
    local hdr = file:read(24)
    if not hdr or #hdr < 24 then return nil end
    if hdr:byte(1) == 0x25 and hdr:byte(2) == 0xEB then return pos, hdr end
    -- Scan forward byte by byte (bounded) for 25 EB.
    local scanned = 0
    file:seek("set", pos + 1)
    while scanned < 16 * 1024 * 1024 do
        local chunk = file:read(65536)
        if not chunk or #chunk < 2 then return nil end
        local i = chunk:find("\37\235", 1, true)      -- "\x25\xEB"
        if i then
            file:seek("set", pos + 1 + scanned + i - 1)
            local p2 = file:seek()
            local h2 = file:read(24)
            if not h2 or #h2 < 24 then return nil end
            return p2, h2
        end
        scanned = scanned + #chunk - 1
        file:seek("set", pos + 1 + scanned)
    end
    return nil
end

local function u32le(s, i) local a, b, c, d = s:byte(i, i + 3) return a + b * 256 + c * 65536 + d * 16777216 end

local function ch10_fill_frame(file, frame, pos, hdr)
    local plen = u32le(hdr, 5)
    if plen < 24 or plen > 0x10000000 then return false end
    file:seek("set", pos)
    local data = file:read(plen)
    if not data or #data < 24 then return false end
    local rtc = 0
    for i = 22, 17, -1 do rtc = rtc * 256 + hdr:byte(i) end      -- 48-bit LE RTC
    local secs = math.floor(rtc / 1e7)
    frame.time = NSTime(secs, (rtc - secs * 1e7) * 100)
    frame.rec_type = wtap_rec_types.PACKET
    frame.flags = wtap_presence_flags.TS + wtap_presence_flags.CAP_LEN
    frame.captured_length = #data
    frame.original_length = plen
    frame.encap = WTAP_ENCAP
    frame.data = data
    return true
end

if FileHandler and WTAP_ENCAP then
    local fh = FileHandler.new("IRIG 106 Chapter 10 data file", "irig106ch10",
        "Raw IRIG-106 Chapter 10/11 recording (.ch10/.c10)", "rs")
    fh.extensions = "ch10;c10"

    fh.read_open = function(file, capture)
        local hdr = file:read(24)
        if not hdr or #hdr < 24 or hdr:byte(1) ~= 0x25 or hdr:byte(2) ~= 0xEB then return false end
        -- Verify the header checksum of the first packet before claiming the file.
        local s = 0
        for i = 1, 22, 2 do s = (s + hdr:byte(i) + hdr:byte(i + 1) * 256) % 65536 end
        if s ~= hdr:byte(23) + hdr:byte(24) * 256 then return false end
        file:seek("set", 0)
        capture.encap = WTAP_ENCAP
        capture.time_precision = wtap_tsprecs.NSEC
        capture.snapshot_length = 0
        return true
    end

    fh.read = function(file, capture, frame)
        local pos, hdr = ch10_file_next(file)
        if not pos then return false end
        if not ch10_fill_frame(file, frame, pos, hdr) then return false end
        return pos
    end

    fh.seek_read = function(file, capture, frame, offset)
        file:seek("set", offset)
        local hdr = file:read(24)
        if not hdr or #hdr < 24 then return false end
        return ch10_fill_frame(file, frame, offset, hdr)
    end

    fh.read_close = function(file, capture) return true end
    fh.seq_read_close = function(file, capture) return true end

    register_filehandler(fh)
end

function p_file.dissector(tvb, pinfo, tree)
    pinfo.cols.protocol = "CH10"
    local used, infos = dissect_ch11_stream(tvb, pinfo, tree, 0)
    pinfo.cols.info = table.concat(infos, " | ")
    return tvb:len()
end

--------------------------------------------------------------------------------
-- SECTION 13A: RTSP (Real Time Streaming Protocol, RFC 2326 / RFC 7826)
--------------------------------------------------------------------------------
--
-- RTSP is the text "remote control" used by recorders, ground stations and
-- video sources to set up and control media streams (DESCRIBE -> SETUP ->
-- PLAY -> TEARDOWN). The media itself flows separately: usually RTP over UDP
-- on ports negotiated in the SETUP Transport header, or interleaved in the
-- same TCP connection using '$' framing.
--
-- Wireshark has a built-in RTSP dissector. This one adds, for telemetry use:
--   * every header split out, Transport parameters as individual fields
--   * request <-> response matching by CSeq (with response time)
--   * SDP bodies handed to Wireshark's SDP dissector, text bodies by line
--   * interleaved binary frames ($, channel, length) decoded
--   * the UDP ports negotiated in SETUP replies bound to a dissector of your
--     choice: RTP/RTCP, IRIG-106 Chapter 10 UDP, or TmNS (pref), so the media
--     stream following an RTSP setup is decoded without manual "Decode As".
--
-- Message layout (text, lines end in CRLF):
--
--   Request:   METHOD SP Request-URI SP RTSP/1.0 CRLF      e.g. SETUP rtsp://rec/ch3 RTSP/1.0
--   Response:  RTSP/1.0 SP Status-Code SP Reason CRLF      e.g. RTSP/1.0 200 OK
--              Header-Name: value CRLF   (repeated)
--              CRLF                      (blank line ends the headers)
--              [body of Content-Length bytes, e.g. SDP]
--
--   Interleaved binary data (RFC 2326 s10.12), inside the same TCP stream:
--     +------+---------+-----------------+----------------------+
--     | '$'  | channel | length (16, BE) | data (length bytes)  |
--     +------+---------+-----------------+----------------------+
--     Even channel = RTP, odd channel = RTCP (per "interleaved=0-1").
--
--   Transport header example:
--     Transport: RTP/AVP;unicast;client_port=5000-5001;server_port=6000-6001;ssrc=1234ABCD
--
-- IRIG-106 CHAPTER 26 (TmNSDataMessage Transfer Protocol) uses RTSP 1.0 as the
-- RTSPControlChannel for request-defined delivery of TmNSDataMessages:
--   * sink = RTSP client, source = RTSP server, default port 55554 (or the
--     MDL ListeningPort)
--   * required methods OPTIONS, SETUP, PLAY, PAUSE, TEARDOWN
--   * URL  rtsp://host[:port]/TmNS/1.0/[list/][destIP[:port]/][-l|-p/][-o|-c/]...
--   * Transport: TMNS/TMNSP/TCP or TMNS/TMNSP/UDP ; unicast|multicast ;
--     destination= ; ttl= ; client_port=
--     NOTE: unlike RFC 2326, TCP here means a SEPARATE TCP data socket (the
--     RTSPDataChannel) that the source opens to the sink's client_port; data
--     is NOT interleaved on the control connection.
--   * Range: ptp-clock=<start|now|TmNStimestamp>-[<end|now|TmNStimestamp>]
--   * Speed / Bandwidth headers control the delivery rate
--   * End of data is signalled IN THE DATA CHANNEL, not by an RTSP message:
--     an "End of Data Indicator" TmNSDataMessage (MessageFlags = 0x0001,
--     MDID 0, sequence 0, length 24, timestamp 0, no packages), or the
--     EndOfDataFlag set on the last real message. See the TmNS decoder.
-- When a SETUP uses the TMNS/TMNSP profile, the data channel port is bound
-- to the TmNS decoder automatically (TCP or UDP), whatever the media pref.
--
-- Filter prefix is "rtsplua" so it never collides with the built-in "rtsp".

local p_rtsp = Proto("rtsplua", "RTSP (IRIG-106 plugin)")

local RTSP_METHODS = {
    OPTIONS = true, DESCRIBE = true, ANNOUNCE = true, SETUP = true, PLAY = true,
    PAUSE = true, TEARDOWN = true, GET_PARAMETER = true, SET_PARAMETER = true,
    REDIRECT = true, RECORD = true, PLAY_NOTIFY = true,
}

-- RFC 2326 section 7.1.1 / RFC 7826 status codes.
local RTSP_STATUS = {
    [100] = "Continue", [200] = "OK", [201] = "Created", [250] = "Low on Storage Space",
    [300] = "Multiple Choices", [301] = "Moved Permanently", [302] = "Moved Temporarily",
    [303] = "See Other", [304] = "Not Modified", [305] = "Use Proxy",
    [400] = "Bad Request", [401] = "Unauthorized", [402] = "Payment Required",
    [403] = "Forbidden", [404] = "Not Found", [405] = "Method Not Allowed",
    [406] = "Not Acceptable", [407] = "Proxy Authentication Required",
    [408] = "Request Time-out", [410] = "Gone", [411] = "Length Required",
    [412] = "Precondition Failed", [413] = "Request Entity Too Large",
    [414] = "Request-URI Too Large", [415] = "Unsupported Media Type",
    [451] = "Parameter Not Understood", [452] = "Conference Not Found",
    [453] = "Not Enough Bandwidth", [454] = "Session Not Found",
    [455] = "Method Not Valid in This State", [456] = "Header Field Not Valid for Resource",
    [457] = "Invalid Range", [458] = "Parameter Is Read-Only",
    [459] = "Aggregate Operation Not Allowed", [460] = "Only Aggregate Operation Allowed",
    [461] = "Unsupported Transport", [462] = "Destination Unreachable",
    [500] = "Internal Server Error", [501] = "Not Implemented", [502] = "Bad Gateway",
    [503] = "Service Unavailable", [504] = "Gateway Time-out",
    [505] = "RTSP Version Not Supported", [551] = "Option Not Supported",
}

-- What to do with UDP ports announced in SETUP replies.
local MEDIA_NONE, MEDIA_RTP, MEDIA_CH10, MEDIA_TMNS = 0, 1, 2, 3

p_rtsp.prefs.tcp_ports = Pref.range("RTSP TCP ports", "554,8554,55554",
    "TCP ports decoded by this RTSP dissector. NOTE: this takes the ports over from " ..
    "Wireshark's built-in RTSP dissector; clear the field to leave them to it.", 65535)
p_rtsp.prefs.heuristic = Pref.bool("Enable TCP heuristic", true,
    "Recognise RTSP on any TCP port (first line must be 'METHOD uri RTSP/x.y' or 'RTSP/x.y nnn')")
p_rtsp.prefs.media = Pref.enum("Decode media ports from SETUP replies as", MEDIA_RTP,
    "UDP ports in the Transport header of a successful SETUP reply (client_port, " ..
    "server_port, port) and interleaved channels are bound to this dissector",
    { { 1, "Do not bind", MEDIA_NONE }, { 2, "RTP / RTCP (built-in)", MEDIA_RTP },
      { 3, "IRIG 106 Chapter 10 UDP transport", MEDIA_CH10 }, { 4, "TmNS data messages", MEDIA_TMNS } }, false)

local frs = {
    src_port = ProtoField.uint16("rtsplua.src_port", "Source port", base.DEC),
    dst_port = ProtoField.uint16("rtsplua.dst_port", "Destination port", base.DEC),
    req_line  = ProtoField.string("rtsplua.request", "Request line"),
    resp_line = ProtoField.string("rtsplua.response", "Status line"),
    method    = ProtoField.string("rtsplua.method", "Method"),
    uri       = ProtoField.string("rtsplua.uri", "Request-URI"),
    version   = ProtoField.string("rtsplua.version", "Version"),
    status    = ProtoField.uint16("rtsplua.status", "Status code", base.DEC, RTSP_STATUS),
    reason    = ProtoField.string("rtsplua.reason", "Reason phrase"),
    header    = ProtoField.string("rtsplua.header", "Header"),
    cseq      = ProtoField.uint32("rtsplua.cseq", "CSeq", base.DEC),
    session   = ProtoField.string("rtsplua.session", "Session ID"),
    sess_to   = ProtoField.uint32("rtsplua.session.timeout", "Session timeout (s)", base.DEC),
    ctype     = ProtoField.string("rtsplua.content_type", "Content-Type"),
    clen      = ProtoField.uint32("rtsplua.content_length", "Content-Length", base.DEC),
    range     = ProtoField.string("rtsplua.range", "Range"),
    rtpinfo   = ProtoField.string("rtsplua.rtp_info", "RTP-Info"),
    public    = ProtoField.string("rtsplua.public", "Public method"),
    transport = ProtoField.string("rtsplua.transport", "Transport"),
    tr_spec   = ProtoField.string("rtsplua.transport.spec", "Transport spec"),
    tr_cast   = ProtoField.string("rtsplua.transport.cast", "Delivery"),
    tr_dest   = ProtoField.string("rtsplua.transport.destination", "Destination"),
    tr_src    = ProtoField.string("rtsplua.transport.source", "Source"),
    tr_cport  = ProtoField.string("rtsplua.transport.client_port", "Client port(s)"),
    tr_sport  = ProtoField.string("rtsplua.transport.server_port", "Server port(s)"),
    tr_port   = ProtoField.string("rtsplua.transport.port", "Multicast port(s)"),
    tr_il     = ProtoField.string("rtsplua.transport.interleaved", "Interleaved channels"),
    tr_ttl    = ProtoField.uint8 ("rtsplua.transport.ttl", "TTL", base.DEC),
    tr_ssrc   = ProtoField.string("rtsplua.transport.ssrc", "SSRC"),
    tr_mode   = ProtoField.string("rtsplua.transport.mode", "Mode"),
    tr_param  = ProtoField.string("rtsplua.transport.param", "Parameter"),
    body      = ProtoField.bytes ("rtsplua.body", "Message body"),
    body_line = ProtoField.string("rtsplua.body.line", "Body line"),
    resp_in   = ProtoField.framenum("rtsplua.response_in", "Response in frame", base.NONE, frametype and frametype.RESPONSE),
    req_in    = ProtoField.framenum("rtsplua.request_in", "Request in frame", base.NONE, frametype and frametype.REQUEST),
    req_meth  = ProtoField.string("rtsplua.request_method", "Request method"),
    rtime     = ProtoField.double("rtsplua.time", "Response time (s, us resolution)"),
    bound     = ProtoField.string("rtsplua.media_bound", "Media port bound"),
    tmns      = ProtoField.bool  ("rtsplua.tmns", "Chapter 26 TmNS control message"),
    -- TmNS_Request_Defined_URI (Ch.26 26.4.1.4)
    u_tree    = ProtoField.string("rtsplua.tmns.uri", "TmNS request URI"),
    u_ver     = ProtoField.string("rtsplua.tmns.version", "TmNS version"),
    u_mdid    = ProtoField.uint32("rtsplua.tmns.mdid", "Requested MDID", base.HEX_DEC),
    u_mdid_r  = ProtoField.string("rtsplua.tmns.mdid_range", "Requested MDID range"),
    u_pdid    = ProtoField.uint32("rtsplua.tmns.pdid", "Requested PDID", base.HEX_DEC),
    u_pdid_r  = ProtoField.string("rtsplua.tmns.pdid_range", "Requested PDID range"),
    u_meas    = ProtoField.uint32("rtsplua.tmns.measid", "Requested MeasurementID", base.HEX_DEC),
    u_meas_r  = ProtoField.string("rtsplua.tmns.measid_range", "Requested MeasurementID range"),
    u_dmdid   = ProtoField.uint32("rtsplua.tmns.delivery_mdid", "Delivery MDID", base.HEX_DEC),
    u_dpdid   = ProtoField.uint32("rtsplua.tmns.delivery_pdid", "Delivery PDID", base.HEX_DEC),
    u_dest    = ProtoField.string("rtsplua.tmns.dest", "Delivery destination"),
    u_play    = ProtoField.string("rtsplua.tmns.playback", "Live / playback"),
    u_time    = ProtoField.string("rtsplua.tmns.timestamps", "Timestamps"),
    u_dscp    = ProtoField.uint8 ("rtsplua.tmns.dscp", "Delivery DSCP", base.DEC),
    u_other   = ProtoField.string("rtsplua.tmns.uri_part", "Unrecognised URI part"),
    -- Range: ptp-clock=<start>-<end> (Ch.26), Speed / Bandwidth (PLAY)
    r_start   = ProtoField.absolute_time("rtsplua.range.start", "Range start (PTP, shown as-is)", base.UTC),
    r_end     = ProtoField.absolute_time("rtsplua.range.end", "Range end (PTP, shown as-is)", base.UTC),
    r_token   = ProtoField.string("rtsplua.range.token", "Range keyword"),
    speed     = ProtoField.double("rtsplua.speed", "Speed"),
    bandwidth = ProtoField.uint64("rtsplua.bandwidth", "Bandwidth (bits/s)", base.DEC),
    il        = ProtoField.bytes ("rtsplua.interleaved", "Interleaved frame"),
    il_chan   = ProtoField.uint8 ("rtsplua.interleaved.channel", "Channel", base.DEC),
    il_len    = ProtoField.uint16("rtsplua.interleaved.length", "Length", base.DEC),
    il_data   = ProtoField.bytes ("rtsplua.interleaved.data", "Data"),
}
p_rtsp.fields = frs

local exr = {
    err_status = ProtoExpert.new("rtsplua.expert.status", "RTSP error response",
                    expert.group.RESPONSE_CODE, expert.severity.WARN),
    no_cseq    = ProtoExpert.new("rtsplua.expert.no_cseq", "RTSP message without CSeq",
                    expert.group.PROTOCOL, expert.severity.WARN),
    no_resp    = ProtoExpert.new("rtsplua.expert.unmatched", "RTSP response without a matching request in capture",
                    expert.group.SEQUENCE, expert.severity.NOTE),
    unk_method = ProtoExpert.new("rtsplua.expert.unknown_method", "Method not defined by RFC 2326 / RFC 7826",
                    expert.group.PROTOCOL, expert.severity.NOTE),
    speed_bw   = ProtoExpert.new("rtsplua.expert.speed_bandwidth", "Speed and Bandwidth in one request (mutually exclusive, Ch.26 26.4.1.3)",
                    expert.group.PROTOCOL, expert.severity.WARN),
}
p_rtsp.experts = exr

-- tcp.stream lets us key request/response matching per TCP connection.
local f_tcp_stream = Field.new("tcp.stream")

-- State rebuilt on every (re)dissection pass (see p_rtsp.init):
local rtsp_reqs  = {}   -- "stream:requester:cseq" -> { frame=, method=, ts=, tmns= } (latest request)
local rtsp_match = {}   -- "frame:cseq"  -> { other=frame, method=, dt=, is_req=, tmns= }
local rtsp_il    = {}   -- "stream:chan" -> "rtp" | "rtcp"            (from Transport)
local rtsp_bound = {}   -- { {table, port, dissector}, ... }          (to undo on init)
local rtsp_bound_set = {}
local rtsp_streams = {}  -- tcp.stream -> true once RTSP has been decoded on it
local restore_ports      -- set in SECTION 14: re-adds the ports from the preferences

function p_rtsp.init()
    for _, b in ipairs(rtsp_bound) do pcall(function() b[1]:remove(b[2], b[3]) end) end
    -- A binding may have replaced a preference port (e.g. RTSP's 55554).
    if #rtsp_bound > 0 then restore_ports() end
    rtsp_streams = {}
    rtsp_reqs, rtsp_match, rtsp_il, rtsp_bound, rtsp_bound_set = {}, {}, {}, {}, {}
end

-- Target dissector for negotiated media ports, per preference.
-- Returns (dissector_for_even_port, dissector_for_odd_port, label).
local function media_targets()
    local m = p_rtsp.prefs.media
    if m == MEDIA_RTP then
        return Dissector.get("rtp"), Dissector.get("rtcp"), "RTP/RTCP"
    elseif m == MEDIA_CH10 then
        return p_udp.dissector, nil, "Chapter 10 UDP"
    elseif m == MEDIA_TMNS then
        return p_tmns.dissector, nil, "TmNS"
    end
    return nil, nil, nil
end

-- Bind "a" or "a-b" port spec on UDP. First port = media, second = control.
local function bind_ports(spec, tree, range)
    local d1, d2, label = media_targets()
    if not d1 or not spec then return end
    local a, b = spec:match("^(%d+)%-(%d+)$")
    a = tonumber(a or spec:match("^(%d+)$")); b = tonumber(b)
    local udp = DissectorTable.get("udp.port")
    local function bind(port, d, what)
        if not port or port == 0 or not d then return end
        local key = port .. "/" .. what
        if not rtsp_bound_set[key] then
            udp:add(port, d)
            rtsp_bound[#rtsp_bound + 1] = { udp, port, d }
            rtsp_bound_set[key] = true
        end
        tree:add(frs.bound, range, string.format("UDP %d -> %s", port, what)):set_generated()
    end
    bind(a, d1, label)
    if b and d2 then bind(b, d2, "RTCP") end
end

-- Chapter 26: bind the RTSPDataChannel port(s) of a TMNS/TMNSP transport to
-- the TmNS decoder. lower = "TCP" -> TCP data socket (back-to-back messages),
-- otherwise UDP datagrams (one message each).
local function bind_tmns_ports(spec, lower, tree, range, do_register)
    if not spec then return end
    local a, b = spec:match("^(%d+)%-?(%d*)$")
    local ports = { tonumber(a), tonumber(b) }
    local tcp = (lower == "TCP")
    local tbl = DissectorTable.get(tcp and "tcp.port" or "udp.port")
    local d   = tcp and p_tmns_tcp or p_tmns
    for _, port in ipairs(ports) do
        if port and port > 0 and port < 65536 then
            local key = port .. "/" .. (tcp and "tmns-tcp" or "tmns-udp")
            if do_register and not rtsp_bound_set[key] then
                tbl:add(port, d)
                rtsp_bound[#rtsp_bound + 1] = { tbl, port, d }
                rtsp_bound_set[key] = true
            end
            tree:add(frs.bound, range, string.format("%s %d -> TmNS RTSPDataChannel (Chapter 26)",
                tcp and "TCP" or "UDP", port)):set_generated()
        end
    end
end

-- Parse one Transport header value into the tree; returns list of spec tables.
local function parse_transport(tree, range, value)
    local specs = {}
    for raw_spec in value:gmatch("[^,]+") do
        -- Copy into a new local: Lua 5.5 makes for-loop variables read-only,
        -- so assigning to raw_spec itself would fail to compile there.
        local spec = raw_spec:gsub("^%s+", ""):gsub("%s+$", "")
        local st = tree:add(frs.tr_spec, range, spec)
        local t = { params = {} }
        local first = true
        for part in spec:gmatch("[^;]+") do
            if first then
                t.profile = part
                st:set_text("Transport spec: " .. part)
                first = false
            else
                local k, v = part:match("^%s*([%w_%-]+)%s*=%s*(.-)%s*$")
                k = (k or part:match("^%s*(.-)%s*$")):lower()
                t.params[k] = v or true
                if k == "unicast" or k == "multicast" then st:add(frs.tr_cast, range, k)
                elseif k == "destination" then st:add(frs.tr_dest, range, v or "")
                elseif k == "source" then st:add(frs.tr_src, range, v or "")
                elseif k == "client_port" then st:add(frs.tr_cport, range, v or "")
                elseif k == "server_port" then st:add(frs.tr_sport, range, v or "")
                elseif k == "port" then st:add(frs.tr_port, range, v or "")
                elseif k == "interleaved" then st:add(frs.tr_il, range, v or "")
                elseif k == "ttl" and tonumber(v) then st:add(frs.tr_ttl, range, tonumber(v))
                elseif k == "ssrc" then st:add(frs.tr_ssrc, range, v or "")
                elseif k == "mode" then st:add(frs.tr_mode, range, v or "")
                else st:add(frs.tr_param, range, part) end
            end
        end
        specs[#specs + 1] = t
    end
    return specs
end

-- Chapter 26 TmNS_Request_Defined_URI (section 26.4.1.4):
--   rtsp://host[:port]/TmNS/<version>/[<TmNSlist>/][<destIP>[:<port>]/][-l|-p/][-o|-c/][//<DSCP>]
-- TmNSlist tokens: &MDID  @PDID  #MeasurementID  (each N or A-B)
--                  >deliveryMDID  <deliveryPDID
-- A request with no TmNSlist asks for every MDID.
local TMNS_LIST = {
    ["&"] = { "u_mdid", "u_mdid_r", "MDID" }, ["@"] = { "u_pdid", "u_pdid_r", "PDID" },
    ["#"] = { "u_meas", "u_meas_r", "MeasID" },
    [">"] = { "u_dmdid", nil, "delivery MDID" }, ["<"] = { "u_dpdid", nil, "delivery PDID" },
}
local function parse_tmns_uri(tree, range, uri)
    local s, e = uri:lower():find("/tmns/", 1, true)
    if not s then return end
    local rest = uri:sub(e + 1)
    local ut = tree:add(frs.u_tree, range, uri:sub(s + 1))
    ut:set_text("TmNS request URI (Chapter 26): " .. uri:sub(s + 1))
    local dscp
    rest = rest:gsub("//(%d+)/?$", function(d) dscp = tonumber(d) return "" end)
    local first, asked = true, {}
    for seg in rest:gmatch("[^/]+") do
        if first then
            ut:add(frs.u_ver, range, seg)
            first = false
        elseif seg:match("^[&@#><]") then
            for sym, val in seg:gmatch("([&@#><])([^&@#><]*)") do
                local spec = TMNS_LIST[sym]
                local a, b = val:match("^(%w+)%-(%w+)$")
                if a and spec[2] and tonumber(a) and tonumber(b) then
                    ut:add(frs[spec[2]], range, val)
                    asked[#asked + 1] = spec[3] .. " " .. val
                elseif tonumber(val) and tonumber(val) < 2 ^ 32 then
                    ut:add(frs[spec[1]], range, tonumber(val))
                    asked[#asked + 1] = spec[3] .. " " .. val
                else
                    ut:add(frs.u_other, range, sym .. val)
                end
            end
        elseif seg == "-l" or seg == "-p" then
            ut:add(frs.u_play, range, seg == "-l" and "live (-l)" or "playback (-p)")
        elseif seg == "-o" or seg == "-c" then
            ut:add(frs.u_time, range, seg == "-o" and "original (-o)" or "current (-c)")
        elseif seg:match("^%d+%.%d+%.%d+%.%d+:?%d*$") or seg:match("^%[[%x:]+%]:?%d*$") then
            ut:add(frs.u_dest, range, seg)
        else
            ut:add(frs.u_other, range, seg)
        end
    end
    if dscp then ut:add(frs.u_dscp, range, dscp) end
    if #asked == 0 then ut:append_text(" [all MDIDs]") end
end

-- A Chapter 26 TmNS timestamp in a Range header is the 64-bit
-- MessageTimestamp written in decimal: seconds << 32 | nanoseconds. That
-- exceeds a double's 53 bits, so split it into 32-bit halves exactly.
local function ptp_decimal_to_nstime(str)
    if #str > 20 then return nil end
    local hi, lo = 0, 0
    for i = 1, #str do
        lo = lo * 10 + (str:byte(i) - 48)
        local carry = math.floor(lo / 2 ^ 32)
        lo = lo - carry * 2 ^ 32
        hi = hi * 10 + carry
    end
    if hi >= 2 ^ 32 then return nil end
    return NSTime(math.floor(hi), math.floor(lo))
end

-- Range header. Only ptp-clock (Chapter 26) is decoded further; npt/clock/smpte
-- ranges (RFC 2326) stay as text.
local function parse_range(tree, range, value)
    local a, b = value:match("^%s*ptp%-clock%s*=%s*(%w*)%s*%-%s*(%w*)")
    if not a then return end
    for i, tok in ipairs({ a, b }) do
        if tok:match("^%d+$") then
            local t = ptp_decimal_to_nstime(tok)
            if t then tree:add(i == 1 and frs.r_start or frs.r_end, range, t) end
        elseif tok ~= "" then
            tree:add(frs.r_token, range, (i == 1 and "start: " or "end: ") .. tok)
        end
    end
end

-- Does the data at off look like the start of an RTSP message?
-- Returns true for a complete, valid first line. If allow_partial is set
-- (we are on an RTSP port, or continuing a stream), a first line that is cut
-- off by the segment boundary but starts like RTSP also counts, so TCP
-- reassembly can collect the rest.
local function rtsp_looks_like(tvb, off, allow_partial)
    local n = math.min(tvb:len() - off, 512)
    if n < 1 then return false end
    local s = tvb(off, n):raw()
    local line = s:match("^([^\r\n]*)")
    local complete = s:find("[\r\n]") ~= nil
    if complete then
        if line:match("^RTSP/%d%.%d %d%d%d") then return true end
        local m = line:match("^([%u_]+) %S+ RTSP/%d%.%d$")
        -- On a connection already known to be RTSP (allow_partial), accept
        -- any method so unknown/extension requests and their replies decode.
        return m ~= nil and (RTSP_METHODS[m] == true or allow_partial == true)
    end
    if not allow_partial then return false end
    if ("RTSP/"):sub(1, #line) == line:sub(1, 5) and #line >= 4 then return true end
    local m = line:match("^([%u_]+) ")
    return m ~= nil and RTSP_METHODS[m] == true
end

-- Decode one interleaved '$' frame (4-byte header + data).
local function rtsp_interleaved(tvb, pinfo, tree, off, dlen, stream, ports)
    local chan = tvb(off + 1, 1):uint()
    local it = tree:add(p_rtsp, tvb(off, 4 + dlen))
    it:set_text(string.format("RTSP interleaved frame: channel %d, %d bytes", chan, dlen))
    add_ports(it, frs, ports)
    it:add(frs.il, tvb(off, 4 + dlen)):set_hidden()     -- filterable as rtsplua.interleaved
    it:add(frs.il_chan, tvb(off + 1, 1))
    it:add(frs.il_len, tvb(off + 2, 2))
    if dlen == 0 then return "$" .. chan end
    local sub = tvb(off + 4, dlen):tvb()
    -- Which dissector? Transport "interleaved=a-b" tells us; even = media.
    local kind = rtsp_il[stream .. ":" .. chan] or ((chan % 2 == 0) and "rtp" or "rtcp")
    local d1, d2 = media_targets()
    local d = (kind == "rtp") and d1 or d2
    if d then
        local ok = pcall(function() d:call(sub, pinfo, it) end)
        if not ok then it:add(frs.il_data, tvb(off + 4, dlen)) end
    else
        it:add(frs.il_data, tvb(off + 4, dlen))
    end
    return string.format("$%d(%d)", chan, dlen)
end

-- Decode one complete RTSP text message: headers [off, off+hlen) + body.
local function rtsp_message(tvb, pinfo, tree, off, hlen, blen, stream, ports)
    local hdr = tvb(off, hlen):raw()
    local mt = tree:add(p_rtsp, tvb(off, hlen + blen))
    add_ports(mt, frs, ports)

    -- Walk lines keeping byte offsets for accurate highlighting.
    local lines, pos = {}, 1
    while pos <= #hdr do
        local e = hdr:find("\n", pos, true) or #hdr
        local raw = hdr:sub(pos, e)
        local text = raw:gsub("\r?\n$", "")
        if #text > 0 then lines[#lines + 1] = { text = text, off = off + pos - 1, len = #text } end
        pos = e + 1
    end
    if #lines == 0 then return nil end

    local first = lines[1]
    local frange = tvb(first.off, first.len)
    local is_req, method, status, info, is_tmns
    local ver, code, reason = first.text:match("^(RTSP/%d%.%d) (%d%d%d) ?(.*)$")
    if ver then
        status = tonumber(code)
        local st = mt:add(frs.resp_line, frange, first.text)
        st:add(frs.version, frange, ver)
        st:add(frs.status, frange, status)
        st:add(frs.reason, frange, reason)
        if status >= 400 then st:add_proto_expert_info(exr.err_status, string.format("%d %s", status, reason)) end
        info = string.format("Reply: %d %s", status, reason)
    else
        local m, uri, v = first.text:match("^([%u_]+) (%S+) (RTSP/%d%.%d)$")
        if not m then
            mt:add(frs.header, frange, first.text):append_text(" (unrecognised start line)")
            return "RTSP ?"
        end
        is_req, method = true, m
        -- Chapter 26 request URLs are rtsp://host[:port]/TmNS/1.0/...
        is_tmns = uri:lower():find("/tmns/", 1, true) ~= nil
        local rt = mt:add(frs.req_line, frange, first.text)
        local mi_ = rt:add(frs.method, frange, m); rt:add(frs.uri, frange, uri); rt:add(frs.version, frange, v)
        if not RTSP_METHODS[m] then mi_:add_proto_expert_info(exr.unk_method) end
        if is_tmns then parse_tmns_uri(rt, frange, uri) end
        info = m .. " " .. uri
    end

    -- Headers.
    local cseq, ctype, specs, session, has_speed, has_bw
    for i = 2, #lines do
        local L = lines[i]
        local r = tvb(L.off, L.len)
        local name, value = L.text:match("^([^:]+):%s*(.-)%s*$")
        local ht = mt:add(frs.header, r, L.text)
        if name then
            local n = name:lower()
            if n == "cseq" and tonumber(value) then
                cseq = tonumber(value); ht:add(frs.cseq, r, cseq)
            elseif n == "session" then
                local id, to = value:match("^([^;]+);%s*timeout=(%d+)")
                session = id or value
                ht:add(frs.session, r, session)
                if to then ht:add(frs.sess_to, r, tonumber(to)) end
            elseif n == "content-type" then
                ctype = value:lower(); ht:add(frs.ctype, r, value)
            elseif n == "content-length" and tonumber(value) then
                ht:add(frs.clen, r, tonumber(value))
            elseif n == "range" then
                parse_range(ht:add(frs.range, r, value), r, value)
            elseif n == "speed" then
                has_speed = ht
                if tonumber(value) then ht:add(frs.speed, r, tonumber(value)) end
            elseif n == "bandwidth" then
                has_bw = true
                if value:match("^%d+$") and #value < 16 then ht:add(frs.bandwidth, r, UInt64(tonumber(value))) end
            elseif n == "rtp-info" then ht:add(frs.rtpinfo, r, value)
            elseif n == "public" or n == "allow" then
                for pm in value:gmatch("[^,%s]+") do ht:add(frs.public, r, pm) end
            elseif n == "transport" then
                local tt = ht:add(frs.transport, r, value)
                specs = parse_transport(tt, r, value)
                specs.range, specs.tree = r, tt
            end
        end
    end
    if not cseq then mt:add_proto_expert_info(exr.no_cseq) end
    if has_speed and has_bw and is_req then has_speed:add_proto_expert_info(exr.speed_bw) end

    -- Request/response matching (computed on the first pass, replayed later).
    if cseq then
        local fkey = pinfo.number .. ":" .. cseq
        if not pinfo.visited then
            -- Each side numbers its own requests (a server may send
            -- GET_PARAMETER, ANNOUNCE, PLAY_NOTIFY ... to the client), so key
            -- by who sent the request: a response travels the other way.
            if is_req then
                local skey = stream .. ":" .. tostring(pinfo.src) .. ":" .. pinfo.src_port .. ":" .. cseq
                rtsp_reqs[skey] = { frame = pinfo.number, method = method, ts = pinfo.abs_ts, tmns = is_tmns }
            else
                local skey = stream .. ":" .. tostring(pinfo.dst) .. ":" .. pinfo.dst_port .. ":" .. cseq
                local rq = rtsp_reqs[skey]
                if rq then
                    rtsp_match[fkey] = { other = rq.frame, method = rq.method, dt = math.floor((pinfo.abs_ts - rq.ts) * 1e6 + 0.5) / 1e6, is_req = false, tmns = rq.tmns }
                    rtsp_match[rq.frame .. ":" .. cseq] = { other = pinfo.number, method = rq.method, is_req = true }
                    rtsp_reqs[skey] = nil   -- answered; a stray duplicate reply is reported unmatched
                end
            end
        end
        local mi = rtsp_match[fkey]
        if mi and mi.is_req then
            mt:add(frs.resp_in, tvb(off, 0), mi.other):set_generated()
        elseif mi then
            mt:add(frs.req_in, tvb(off, 0), mi.other):set_generated()
            mt:add(frs.req_meth, tvb(off, 0), mi.method):set_generated()
            mt:add(frs.rtime, tvb(off, 0), mi.dt):set_generated()
            method = mi.method
            is_tmns = is_tmns or mi.tmns
            info = info .. " (" .. mi.method .. ")"
        elseif not is_req then
            mt:add_proto_expert_info(exr.no_resp)
        end
    end

    -- Chapter 26 TMNS/TMNSP transports: bind the data channel to TmNS. Done
    -- for the SETUP request too, because with TCP the sink announces the port
    -- it listens on (client_port) and the source connects to it.
    local setup_ok = specs and ((is_req and method == "SETUP") or
        (not is_req and status and status >= 200 and status < 300 and (method == "SETUP" or method == nil)))
    if setup_ok then
        for _, sp in ipairs(specs) do
            local prof = (sp.profile or ""):upper()
            local lower = prof:match("^TMNS/TMNSP/(%u+)")
            if prof:match("^TMNS/TMNSP") then
                sp.tmns, is_tmns = true, true
                local p = sp.params
                for _, k in ipairs({ "client_port", "server_port", "port" }) do
                    if type(p[k]) == "string" then
                        bind_tmns_ports(p[k], lower or "UDP", specs.tree, specs.range, not pinfo.visited)
                    end
                end
            end
        end
    end

    -- A successful SETUP reply fixes the transport: bind media ports and
    -- remember interleaved channel numbers for this TCP stream.
    if specs and not is_req and status and status >= 200 and status < 300
       and (method == "SETUP" or method == nil) then
        for _, sp in ipairs(specs) do
            local p = sp.params
            if sp.tmns then
                -- already handled above (Chapter 26 data channel)
            elseif type(p.interleaved) == "string" then
                local a, b = p.interleaved:match("^(%d+)%-?(%d*)$")
                if a then
                    rtsp_il[stream .. ":" .. a] = "rtp"
                    if b ~= "" then rtsp_il[stream .. ":" .. b] = "rtcp" end
                end
            elseif not pinfo.visited then
                bind_ports(type(p.client_port) == "string" and p.client_port or nil, specs.tree, specs.range)
                bind_ports(type(p.server_port) == "string" and p.server_port or nil, specs.tree, specs.range)
                bind_ports(type(p.port) == "string" and p.port or nil, specs.tree, specs.range)
            end
        end
    end

    -- Any TMNS/TMNSP transport (not only in SETUP) also marks Chapter 26.
    if specs and not is_tmns then
        for _, sp in ipairs(specs) do
            if (sp.profile or ""):upper():match("^TMNS/TMNSP") then is_tmns = true end
        end
    end
    if is_tmns then mt:add(frs.tmns, tvb(off, 0), true):set_generated() end

    -- Body.
    if blen > 0 then
        local bo = off + hlen
        local bt = mt:add(frs.body, tvb(bo, blen))
        bt:set_text(string.format("Message body (%d bytes%s)", blen, ctype and (", " .. ctype) or ""))
        local sdp = Dissector.get("sdp")
        if ctype and ctype:find("application/sdp", 1, true) and sdp then
            local saved = tostring(pinfo.cols.info)
            pcall(function() sdp:call(tvb(bo, blen):tvb(), pinfo, bt) end)
            pinfo.cols.info = saved
        elseif ctype and ctype:find("^text/") then
            local body, p2 = tvb(bo, blen):raw(), 1
            while p2 <= #body do
                local e = body:find("\n", p2, true) or #body
                local ln = body:sub(p2, e):gsub("\r?\n$", "")
                if #ln > 0 then bt:add(frs.body_line, tvb(bo + p2 - 1, #ln), (ln:gsub("[%c\128-\255]", "."))) end
                p2 = e + 1
            end
        end
    end

    mt:append_text(": " .. info)
    return info
end

-- Main entry: a TCP payload that may hold several RTSP messages and/or
-- interleaved frames, or only part of one (then ask TCP for more data).
function p_rtsp.dissector(tvb, pinfo, tree)
    local len = tvb:len()
    if len == 0 then return 0 end
    if tvb(0, 1):uint() ~= 0x24 and not rtsp_looks_like(tvb, 0, true) then return 0 end
    pinfo.cols.protocol = "RTSP"
    local fs = f_tcp_stream()
    local stream = fs and fs.value or 0
    rtsp_streams[stream] = true
    local ports = get_ports(pinfo)
    local off, infos = 0, {}
    while off < len do
        local rem = len - off
        if tvb(off, 1):uint() == 0x24 then
            -- '$' interleaved frame
            if rem < 4 then
                pinfo.desegment_offset, pinfo.desegment_len = off, DESEGMENT_ONE_MORE_SEGMENT
                break
            end
            local dlen = tvb(off + 2, 2):uint()
            if rem < 4 + dlen then
                pinfo.desegment_offset, pinfo.desegment_len = off, 4 + dlen - rem
                break
            end
            infos[#infos + 1] = rtsp_interleaved(tvb, pinfo, tree, off, dlen, stream, ports)
            off = off + 4 + dlen
        elseif rtsp_looks_like(tvb, off, true) then
            -- Find the blank line ending the headers.
            local s = tvb(off, math.min(rem, 65535)):raw()
            local e, sep = s:find("\r\n\r\n", 1, true), 4
            if not e then e, sep = s:find("\n\n", 1, true), 2 end
            if not e then
                pinfo.desegment_offset, pinfo.desegment_len = off, DESEGMENT_ONE_MORE_SEGMENT
                break
            end
            local hlen = e - 1 + sep
            local cl = tonumber(s:sub(1, hlen):lower():match("\ncontent%-length:%s*(%d+)")) or 0
            if rem < hlen + cl then
                pinfo.desegment_offset, pinfo.desegment_len = off, hlen + cl - rem
                break
            end
            infos[#infos + 1] = rtsp_message(tvb, pinfo, tree, off, hlen, cl, stream, ports) or "?"
            off = off + hlen + cl
        else
            local ct = tree:add(p_rtsp, tvb(off, rem))
            ct:append_text(" (continuation / unrecognised data)")
            add_ports(ct, frs, ports)
            break
        end
    end
    if #infos > 0 then
        start_info(pinfo, ports)
        pinfo.cols.info:append(table.concat(infos, ", "))
    end
    pinfo.cols.protocol = "RTSP"   -- interleaved payload dissectors may change it
    return len
end

rtsp_takeover = function(tvb, pinfo, tree)
    local fs = f_tcp_stream()
    local known = fs and rtsp_streams[fs.value] or false
    if not (rtsp_looks_like(tvb, 0, known) or (known and tvb(0, 1):uint() == 0x24)) then return nil end
    return p_rtsp.dissector(tvb, pinfo, tree)
end

local function rtsp_heuristic(tvb, pinfo, tree)
    if not p_rtsp.prefs.heuristic or tvb:len() < 8 then return false end
    if not rtsp_looks_like(tvb, 0) then return false end
    pinfo.conversation = p_rtsp
    p_rtsp.dissector(tvb, pinfo, tree)
    return true
end

--------------------------------------------------------------------------------
-- SECTION 14: Registration
--------------------------------------------------------------------------------
local udp_table = DissectorTable.get("udp.port")
local tcp_table = DissectorTable.get("tcp.port")

-- Keep track of currently registered ports so preference changes can move them.
local reg = { ch10_udp = 0, ch10_tcp = 0, tmns_udp = 0, tmns_tcp = 0 }

local function reregister(tbl, key, port, proto)
    if reg[key] ~= 0 then tbl:remove(reg[key], proto) end
    if port ~= 0 then tbl:add(port, proto) end
    reg[key] = port
end

local function apply_ports()
    reregister(udp_table, "ch10_udp", p_udp.prefs.udp_port, p_udp)
    reregister(tcp_table, "ch10_tcp", p_udp.prefs.tcp_port, p_tcp)
    reregister(udp_table, "tmns_udp", p_tmns.prefs.udp_port, p_tmns)
    reregister(tcp_table, "tmns_tcp", p_tmns.prefs.tcp_port, p_tmns_tcp)
end
-- RTSP: a port range preference. Parse "554,8554,9000-9002" ourselves so we
-- can remove exactly what we added when the preference changes.
-- Ports Wireshark's built-in RTSP dissector registers for itself. Adding ours
-- replaces it there; a port taken out of our preference is handed back to it.
local BUILTIN_RTSP_PORTS = { [554] = true, [8554] = true, [7236] = true }
local rtsp_ports_reg = {}
local function apply_rtsp_ports()
    local ok, builtin = pcall(Dissector.get, "rtsp")
    if not ok then builtin = nil end
    for _, port in ipairs(rtsp_ports_reg) do
        tcp_table:remove(port, p_rtsp)
        if builtin and BUILTIN_RTSP_PORTS[port] then tcp_table:add(port, builtin) end
    end
    rtsp_ports_reg = {}
    for item in tostring(p_rtsp.prefs.tcp_ports or ""):gmatch("[^,%s]+") do
        local a, b = item:match("^(%d+)%-(%d+)$")
        a, b = tonumber(a or item), tonumber(b or item)
        if a and b and b - a < 1024 then
            for port = a, b do
                if port > 0 and port < 65536 then
                    tcp_table:add(port, p_rtsp)
                    rtsp_ports_reg[#rtsp_ports_reg + 1] = port
                end
            end
        end
    end
end

restore_ports = function()
    apply_ports()
    apply_rtsp_ports()
end

p_udp.prefs_changed  = apply_ports
p_tmns.prefs_changed = apply_ports
p_rtsp.prefs_changed = apply_rtsp_ports
apply_ports()
apply_rtsp_ports()

-- "Decode As..." entries for every transport.
udp_table:add_for_decode_as(p_udp)
udp_table:add_for_decode_as(p_tmns)
udp_table:add_for_decode_as(p_rfnm)
udp_table:add_for_decode_as(p_ch11)
tcp_table:add_for_decode_as(p_tcp)
tcp_table:add_for_decode_as(p_tmns_tcp)
tcp_table:add_for_decode_as(p_rtsp)

-- Heuristics. TmNS is tried first: its check (length == datagram length,
-- version nibble 1) is very specific, as is the Ch10 checksum check.
p_tmns:register_heuristic("udp", tmns_heuristic)
p_udp:register_heuristic("udp", ch10udp_heuristic)
p_rtsp:register_heuristic("tcp", rtsp_heuristic)
p_tmns_tcp:register_heuristic("tcp", tmns_tcp_heuristic)

-- Link-layer registration for frames produced by the .ch10 file reader.
if WTAP_ENCAP then
    DissectorTable.get("wtap_encap"):add(WTAP_ENCAP, p_file)
end

-- End of irig106.lua
