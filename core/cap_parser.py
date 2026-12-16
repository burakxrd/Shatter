"""
cap_parser.py — Scapy-based .cap/.pcap/.pcapng → hashcat hc22000 converter.

Parses WPA/WPA2/WPA3-Transition 4-way EAPOL handshakes from capture files
and outputs hash lines in hashcat mode 22000 format:

  WPA*02*MIC*MAC_AP*MAC_STA*ESSID_HEX*NONCE_AP*EAPOL*MESSAGEPAIR

02 is hashcat's line type for an EAPOL handshake (01 is a PMKID line). The
key descriptor version (1 = HMAC-MD5/RC4 for WPA1, 2 = HMAC-SHA1/AES for
WPA2, 3 = AES-128-CMAC for 802.11w / WPA3-Transition) is not written in the
line: hashcat reads it from the Key Info field of the EAPOL frame.

Scapy is imported lazily (only when a .cap file is actually parsed)
to avoid triggering Npcap/WinPcap UAC prompts on every program launch.
"""

import os
import struct

from core.result import ParseResult


# ──────────────────────────────────────────────────────────────────────
#  EAPOL key frame parsing
# ──────────────────────────────────────────────────────────────────────

def _parse_eapol_key(raw_bytes: bytes) -> dict | None:
    """Parse an EAPOL-Key frame and extract handshake fields.

    Layout (after EAPOL header ver+type+len = 4 bytes):
      [0]     Descriptor type
      [1:3]   Key Info
      [3:5]   Key Length
      [5:13]  Replay Counter
      [13:45] Nonce (32 bytes)
      [45:61] Key IV
      [61:69] Key RSC
      [69:77] Key ID
      [77:93] MIC (16 bytes)
      [93:95] Key Data Length
    """
    if len(raw_bytes) < 95:
        return None

    key_info = struct.unpack(">H", raw_bytes[1:3])[0]
    replay_counter = raw_bytes[5:13]
    nonce = raw_bytes[13:45]
    mic = raw_bytes[77:93]
    key_data_len = struct.unpack(">H", raw_bytes[93:95])[0]

    # Key descriptor version: 01=HMAC-MD5, 02=HMAC-SHA1, 03=AES-128-CMAC
    key_ver = key_info & 0x0007

    # Exact EAPOL frame length (for truncating Ethernet padding)
    # = EAPOL header (4) + Key Descriptor header (95) + Key Data
    total_eapol_len = 4 + 95 + key_data_len

    is_pairwise = bool(key_info & 0x0008)
    has_install = bool(key_info & 0x0040)
    has_ack = bool(key_info & 0x0080)
    has_mic = bool(key_info & 0x0100)
    has_secure = bool(key_info & 0x0200)

    if not is_pairwise:
        return None

    # Identify which of the 4-way handshake messages this is
    if has_ack and not has_mic:
        msg_num = 1
    elif not has_ack and has_mic and not has_secure:
        msg_num = 2
    elif has_ack and has_mic and has_install:
        msg_num = 3
    elif not has_ack and has_mic:
        msg_num = 4
    else:
        return None

    return {
        "msg_num": msg_num,
        "nonce": nonce,
        "mic": mic,
        "key_ver": key_ver,
        "replay_counter": replay_counter,
        "total_eapol_len": total_eapol_len,
    }


# ──────────────────────────────────────────────────────────────────────
#  Dot11 helpers
# ──────────────────────────────────────────────────────────────────────

def _get_essid(pkt, Dot11Elt) -> str | None:
    """Extract ESSID from a Beacon or Probe Response frame."""
    elt = pkt.getlayer(Dot11Elt)
    while elt:
        if elt.ID == 0:  # SSID tag
            try:
                return elt.info.decode("utf-8", errors="replace")
            except Exception:
                return None
        elt = elt.payload.getlayer(Dot11Elt)
    return None


def _get_direction(dot11) -> tuple[str, str] | None:
    """Determine (mac_ap, mac_sta) from Dot11 frame flags.

    Returns None if direction cannot be determined or MACs are invalid.
    """
    to_ds = dot11.FCfield.to_DS if hasattr(dot11.FCfield, "to_DS") else (dot11.FCfield & 0x1)
    from_ds = dot11.FCfield.from_DS if hasattr(dot11.FCfield, "from_DS") else (dot11.FCfield & 0x2)

    if to_ds and not from_ds:
        mac_ap, mac_sta = dot11.addr1, dot11.addr2
    elif from_ds and not to_ds:
        mac_ap, mac_sta = dot11.addr2, dot11.addr1
    else:
        return None

    # Validate: must be standard 17-char MAC strings (aa:bb:cc:dd:ee:ff)
    if not mac_ap or not isinstance(mac_ap, str) or len(mac_ap) != 17:
        return None
    if not mac_sta or not isinstance(mac_sta, str) or len(mac_sta) != 17:
        return None

    return mac_ap.lower(), mac_sta.lower()


# ──────────────────────────────────────────────────────────────────────
#  Scapy lazy loader
# ──────────────────────────────────────────────────────────────────────

def _load_scapy():
    """Lazy-load scapy with Npcap/WinPcap disabled.

    Returns (PcapReader, Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt, EAPOL).
    """
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy.loading").setLevel(logging.ERROR)

    # Block Npcap/WinPcap before scapy touches it
    os.environ["SCAPY_USE_LIBPCAP"] = "0"

    from scapy.config import conf
    conf.use_pcap = False
    conf.use_dnet = False
    conf.use_npcap = False

    from scapy.utils import PcapReader
    from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt
    from scapy.layers.eap import EAPOL

    return PcapReader, Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt, EAPOL


# ──────────────────────────────────────────────────────────────────────
#  Main parser — single-pass PCAP reader
# ──────────────────────────────────────────────────────────────────────

def parse_cap_to_hc22000(filepath: str) -> list[str]:
    """Parse a .cap/.pcap/.pcapng file and return hc22000 hash lines.

    Single-pass design: collects ESSIDs and EAPOL messages in one read,
    then matches handshake pairs and builds hash lines.
    """
    PcapReader, Dot11, Dot11Beacon, Dot11ProbeResp, Dot11Elt, EAPOL = _load_scapy()

    essid_map: dict[str, str] = {}   # bssid → essid
    eapol_msgs: list[dict] = []

    # ── Single pass: collect ESSIDs + EAPOL messages together ──
    with PcapReader(filepath) as pcap:
        for i, pkt in enumerate(pcap):
            dot11 = pkt.getlayer(Dot11)
            if not dot11:
                continue

            # Beacon / Probe Response → extract ESSID
            if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
                bssid = dot11.addr3
                if bssid:
                    bssid_lower = bssid.lower()
                    # Skip if we already know this BSSID (avoids re-parsing
                    # thousands of beacon frames for the same AP)
                    if bssid_lower not in essid_map:
                        essid = _get_essid(pkt, Dot11Elt)
                        if essid:
                            essid_map[bssid_lower] = essid
                continue

            # EAPOL key message → extract handshake data
            if not pkt.haslayer(EAPOL):
                continue

            direction = _get_direction(dot11)
            if not direction:
                continue
            mac_ap, mac_sta = direction

            eapol_layer = pkt.getlayer(EAPOL)
            eapol_raw = bytes(eapol_layer)
            key_data = eapol_raw[4:] if len(eapol_raw) > 4 else b""

            parsed = _parse_eapol_key(key_data)
            if not parsed:
                continue

            # Truncate padding: Scapy may include Ethernet trailer bytes
            # that would cause hashcat to reject the hash as malformed.
            eapol_trimmed = eapol_raw[:parsed["total_eapol_len"]]

            parsed["mac_ap"] = mac_ap
            parsed["mac_sta"] = mac_sta
            parsed["eapol_raw"] = eapol_trimmed
            parsed["pkt_index"] = i
            eapol_msgs.append(parsed)

    # ── Match handshake pairs and build hc22000 lines ──
    return _build_hc22000_lines(eapol_msgs, essid_map)


def _build_hc22000_lines(
    eapol_msgs: list[dict],
    essid_map: dict[str, str],
) -> list[str]:
    """Match M1/M3 + M2 pairs and emit hc22000 hash lines."""
    results: list[str] = []
    seen: set[str] = set()

    # Group messages by AP+STA pair
    pairs: dict[tuple[str, str], list[dict]] = {}
    for msg in eapol_msgs:
        key = (msg["mac_ap"], msg["mac_sta"])
        pairs.setdefault(key, []).append(msg)

    for (mac_ap, mac_sta), msgs in pairs.items():
        essid = essid_map.get(mac_ap, "")

        m1_m3 = [m for m in msgs if m["msg_num"] in (1, 3)]
        m2_list = [m for m in msgs if m["msg_num"] == 2]

        for m2 in m2_list:
            # Find the closest M1/M3 that precedes this M2 AND shares
            # the same Replay Counter.  Without this check, a retransmitted
            # M1 (with a new Anonce) could be incorrectly paired with an
            # M2 that was actually a response to the *original* M1,
            # producing a hash that hashcat can never crack.
            best = None
            for m in m1_m3:
                if (m["pkt_index"] < m2["pkt_index"]
                        and m["replay_counter"] == m2["replay_counter"]):
                    if best is None or m["pkt_index"] > best["pkt_index"]:
                        best = m
            # The AP's M3 that follows this M2 (replay counter one higher).
            # The AP sends it only after checking the M2's MIC against its
            # ANonce, so it pairs with the M2 when no M1 was seen, and also
            # when the captured M1 carries another ANonce (an M1 from another
            # attempt): then both lines are written and hashcat finds the one
            # that cracks.
            rc_next = ((int.from_bytes(m2["replay_counter"], "big") + 1) % (1 << 64)).to_bytes(8, "big")
            m3s = [m for m in msgs if m["msg_num"] == 3 and m["replay_counter"] == rc_next]
            m3 = min(m3s, key=lambda m: abs(m["pkt_index"] - m2["pkt_index"])) if m3s else None

            partners = [best] if best is not None else []
            if m3 is not None and (best is None or m3["nonce"] != best["nonce"]):
                partners.append(m3)

            for partner in partners:
                line = _hc22000_line(m2, partner, mac_ap, mac_sta, essid)
                dedup_key = f"{mac_ap}-{mac_sta}-{partner['nonce'].hex()}"
                if dedup_key not in seen:
                    seen.add(dedup_key)
                    results.append(line)

    return results


def _hc22000_line(m2: dict, partner: dict, mac_ap: str, mac_sta: str, essid: str) -> str:
    """One hashcat 22000 EAPOL line: the M2's MIC and frame, and the ANonce
    of the AP message it is paired with (M1 or M3)."""
    # Zero MIC in EAPOL frame copy for hashcat
    eapol_frame = bytearray(m2["eapol_raw"])
    mic_offset = 4 + 77  # EAPOL hdr (4) + offset to MIC field (77)
    if len(eapol_frame) > mic_offset + 16:
        eapol_frame[mic_offset:mic_offset + 16] = b"\x00" * 16

    # Message pair: 0 = M1+M2, 2 = M2+M3 (EAPOL frame from the M2 in both)
    mp = 0 if partner["msg_num"] == 1 else 2

    mac_ap_hex = mac_ap.replace(":", "")
    mac_sta_hex = mac_sta.replace(":", "")
    essid_hex = essid.encode("utf-8").hex()

    return (
        f"WPA*02*{m2['mic'].hex()}*{mac_ap_hex}*{mac_sta_hex}"
        f"*{essid_hex}*{partner['nonce'].hex()}*{bytes(eapol_frame).hex()}*{mp:02x}"
    )


# ──────────────────────────────────────────────────────────────────────
#  Convenience wrapper
# ──────────────────────────────────────────────────────────────────────

def cap_to_hc22000_string(filepath: str) -> ParseResult:
    """Parse a capture file and return hash lines or an error."""
    try:
        hashes = parse_cap_to_hc22000(filepath)
        if not hashes:
            return ParseResult(error="No WPA/WPA2 handshake found in capture file.")
        return ParseResult(data="\n".join(hashes))
    except Exception as e:
        return ParseResult(error=f"Failed to parse capture file: {e}")
