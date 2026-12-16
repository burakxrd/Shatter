"""tests/test_cap_parser.py — WPA handshake captures to hashcat 22000 lines.

The captures are built here with scapy from a handshake whose passphrase is
known, and every line the parser emits is checked the way hashcat would
crack it: the MIC in the line must be the one the passphrase gives for the
EAPOL frame in the line. A line that fails that check can never be cracked,
whatever wordlist is used.
"""

import hashlib
import hmac
import struct

import pytest

from core import cap_parser

pytest.importorskip("scapy")

PASS = "correct horse"
SSID = "ShatterLab"
AP = "02:00:00:00:00:01"
STA = "02:00:00:00:00:02"

ANONCE = bytes(range(32))
SNONCE = bytes(range(100, 132))
RSN_IE = bytes.fromhex("30140100000fac040100000fac040100000fac020000")

PAIRWISE, INSTALL, ACK, MIC, SECURE = 0x0008, 0x0040, 0x0080, 0x0100, 0x0200


# ── Handshake crypto (IEEE 802.11i), standard library only ──────────────

def _ptk_kck(passphrase: str, ssid: str, ap: str, sta: str, anonce: bytes, snonce: bytes) -> bytes:
    pmk = hashlib.pbkdf2_hmac("sha1", passphrase.encode(), ssid.encode(), 4096, 32)
    aa, spa = bytes.fromhex(ap.replace(":", "")), bytes.fromhex(sta.replace(":", ""))
    data = min(aa, spa) + max(aa, spa) + min(anonce, snonce) + max(anonce, snonce)
    out = b""
    for i in range(4):
        out += hmac.new(pmk, b"Pairwise key expansion\x00" + data + bytes([i]), hashlib.sha1).digest()
    return out[:16]


def _mic(kck: bytes, key_ver: int, eapol: bytes) -> bytes:
    digest = hashlib.md5 if key_ver == 1 else hashlib.sha1
    return hmac.new(kck, eapol, digest).digest()[:16]


def _eapol(key_info: int, replay: int, nonce: bytes, key_data: bytes = b"",
           key_ver: int = 2, mic: bytes = b"\x00" * 16) -> bytes:
    desc_type = 0xFE if key_ver == 1 else 0x02
    body = (bytes([desc_type]) + struct.pack(">HH", key_info | key_ver, 16)
            + struct.pack(">Q", replay) + nonce + b"\x00" * (16 + 8 + 8)
            + mic + struct.pack(">H", len(key_data)) + key_data)
    return bytes([1, 3]) + struct.pack(">H", len(body)) + body


def _signed_eapol(key_info, replay, nonce, key_data=b"", key_ver=2, passphrase=PASS,
                  anonce=ANONCE, snonce=SNONCE):
    unsigned = _eapol(key_info, replay, nonce, key_data, key_ver)
    kck = _ptk_kck(passphrase, SSID, AP, STA, anonce, snonce)
    return _eapol(key_info, replay, nonce, key_data, key_ver, _mic(kck, key_ver, unsigned))


# ── Capture building ────────────────────────────────────────────────────

def _frames(*steps):
    """steps: ('beacon',) or (direction, eapol_bytes[, padding])."""
    from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt
    from scapy.layers.l2 import LLC, SNAP
    from scapy.packet import Raw
    pkts = []
    for step in steps:
        if step[0] == "beacon":
            pkts.append(Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=AP, addr3=AP)
                        / Dot11Beacon() / Dot11Elt(ID=0, info=SSID.encode()))
            continue
        direction, eapol = step[0], step[1]
        padding = step[2] if len(step) > 2 else b""
        if direction == "ap":      # AP -> STA: from-DS
            dot11 = Dot11(type=2, subtype=0, FCfield=0x02, addr1=STA, addr2=AP, addr3=AP)
        else:                      # STA -> AP: to-DS
            dot11 = Dot11(type=2, subtype=0, FCfield=0x01, addr1=AP, addr2=STA, addr3=AP)
        pkts.append(dot11 / LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0, code=0x888E)
                    / Raw(eapol + padding))
    return pkts


def _capture(tmp_path, *steps):
    from scapy.utils import wrpcap
    path = tmp_path / "handshake.pcap"
    wrpcap(str(path), _frames(*steps), linktype=105)   # DLT_IEEE802_11
    return str(path)


def _m1(replay=1, anonce=ANONCE, key_ver=2):
    return ("ap", _eapol(PAIRWISE | ACK, replay, anonce, key_ver=key_ver))


def _m2(replay=1, anonce=ANONCE, key_ver=2, passphrase=PASS, padding=b""):
    return ("sta", _signed_eapol(PAIRWISE | MIC, replay, SNONCE, RSN_IE, key_ver,
                                 passphrase, anonce=anonce), padding)


def _m3(replay=2, anonce=ANONCE, key_ver=2):
    return ("ap", _signed_eapol(PAIRWISE | INSTALL | ACK | MIC | SECURE, replay, anonce,
                                key_ver=key_ver, anonce=anonce))


def _m4(replay=2, key_ver=2):
    return ("sta", _signed_eapol(PAIRWISE | MIC | SECURE, replay, b"\x00" * 32, key_ver=key_ver))


# ── What hashcat does with a line ──────────────────────────────────────

def _fields(line: str) -> list[str]:
    parts = line.split("*")
    assert len(parts) == 9 and parts[0] == "WPA", line
    return parts


def _cracks(line: str, passphrase: str) -> bool:
    _, _, mic, ap, sta, essid, anonce, eapol, _ = _fields(line)
    eapol_b = bytes.fromhex(eapol)
    key_ver = struct.unpack(">H", eapol_b[5:7])[0] & 0x7
    snonce = eapol_b[4 + 13:4 + 45]
    fmt = lambda h: ":".join(h[i:i + 2] for i in range(0, 12, 2))
    kck = _ptk_kck(passphrase, bytes.fromhex(essid).decode(), fmt(ap), fmt(sta),
                   bytes.fromhex(anonce), snonce)
    return _mic(kck, key_ver, eapol_b).hex() == mic


# ── Tests ───────────────────────────────────────────────────────────────

def test_wpa2_m1_m2_gives_one_crackable_line(tmp_path):
    lines = cap_parser.parse_cap_to_hc22000(_capture(tmp_path, ("beacon",), _m1(), _m2()))
    assert len(lines) == 1
    f = _fields(lines[0])
    assert f[1] == "02"                                   # EAPOL line type
    assert f[3] == AP.replace(":", "") and f[4] == STA.replace(":", "")
    assert bytes.fromhex(f[5]).decode() == SSID
    assert f[6] == ANONCE.hex()
    assert f[8] == "00"                                   # M1 + M2
    eapol = bytes.fromhex(f[7])
    assert eapol[4 + 77:4 + 93] == b"\x00" * 16           # MIC zeroed in the frame
    assert _cracks(lines[0], PASS)
    assert not _cracks(lines[0], "wrong guess")


def test_padding_after_the_eapol_frame_is_cut(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m1(), _m2(padding=b"\x00" * 6))
    [line] = cap_parser.parse_cap_to_hc22000(path)
    eapol = bytes.fromhex(_fields(line)[7])
    assert len(eapol) == 4 + 95 + len(RSN_IE)
    assert _cracks(line, PASS)


def test_retransmitted_m1_does_not_steal_the_m2(tmp_path):
    """M2 answers the M1 with its replay counter, not the newest M1."""
    other_anonce = bytes(range(200, 232))
    path = _capture(tmp_path, ("beacon",), _m1(replay=1), _m1(replay=2, anonce=other_anonce),
                    _m2(replay=1))
    [line] = cap_parser.parse_cap_to_hc22000(path)
    assert _fields(line)[6] == ANONCE.hex()
    assert _cracks(line, PASS)


def test_m2_with_no_matching_m1_gives_nothing(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m1(replay=5), _m2(replay=1))
    assert cap_parser.parse_cap_to_hc22000(path) == []


def test_full_handshake_gives_one_line(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m1(), _m2(), _m3(), _m4())
    [line] = cap_parser.parse_cap_to_hc22000(path)
    assert _fields(line)[8] == "00"
    assert _cracks(line, PASS)


def test_repeated_m2_is_written_once(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m1(), _m2(), _m2())
    assert len(cap_parser.parse_cap_to_hc22000(path)) == 1


def test_unknown_network_name_leaves_the_essid_empty(tmp_path):
    [line] = cap_parser.parse_cap_to_hc22000(_capture(tmp_path, _m1(), _m2()))
    assert _fields(line)[5] == ""


def test_group_key_and_short_frames_are_ignored(tmp_path):
    group = ("ap", _eapol(ACK | MIC | SECURE, 3, ANONCE))       # not pairwise
    short = ("sta", _eapol(PAIRWISE | MIC, 1, SNONCE)[:60])
    path = _capture(tmp_path, ("beacon",), group, short)
    assert cap_parser.parse_cap_to_hc22000(path) == []


def test_wrapper_reports_a_capture_with_no_handshake(tmp_path):
    result = cap_parser.cap_to_hc22000_string(_capture(tmp_path, ("beacon",)))
    assert not result.ok
    assert "No WPA/WPA2 handshake" in result.error


def test_wrapper_reports_a_file_that_is_not_a_capture(tmp_path):
    bad = tmp_path / "notes.pcap"
    bad.write_bytes(b"this is not a capture file\n" * 4)
    result = cap_parser.cap_to_hc22000_string(str(bad))
    assert not result.ok
    assert result.error.startswith("Failed to parse capture file")


def test_wrapper_joins_lines(tmp_path):
    result = cap_parser.cap_to_hc22000_string(_capture(tmp_path, ("beacon",), _m1(), _m2()))
    assert result.ok and result.data.startswith("WPA*02*")

def test_wpa1_handshake_is_an_eapol_line_hashcat_reads(tmp_path):
    """hashcat's second field is the line type (01 PMKID, 02 EAPOL); the key
    version comes from the EAPOL frame. A WPA1 handshake written as 01
    would be read as a PMKID line and rejected."""
    path = _capture(tmp_path, ("beacon",), _m1(key_ver=1), _m2(key_ver=1))
    [line] = cap_parser.parse_cap_to_hc22000(path)
    assert _fields(line)[1] == "02"
    assert _cracks(line, PASS)

def test_cmac_handshake_is_an_eapol_line(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m1(key_ver=3), _m2(key_ver=3))
    [line] = cap_parser.parse_cap_to_hc22000(path)
    assert _fields(line)[1] == "02"

def test_m2_m3_pair_without_m1(tmp_path):
    """The M1 was missed: the M3 that follows the M2 (replay counter one
    higher, same ANonce) still makes a crackable M2+M3 line."""
    path = _capture(tmp_path, ("beacon",), _m2(replay=1), _m3(replay=2), _m4(replay=2))
    [line] = cap_parser.parse_cap_to_hc22000(path)
    f = _fields(line)
    assert f[8] == "02"
    assert f[6] == ANONCE.hex()
    assert _cracks(line, PASS)


def test_m1_from_another_attempt_still_gives_the_m2_m3_line(tmp_path):
    """The captured M1 carries another ANonce than the one the M2 answered
    (seen in aircrack-ng's testm1m2m3.pcap). The AP sends M3 only after
    checking the M2, so the M3's ANonce is the right one: the M2+M3 line
    must be there, next to the M1+M2 line."""
    stale = bytes(range(200, 232))
    path = _capture(tmp_path, ("beacon",), _m1(replay=1, anonce=stale),
                    _m2(replay=1), _m3(replay=2))
    lines = cap_parser.parse_cap_to_hc22000(path)
    assert any(_cracks(l, PASS) and _fields(l)[8] == "02" for l in lines), lines


def test_m1_and_m3_with_the_same_anonce_give_one_line(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m1(replay=1), _m2(replay=1), _m3(replay=2))
    [line] = cap_parser.parse_cap_to_hc22000(path)
    assert _fields(line)[8] == "00"
    assert _cracks(line, PASS)


def test_m3_with_the_wrong_replay_counter_is_not_paired(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m2(replay=1), _m3(replay=7))
    assert cap_parser.parse_cap_to_hc22000(path) == []


def test_largest_replay_counter_does_not_break_parsing(tmp_path):
    path = _capture(tmp_path, ("beacon",), _m2(replay=(1 << 64) - 1))
    assert cap_parser.parse_cap_to_hc22000(path) == []
