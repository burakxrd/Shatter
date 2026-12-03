import pytest
from core.hc_event_parser import parse_hc_line

def test_hc_device_memory():
    # Madde 6: Cihaz bellek regex
    line = "* Device #1: NVIDIA GeForce RTX 3060, 12288/12288 MB (12288 MB allocatable), 28MCU"
    res = parse_hc_line(line)
    assert res is not None
    assert res["type"] == "device_info"
    assert res["data"]["id"] == "1"
    assert res["data"]["memory_total"] == "12288"
    assert res["data"]["mcu"] == "28"

def test_hc_speed_aggregate():
    # Madde 7: Toplam hız regex
    line = "Speed.#*.........: 14500.0 kH/s"
    res = parse_hc_line(line)
    assert res is not None
    assert res["type"] == "speed"
    assert res["data"]["device"] == "*"
    assert res["data"]["speed"] == "14500.0 kH/s"

def test_hc_cracked_prefix():
    # Madde 8: Prefix
    line = "✅  PASSWORD FOUND:  supersecretpassword"
    res = parse_hc_line(line)
    assert res is not None
    assert res["type"] == "hash_cracked"
    assert res["data"]["password"] == "supersecretpassword"
    
    line2 = "✅  PASSWORD:  pass:with:colons"
    res2 = parse_hc_line(line2)
    assert res2 is not None
    assert res2["type"] == "hash_cracked"
    assert res2["data"]["password"] == "pass:with:colons"


def test_version_line_names_hashcat():
    from core.hc_event_parser import parse_hc_line
    ev = parse_hc_line("hashcat (v8.1.0) starting in benchmark mode\n")
    assert ev == {"type": "session_start", "data": {"version": "Hashcat v8.1.0"}}
