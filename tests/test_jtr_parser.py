import pytest
from core.jtr_event_parser import parse_jtr_line

def test_jtr_noise_filters():
    # Madde 3: Noise patterns
    line = "Loaded 123 password hashes"
    res = parse_jtr_line(line)
    assert res is not None
    assert res["type"] == "info"
    
    noise = "Proceeding with wordlist"
    res2 = parse_jtr_line(noise)
    assert res2 is None

def test_jtr_cracked():
    # Madde 3, 5: Banner filter and hash replacement
    line = "password123      (admin)"
    res = parse_jtr_line(line)
    assert res is not None
    assert res["type"] == "hash_cracked"
    assert res["data"]["password"] == "password123"
    assert res["data"]["hash"] == "admin"
    
    # Banner shouldn't match
    banner = "Warning: only loading hashes of type (bcrypt)"
    res2 = parse_jtr_line(banner)
    assert res2 is None

def test_jtr_progress():
    # Madde 4: Progress matching
    line = "1 0g 0:00:00:15  15.5% (ETA: 12:34:56) 0g/p 0g/c"
    res = parse_jtr_line(line)
    assert res is not None
    assert res["type"] == "progress"
    assert res["data"]["percent"] == "15.5"
