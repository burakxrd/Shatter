"""tests/test_estimate.py — candidate counting, speed cache and time phrases."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.estimate as est


@pytest.fixture
def files(tmp_path):
    wl = tmp_path / "w.txt"
    wl.write_text("a\nb\nc\n")
    wl2 = tmp_path / "w2.txt"
    wl2.write_bytes(b"x\r\ny")          # no newline at the end
    rule = tmp_path / "r.rule"
    rule.write_text("# comment\n:\n\nc\nu\n")
    return wl, wl2, rule


def test_count_lines(files):
    wl, wl2, _ = files
    assert est.count_lines(str(wl)) == 3
    assert est.count_lines(str(wl2)) == 2
    assert est.count_lines("/nope/missing.txt") is None


def test_count_lines_cache_follows_changes(files):
    wl, _, _ = files
    assert est.count_lines(str(wl)) == 3
    wl.write_text("a\nb\nc\nd\ne\n")
    assert est.count_lines(str(wl)) == 5


def test_count_rules(files):
    assert est.count_rules(str(files[2])) == 3


@pytest.mark.parametrize("mask,expected", [
    ("?d?d?d?d", 10 ** 4),
    ("?l?u", 26 * 26),
    ("?a?s", 95 * 33),
    ("?h?H?b", 16 * 16 * 256),
    ("pass?d", 10),
    ("??", 1),
])
def test_mask_count(mask, expected):
    assert est.mask_count(mask, {}) == expected


def test_mask_count_custom_charset():
    assert est.mask_count("?1?1", {"1": "?l?d"}) == 36 ** 2
    assert est.mask_count("?1", {"1": "abca"}) == 3


def test_mask_count_unknown():
    assert est.mask_count("?1", {}) is None
    assert est.mask_count("?z", {}) is None
    assert est.mask_count("?1", {"1": "charsets/x.hcchr"}) is None


def test_mask_count_increment():
    assert est.mask_count("?d?d?d", {}, (1, 3)) == 10 + 100 + 1000
    assert est.mask_count("?d?d?d", {}, (2, 2)) == 100


def test_step_candidates(files):
    wl, wl2, rule = files
    assert est.step_candidates({"attack_mode": "0", "wordlist": str(wl)}) == 3
    assert est.step_candidates({"attack_mode": "0", "wordlist": str(wl),
                                "rules": [str(rule), str(rule)]}) == 3 * 9
    assert est.step_candidates({"attack_mode": "1", "wordlist": str(wl),
                                "wordlist2": str(wl2)}) == 6
    assert est.step_candidates({"attack_mode": "3", "mask": "?d?d",
                                "increment": True, "increment_min": "1",
                                "increment_max": "2"}) == 110
    assert est.step_candidates({"attack_mode": "6", "wordlist": str(wl),
                                "mask": "?d?d"}) == 300
    assert est.step_candidates({"attack_mode": "7", "wordlist": str(wl),
                                "mask": "?d"}) == 30
    assert est.step_candidates({"attack_mode": "3", "mask": "?1",
                                "custom_charset_1": "ab"}) == 2


def test_step_candidates_unknown(files):
    assert est.step_candidates({"attack_mode": "0"}) is None
    assert est.step_candidates({"attack_mode": "0", "wordlist": "/missing"}) is None
    assert est.step_candidates({"attack_mode": "9", "wordlist": str(files[0])}) is None


def test_increment_max_defaults_to_mask_length():
    assert est.step_candidates({"attack_mode": "3", "mask": "?d?d",
                                "increment": True}) == 110


@pytest.mark.parametrize("text,hps", [
    ("31239.8 MH/s", 31239.8e6),
    ("1234 H/s", 1234.0),
    ("2.5 kH/s", 2500.0),
    ("1.2 GH/s", 1.2e9),
    ("3 TH/s", 3e12),
    ("junk", None),
])
def test_parse_speed_text(text, hps):
    assert est.parse_speed_text(text) == hps


def test_parse_machine_readable():
    out = ["# option: --optimized-kernel-enable",
           "1:0:2482:12001:63.25:33300339342",
           "2:0:2482:12001:63.25:100",
           "Started: Thu"]
    assert est.parse_benchmark_lines(out) == 33300339442.0
    assert est.parse_benchmark_lines(["nothing"]) is None


def test_speed_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(est, "SPEEDS_FILE", tmp_path / "speeds.json")
    assert est.get_speed("0", "1") is None
    est.store_speed("0", "1", 1e9)
    assert est.get_speed("0", "1") == 1e9
    assert est.get_speed("0", "2") is None


def test_speed_cache_damaged(tmp_path, monkeypatch):
    f = tmp_path / "speeds.json"
    f.write_text("{not json")
    monkeypatch.setattr(est, "SPEEDS_FILE", f)
    assert est.get_speed("0", "1") is None
    est.store_speed("0", "1", 5.0)
    assert est.get_speed("0", "1") == 5.0


@pytest.mark.parametrize("seconds,phrase", [
    (0.2, "under a minute"),
    (59, "under a minute"),
    (60, "about 1 minute"),
    (150, "about 3 minutes"),
    (3600 * 2.4, "about 2 hours"),
    (3600, "about 1 hour"),
    (86400 * 3, "about 3 days"),
    (86400 * 400, "more than a year"),
    (3590, "about 1 hour"),
    (86000, "about 1 day"),
    (86400 * 364.9, "more than a year"),
    (3600 * 23.4, "about 23 hours"),
])
def test_phrase(seconds, phrase):
    assert est.phrase(seconds) == phrase


def test_estimate(files):
    wl, _, _ = files
    steps = [{"attack_mode": "0", "wordlist": str(wl)}, {"attack_mode": "0"}]
    r = est.estimate(steps, 1.5)
    assert r["steps"][0] == {"candidates": 3, "seconds": 2.0}
    assert r["steps"][1] == {"candidates": None, "seconds": None}
    assert r["total"] is None
    r = est.estimate(steps[:1], None)
    assert r["steps"][0]["seconds"] is None and r["total"] is None
    r = est.estimate(steps[:1], 3.0)
    assert r["total"] == 1.0


def test_speed_kernels_kept_apart(tmp_path, monkeypatch):
    monkeypatch.setattr(est, "SPEEDS_FILE", tmp_path / "speeds.json")
    est.store_speed("0", "1", 9.0, "optimized")
    assert est.get_speed("0", "1", "pure") is None
    assert est.speed_for("0", "1", optimized=True) == (9.0, False)
    assert est.speed_for("0", "1", optimized=False) == (9.0, True)   # fallback, approximate
    est.store_speed("0", "1", 3.0, "pure")
    assert est.speed_for("0", "1", optimized=False) == (3.0, False)
    assert est.speed_for("5", "1", optimized=False) == (None, False)


def test_count_lines_concurrent_reads_once(tmp_path, monkeypatch):
    import threading
    wl = tmp_path / "big.txt"
    wl.write_text("x\n" * 1000)
    opens = []
    real_open = open

    def counting_open(path, *a, **k):
        if str(path) == str(wl):
            opens.append(1)
            import time
            time.sleep(0.2)
        return real_open(path, *a, **k)
    monkeypatch.setattr("builtins.open", counting_open)
    results = []
    ts = [threading.Thread(target=lambda: results.append(est.count_lines(str(wl)))) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert results == [1000] * 4
    assert len(opens) == 1
