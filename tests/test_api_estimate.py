"""tests/test_api_estimate.py — time estimates and the speed probe API."""

import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.estimate as est
from ui.api_crack import CrackMixin


class FakeApi(CrackMixin):
    def __init__(self, mgr):
        self._crack_manager = mgr
        self.emitted = []
        self._window = None

    def _emit_event(self, ev):
        self.emitted.append(ev)


def _join():
    for t in threading.enumerate():
        if t is not threading.current_thread() and t.daemon:
            t.join(timeout=5)


@pytest.fixture
def speeds(tmp_path, monkeypatch):
    monkeypatch.setattr(est, "SPEEDS_FILE", tmp_path / "speeds.json")
    return tmp_path


@pytest.fixture
def mgr():
    m = MagicMock()
    m.is_running = False
    return m


def test_estimate_steps_without_speed(mgr, speeds):
    wl = speeds / "w.txt"
    wl.write_text("a\nb\n")
    r = FakeApi(mgr).estimate_steps([{"attack_mode": "0", "wordlist": str(wl)}], "0", "1")
    assert r["success"]
    d = r["data"]
    assert d["hps"] is None and d["total"] is None
    assert d["steps"][0]["candidates"] == 2 and d["steps"][0]["phrase"] is None


def test_estimate_steps_with_speed(mgr, speeds):
    est.store_speed("0", "1", 10.0)
    r = FakeApi(mgr).estimate_steps([{"attack_mode": "3", "mask": "?d?d?d?d"}], "0", "1")
    d = r["data"]
    assert d["hps"] == 10.0
    assert d["steps"][0] == {"candidates": 10000, "seconds": 1000.0,
                             "phrase": "about 17 minutes"}
    assert d["total"] == 1000.0 and d["total_phrase"] == "about 17 minutes"


def test_estimate_steps_bad_input(mgr, speeds):
    assert not FakeApi(mgr).estimate_steps("nope", "0", "1")["success"]


def test_measure_speed_stores_and_emits(mgr, speeds):
    def probe(mode, device, out, done):
        out("[!] a warning\n")
        done(5e9)
    mgr.run_speed_probe = probe
    api = FakeApi(mgr)
    assert api.measure_speed("1000", "1")["success"]
    _join()
    assert est.get_speed("1000", "1") == 5e9
    ev = [e for e in api.emitted if e["type"] == "speed_measured"]
    assert ev and ev[0]["data"] == {"mode": "1000", "device": "1", "hps": 5e9}
    assert not any("a warning" in str(e) for e in api.emitted)
    assert any(e["type"] == "status" and e["data"]["status"] == "Stopped" for e in api.emitted)


def test_measure_speed_failure(mgr, speeds):
    mgr.run_speed_probe = lambda mode, device, out, done: (out("No devices found\n"), done(None))
    api = FakeApi(mgr)
    api.measure_speed("1000", "1")
    _join()
    assert any("No devices found" in str(e) for e in api.emitted)
    assert est.get_speed("1000", "1") is None
    ev = [e for e in api.emitted if e["type"] == "speed_measured"]
    assert ev and ev[0]["data"]["hps"] is None


def test_measure_speed_refused_while_running(mgr, speeds):
    mgr.is_running = True
    mgr.hc_engine.is_running = True
    assert not FakeApi(mgr).measure_speed("0", "1")["success"]


def test_measure_speed_invalid_mode(mgr, speeds):
    assert not FakeApi(mgr).measure_speed("0;x", "1")["success"]


def test_benchmark_stores_speeds(mgr, speeds):
    def bench(device, out, done):
        out("* Hash-Mode 1000 (NTLM)\n")
        out("Speed.#01........: 31239.8 MH/s (63.39ms) @ Accel:1172\n")
        done()
    mgr.run_benchmark = bench
    api = FakeApi(mgr)
    api.run_benchmark("1")
    _join()
    assert est.get_speed("1000", "1") == pytest.approx(31239.8e6)
