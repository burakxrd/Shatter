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
    est.store_speed("0", "1", 10.0, "pure")
    r = FakeApi(mgr).estimate_steps([{"attack_mode": "3", "mask": "?d?d?d?d"}], "0", "1")
    d = r["data"]
    assert d["hps"] == 10.0
    assert d["steps"][0] == {"candidates": 10000, "seconds": 1000.0,
                             "phrase": "about 17 minutes"}
    assert d["total"] == 1000.0 and d["total_phrase"] == "about 17 minutes"
    assert d["approx"] is False and d["limited"] is False


def test_estimate_steps_optimized_speed_is_approximate_without_O(mgr, speeds):
    est.store_speed("0", "1", 10.0, "optimized")
    steps = [{"attack_mode": "3", "mask": "?d"}]
    d = FakeApi(mgr).estimate_steps(steps, "0", "1", {"optimized": False})["data"]
    assert d["hps"] == 10.0 and d["approx"] is True
    d = FakeApi(mgr).estimate_steps(steps, "0", "1", {"optimized": True})["data"]
    assert d["approx"] is False


def test_estimate_steps_skip_or_limit_hides_times(mgr, speeds):
    est.store_speed("0", "1", 10.0, "pure")
    steps = [{"attack_mode": "3", "mask": "?d"}]
    for opts in ({"limit": "1000"}, {"skip": "5"}):
        d = FakeApi(mgr).estimate_steps(steps, "0", "1", opts)["data"]
        assert d["limited"] is True and d["total"] is None and d["steps"][0]["seconds"] is None


def test_estimate_steps_bad_input(mgr, speeds):
    assert not FakeApi(mgr).estimate_steps("nope", "0", "1")["success"]


def test_measure_speed_stores_and_emits(mgr, speeds):
    seen = {}

    def probe(mode, device, pure, out, done):
        seen["pure"] = pure
        out("[!] a warning\n")
        done(5e9, "pure")
    mgr.run_speed_probe = probe
    api = FakeApi(mgr)
    assert api.measure_speed("1000", "1", False)["success"]
    _join()
    assert seen["pure"] is True
    assert est.get_speed("1000", "1", "pure") == 5e9
    ev = [e for e in api.emitted if e["type"] == "speed_measured"]
    assert ev and ev[0]["data"] == {"mode": "1000", "device": "1", "hps": 5e9, "kernel": "pure"}
    assert not any("a warning" in str(e) for e in api.emitted)
    assert any(e["type"] == "status" and e["data"]["status"] == "Stopped" for e in api.emitted)


def test_measure_speed_failure(mgr, speeds):
    mgr.run_speed_probe = lambda mode, device, pure, out, done: (out("No devices found\n"),
                                                                 done(None, "pure"))
    api = FakeApi(mgr)
    api.measure_speed("1000", "1")
    _join()
    assert any("No devices found" in str(e) for e in api.emitted)
    assert est.get_speed("1000", "1", "pure") is None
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
    assert est.get_speed("1000", "1", "optimized") == pytest.approx(31239.8e6)


def test_preview_command_passes_through(mgr, monkeypatch):
    import core.command_preview as cp
    seen = {}

    def fake(m, h, mv, settings, steps):
        seen.update(h=h, mv=mv, steps=steps)
        return {"engine": "hashcat", "commands": [], "notes": [], "error": "x"}
    monkeypatch.setattr(cp, "preview", fake)
    r = FakeApi(mgr).preview_command({"hash": "abc", "m_value": "0"}, [])
    assert r["success"] and r["data"]["error"] == "x"
    assert seen == {"h": "abc", "mv": "0", "steps": None}
    assert not FakeApi(mgr).preview_command("nope")["success"]


def test_list_sessions_api(mgr, monkeypatch):
    import core.sessions as ss
    monkeypatch.setattr(ss, "list_sessions", lambda: [{"name": "a"}])
    assert FakeApi(mgr).list_sessions()["data"] == {"sessions": [{"name": "a"}]}


def test_delete_session_api(mgr, monkeypatch):
    import core.sessions as ss
    gone = []
    monkeypatch.setattr(ss, "delete_session", lambda n: gone.append(n) or ["/x"])
    mgr.last_session_info = ("other", None)
    r = FakeApi(mgr).delete_session("a")
    assert r["success"] and gone == ["a"]


def test_delete_session_refuses_running_one(mgr, monkeypatch):
    import core.sessions as ss
    monkeypatch.setattr(ss, "delete_session", lambda n: (_ for _ in ()).throw(AssertionError))
    mgr.is_running = True
    mgr.last_session_info = ("a", "/s/a.restore")
    r = FakeApi(mgr).delete_session("a")
    assert not r["success"] and "Stop the run" in r["error"]


def test_delete_session_error(mgr, monkeypatch):
    import core.sessions as ss

    def boom(n):
        raise ValueError('No saved session "a".')
    monkeypatch.setattr(ss, "delete_session", boom)
    mgr.last_session_info = (None, None)
    r = FakeApi(mgr).delete_session("a")
    assert not r["success"] and "No saved session" in r["error"]


def test_delete_session_refused_during_any_run(mgr, monkeypatch):
    import core.sessions as ss
    monkeypatch.setattr(ss, "delete_session", lambda n: (_ for _ in ()).throw(AssertionError))
    mgr.is_running = True
    mgr.last_session_info = ("other", None)
    r = FakeApi(mgr).delete_session("a")
    assert not r["success"] and "Stop the run" in r["error"]


def test_list_sessions_survives_a_crash(mgr, monkeypatch):
    import core.sessions as ss
    monkeypatch.setattr(ss, "list_sessions", lambda: 1 / 0)
    r = FakeApi(mgr).list_sessions()
    assert not r["success"] and r["error"]
