"""tests/test_deferred_minors.py — ROADMAP §11 fixes."""

import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.tool_paths as tp
from core.crack_manager import CrackManager
from core.hc_engine import HashcatEngine
from core.sanitizer import require, validate_cli_arg
from ui.api_config import ConfigMixin
from ui.api_crack import CrackMixin


class _Api(CrackMixin):
    def __init__(self, mgr):
        self._crack_manager = mgr
        self.emitted = []

    def _emit_event(self, ev):
        self.emitted.append(ev)


def _join_workers():
    for t in threading.enumerate():
        if t is not threading.current_thread() and t.daemon:
            t.join(timeout=5)


# ── custom charset may start with '-' ──

def test_custom_charset_may_start_with_a_dash():
    assert require("custom_charset", "-_.") == "-_."


def test_other_values_still_refuse_a_dash():
    assert validate_cli_arg("mask", "-a")[0] is False


def test_dash_charset_follows_its_option(tmp_path):
    eng = HashcatEngine()
    eng.hashcat_exe = tmp_path / "hashcat"
    eng.hashcat_dir = tmp_path
    cmd = eng._build_hashcat_cmd("0", {"attack_mode": "3", "mask": "?1?1", "custom_charset_1": "-_"},
                                 Path("h.txt"))
    i = cmd.index("-1")
    assert cmd[i + 1] == "-_"


# ── the speed test reports "complete" only when it did not fail ──

def _benchmark(side_effect=None, lines=(), ok=True):
    mgr = CrackManager()

    def run(device_id, on_output, on_done):
        if side_effect:
            raise side_effect
        for line in lines:
            on_output(line)
        mgr.hc_engine.last_benchmark_ok = ok
        on_done()

    mgr.run_benchmark = run
    api = _Api(mgr)
    api.run_benchmark("1")
    _join_workers()
    return [e["data"].get("message") for e in api.emitted if e["type"] == "success"]


def test_benchmark_that_cannot_start_is_not_complete():
    assert "Benchmark complete." not in _benchmark(side_effect=FileNotFoundError("no hashcat"))


def test_benchmark_that_runs_is_complete():
    assert "Benchmark complete." in _benchmark()


def test_benchmark_that_exits_non_zero_or_is_stopped_is_not_complete():
    assert "Benchmark complete." not in _benchmark(ok=False)


def test_engine_marks_a_failed_benchmark(tmp_path):
    eng = HashcatEngine()
    eng.hashcat_exe = tmp_path / "hashcat"
    eng.hashcat_dir = tmp_path
    eng.set_callbacks(lambda line: None, lambda: None)
    eng._run_hashcat = lambda cmd: 255          # "No devices found/left."
    eng.run_benchmark("1")
    assert eng.last_benchmark_ok is False
    eng._run_hashcat = lambda cmd: 0
    eng.run_benchmark("1")
    assert eng.last_benchmark_ok is True


def test_engine_marks_a_stopped_benchmark(tmp_path):
    eng = HashcatEngine()
    eng.hashcat_exe = tmp_path / "hashcat"
    eng.hashcat_dir = tmp_path
    eng.set_callbacks(lambda line: None, lambda: None)

    def run_then_stop(cmd):
        eng.process.stop()
        return 0

    eng._run_hashcat = run_then_stop
    eng.run_benchmark("1")
    assert eng.last_benchmark_ok is False


# ── stop() reaches both engines ──

def test_stop_also_stops_the_other_running_engine():
    mgr = CrackManager()
    mgr.hc_engine = MagicMock(is_running=False)
    mgr.jtr_engine = MagicMock(is_running=True)
    mgr._active_engine = mgr.hc_engine
    mgr.stop()
    mgr.hc_engine.stop.assert_called_once()
    mgr.jtr_engine.stop.assert_called_once()


def test_stop_leaves_an_idle_other_engine_alone():
    mgr = CrackManager()
    mgr.hc_engine = MagicMock(is_running=True)
    mgr.jtr_engine = MagicMock(is_running=False)
    mgr._active_engine = mgr.hc_engine
    mgr.stop()
    mgr.jtr_engine.stop.assert_not_called()


# ── "already running" carries no internal state ──

def test_already_running_message_is_plain():
    mgr = MagicMock(starting=False)
    msg = _Api(mgr)._engine_running_error()["error"]
    assert "running" in msg.lower()
    assert "hc=" not in msg and "starting=" not in msg


# ── a replaced tool path is announced ──

class _Cfg(ConfigMixin):
    def __init__(self):
        self.events = []

    def _emit_event(self, ev):
        self.events.append(ev)


def test_replaced_tool_paths_are_announced(monkeypatch, tmp_path):
    monkeypatch.setattr(tp, "find_hashcat", lambda: tmp_path / "hc" / "hashcat")
    monkeypatch.setattr(tp, "find_jtr", lambda: tmp_path / "john")
    cfg = _Cfg()
    cfg.set_tool_paths("/old/hashcat", "/old/john")
    warnings = [e["data"]["message"] for e in cfg.events if e["type"] == "warning"]
    assert any("/old/hashcat" in w and "could not be used" in w and str(tmp_path / "hc") in w
               for w in warnings)
    assert any("/old/john" in w and str(tmp_path / "john") in w for w in warnings)


def test_no_warning_when_no_path_was_saved(monkeypatch, tmp_path):
    monkeypatch.setattr(tp, "find_hashcat", lambda: tmp_path / "hc" / "hashcat")
    monkeypatch.setattr(tp, "find_jtr", lambda: tmp_path / "john")
    cfg = _Cfg()
    cfg.set_tool_paths("", "")
    assert not [e for e in cfg.events if e["type"] == "warning"]


# ── john on PATH is not reported as missing ──

def test_john_on_path_is_not_an_error(monkeypatch, tmp_path, caplog):
    run = tmp_path / "john"
    run.mkdir()
    fake = tmp_path / "bin" / "john"
    fake.parent.mkdir()
    fake.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(fake) if name == "john" else None)
    mgr = CrackManager()
    with caplog.at_level("INFO"):
        mgr.set_tool_paths(None, run)
    assert "not found" not in caplog.text
    assert mgr.jtr_engine.available


# ── a folder change never keeps the earlier folder's binary ──

HC = "hashcat.exe" if sys.platform == "win32" else "hashcat"
JOHN = "john.exe" if sys.platform == "win32" else "john"

def test_empty_hashcat_folder_drops_the_old_binary(tmp_path):
    old = tmp_path / "old"
    old.mkdir()
    (old / HC).write_text("")
    empty = tmp_path / "empty"
    empty.mkdir()
    mgr = CrackManager()
    mgr.set_tool_paths(old, None)
    assert mgr.hc_engine.hashcat_exe == old / HC
    mgr.set_tool_paths(empty, None)
    assert mgr.hc_engine.hashcat_exe is None


def test_new_john_folder_drops_the_old_binary(monkeypatch, tmp_path):
    monkeypatch.setattr("shutil.which", lambda name: None)
    old = tmp_path / "a"
    old.mkdir()
    (old / JOHN).write_text("")
    new = tmp_path / "b"
    new.mkdir()
    mgr = CrackManager()
    mgr.set_tool_paths(None, old)
    assert mgr.jtr_engine.available
    mgr.set_tool_paths(None, new)
    assert not mgr.jtr_engine.available
