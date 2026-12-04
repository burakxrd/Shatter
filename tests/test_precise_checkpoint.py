"""tests/test_precise_checkpoint.py — Save & exit presses hashcat's [c]heckpoint key (POSIX)."""

import os
import struct
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.process as process_mod
from core.hc_engine import HashcatEngine
from core.process import ManagedProcess

posix_only = pytest.mark.skipif(os.name != "posix", reason="the key pty is POSIX only")

# A stand-in for hashcat: raw tty stdin, quits with 3 on "c", with 2 on SIGINT.
CHILD = textwrap.dedent("""
    import os, signal, sys, time, tty
    signal.signal(signal.SIGINT, lambda *a: (print("sigint", flush=True), sys.exit(2)))
    print("tty", os.isatty(0), flush=True)
    if "--ignore-keys" in sys.argv:
        while True:
            time.sleep(0.1)
    tty.setraw(0)
    key = os.read(0, 1)
    time.sleep(0.3)
    extra = os.read(0, 16) if __import__("select").select([0], [], [], 0)[0] else b""
    print("got", key.decode(), "extra", repr(extra.decode()), flush=True)
    sys.exit(3)
""")


def _start(p: ManagedProcess, tmp_path, *args):
    script = tmp_path / "child.py"
    script.write_text(CHILD)
    lines, result = [], {}

    def run():
        result["rc"] = p.stream_process([sys.executable, str(script), *args], tmp_path,
                                        lines.append, lambda: None,
                                        store_proc=True, key_input=True)

    t = threading.Thread(target=run)
    t.start()
    for _ in range(100):
        if any(l.startswith("tty") for l in lines):
            break
        time.sleep(0.05)
    return t, lines, result


@posix_only
def test_key_checkpoint_presses_c_once(tmp_path):
    p = ManagedProcess()
    t, lines, result = _start(p, tmp_path)
    assert "tty True\n" in lines
    p.checkpoint()
    p.checkpoint()          # a second press must not toggle it off
    t.join(10)
    assert result["rc"] == 3
    assert any(l.startswith("got c extra ''") for l in lines), lines
    assert p.checkpoint_requested


@posix_only
def test_key_checkpoint_falls_back_to_the_signal(tmp_path, monkeypatch):
    monkeypatch.setattr(process_mod, "CHECKPOINT_KEY_GRACE_S", 0.5)
    p = ManagedProcess()
    t, lines, result = _start(p, tmp_path, "--ignore-keys")
    p.checkpoint()
    t.join(10)
    assert result["rc"] == 2
    assert any("no restore point" in l for l in lines), lines


def _restore(path: Path, words_cur: int) -> Path:
    data = bytearray(296)
    struct.pack_into("<Q", data, 272, words_cur)
    struct.pack_into("<I", data, 280, 1)
    path.write_bytes(bytes(data) + b"hashcat\n")
    return path


def test_checkpoint_age(tmp_path):
    eng = HashcatEngine()
    assert eng.checkpoint_age() is None
    eng._last_restore_file = _restore(tmp_path / "s.restore", 0)
    assert eng.checkpoint_age() is None          # nothing saved yet
    _restore(tmp_path / "s.restore", 944944)
    old = time.time() - 30
    os.utime(tmp_path / "s.restore", (old, old))
    assert 29 <= eng.checkpoint_age() <= 35


def test_exit_message_for_a_key_checkpoint():
    msg = HashcatEngine._hashcat_exit_message(3, checkpointed=True)
    assert "saved its position" in msg
    assert "interrupted" in HashcatEngine._hashcat_exit_message(-2, checkpointed=True)


def test_progress_events_carry_the_checkpoint_age():
    from unittest.mock import MagicMock
    from ui.api_crack import CrackMixin

    class Api(CrackMixin):
        def __init__(self):
            self._crack_manager = MagicMock()
            self._crack_manager.checkpoint_age.return_value = 12.0
            self.emitted = []

        def _emit_event(self, ev):
            self.emitted.append(ev)

    api = Api()
    out = api._make_output_callback("hashcat")
    out("Progress.........: 100/1000 (10.00%)\n")
    prog = [e for e in api.emitted if e["type"] == "progress"]
    assert prog and prog[0]["data"]["saved_ago"] == 12.0


@posix_only
def test_stop_while_the_key_waits_keeps_the_checkpoint(tmp_path, monkeypatch):
    """Stop during the grace period ends the run with the checkpoint signal
    (keeping the saved position), not a kill that would delete it."""
    monkeypatch.setattr(process_mod, "CHECKPOINT_KEY_GRACE_S", 30)
    p = ManagedProcess()
    t, lines, result = _start(p, tmp_path, "--ignore-keys")
    p.checkpoint()
    p.stop()
    t.join(10)
    assert result["rc"] == 2          # SIGINT, not SIGKILL
    assert not p.stop_requested       # so the run is treated as Save & exit


@posix_only
def test_paused_process_gets_the_fallback_signal(tmp_path, monkeypatch):
    monkeypatch.setattr(process_mod, "CHECKPOINT_KEY_GRACE_S", 0.5)
    p = ManagedProcess()
    t, lines, result = _start(p, tmp_path, "--ignore-keys")
    p.checkpoint()
    assert p.pause()
    t.join(10)
    assert result["rc"] == 2


def test_signal_path_resends_on_a_second_press(tmp_path, monkeypatch):
    """Without a key pty each press sends the signal (one may be missed)."""
    sent = []
    p = ManagedProcess()
    proc = type("P", (), {"poll": lambda self: None, "pid": 1})()
    p._active_proc = proc
    monkeypatch.setattr(ManagedProcess, "_send_checkpoint_signal", staticmethod(lambda pr: sent.append(pr)))
    p.checkpoint()
    p.checkpoint()
    assert len(sent) == 2


def test_unnamed_runs_report_saving_off():
    from core.crack_manager import CrackManager
    m = CrackManager()
    m._active_engine = m.hc_engine
    m.hc_engine._last_restore_file = None
    assert m.checkpoint_age() == "off"


def test_save_and_exit_before_hashcat_starts_is_not_requested():
    """No process yet: nothing is requested, and the UI is told so."""
    from core.crack_manager import CrackManager
    from ui.api_crack import CrackMixin

    class Api(CrackMixin):
        def __init__(self):
            self._crack_manager = CrackManager()
            self.emitted = []

        def _emit_event(self, ev):
            self.emitted.append(ev)

    api = Api()
    res = api.checkpoint_crack()
    assert res["data"]["requested"] is False
    assert res["data"]["reason"].startswith("Nothing to save yet")   # shown as a toast
    assert any(e["type"] == "warning" for e in api.emitted)
