"""tests/test_restore_hc8.py — resuming under hashcat 8 (Windows test, steps 10-11).

hashcat 8's `--restore` only prints how to resume, then exits 0, so Shatter
reported "Restored session finished successfully" without resuming anything.
Resuming now reads the original argv from the .restore file and runs it with
`--restore-position`. On Windows, Save & exit ends hashcat with 0xC000013A;
what survives is the position hashcat last wrote (about once a minute), so
Shatter reports that position instead of a bare "saved".
"""

import struct
import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from core.hc_engine import HashcatEngine


def make_restore(path: Path, argv: list[str], words_cur: int = 0) -> Path:
    """Write a hashcat 8 restore file (restore_data_t + argv lines)."""
    head = struct.pack("<I256sIIIQIIQ", 810, rb"C:\hc", 0, 0, 0, words_cur, len(argv), 0, 0)
    assert len(head) == 296
    path.write_bytes(head + b"".join(a.encode() + b"\n" for a in argv))
    return path


ARGV = [r"C:\old\hashcat.exe", "-a", "3", "-m", "0", "--session", "job",
        "--restore-file-path", r"C:\old\job.restore", "--outfile", r"C:\t\cracked_job.txt",
        r"C:\t\target_job.txt", "?a?a?a?a?a?a?a?a"]


@pytest.fixture
def engine(tmp_path):
    e = HashcatEngine(hashcat_exe=tmp_path / "hashcat.exe", hashcat_dir=tmp_path)
    e.process = MagicMock()
    e.process.stop_requested = False
    e.process.stream_process.return_value = 0
    return e


def _restore(engine, path):
    out = []
    engine.set_callbacks(out.append, lambda: None)
    engine.run_restore("job", str(path))
    calls = engine.process.stream_process.call_args_list
    return (calls[0].args[0] if calls else None), "".join(out)


def test_read_restore_file(tmp_path):
    f = make_restore(tmp_path / "job.restore", ARGV, words_cur=2342912)
    info = HashcatEngine.read_restore_file(f)
    assert info["words_cur"] == 2342912
    assert info["argv"] == ARGV


def test_read_restore_file_rejects_garbage(tmp_path):
    f = tmp_path / "x.restore"
    f.write_text("dummy")
    assert HashcatEngine.read_restore_file(f) is None


def test_restore_resumes_with_original_args(engine, tmp_path):
    f = make_restore(tmp_path / "job.restore", ARGV, words_cur=99)
    cmd, _ = _restore(engine, f)
    assert cmd[0] == str(tmp_path / "hashcat.exe")      # our hashcat, not argv[0]
    assert "--restore" not in cmd                       # hashcat 8: prints, exits
    assert "--restore-position" in cmd
    assert cmd.count("--restore-file-path") == 1
    assert cmd[cmd.index("--restore-file-path") + 1] == str(f)
    assert cmd.count("--session") == 1
    for arg in ("-a", "3", "-m", "0", "?a?a?a?a?a?a?a?a", r"C:\t\target_job.txt"):
        assert arg in cmd


def test_restore_refuses_unreadable_file(engine, tmp_path):
    f = tmp_path / "bad.restore"
    f.write_text("dummy")
    cmd, out = _restore(engine, f)
    assert cmd is None
    assert "not a hashcat restore file" in out.lower()


def test_ctrl_break_exit_code_is_explained():
    msg = HashcatEngine._hashcat_exit_message(0xC000013A)
    assert "3221225786" not in msg
    assert "interrupt" in msg.lower()


def test_unnamed_run_writes_no_restore_file(engine):
    cmd = engine._build_hashcat_cmd("0", {"attack_mode": "3", "mask": "?d", "session_name": ""}, None)
    assert "--restore-disable" in cmd


# ── Save & exit report ──

from ui.api_crack import CrackMixin


class _Mixin(CrackMixin):
    def __init__(self, restore_path):
        self._crack_manager = MagicMock()
        self._crack_manager.last_session_info = ("job", str(restore_path))
        self.emitted = []

    def _emit_event(self, ev):
        self.emitted.append(ev)


def test_saved_report_names_the_position(tmp_path):
    f = make_restore(tmp_path / "job.restore", ARGV, words_cur=2342912)
    m = _Mixin(f)
    m._make_done_callback()()
    ok = [e for e in m.emitted if e["type"] == "success"]
    assert ok and "2342912" in ok[0]["data"]["message"]


def test_saved_report_warns_when_no_position_yet(tmp_path):
    f = make_restore(tmp_path / "job.restore", ARGV, words_cur=0)
    m = _Mixin(f)
    m._make_done_callback()()
    assert not [e for e in m.emitted if e["type"] == "success"]
    warn = [e for e in m.emitted if e["type"] == "warning"]
    assert warn and "beginning" in warn[0]["data"]["message"]


# ── Save & exit from the GUI (no console) ──
# os.kill(pid, CTRL_BREAK_EVENT) needs a console; Shatter.exe and pythonw have
# none, so it failed with WinError 6, the fallback kill made hashcat exit 1,
# and the event log said "EXHAUSTED" (Windows test, [build] step 10).

from core.process import ManagedProcess


def test_checkpoint_is_remembered_until_next_run(monkeypatch):
    p = ManagedProcess()
    proc = MagicMock()
    proc.poll.return_value = None
    monkeypatch.setattr(p, "_current_proc", lambda: proc)
    monkeypatch.setattr("core.process.os.kill", MagicMock(side_effect=OSError(6, "invalid handle")))
    p.checkpoint()
    assert p.checkpoint_requested
    p.arm()
    assert not p.checkpoint_requested


@pytest.mark.parametrize("rc", [1, 0xC000013A])
def test_checkpoint_exit_is_not_reported_as_exhausted(engine, tmp_path, rc):
    f = make_restore(tmp_path / "job.restore", ARGV, words_cur=99)
    engine.process.stream_process.return_value = rc
    engine.process.checkpoint_requested = True
    _, out = _restore(engine, f)
    assert "EXHAUSTED" not in out
    assert "interrupted" in out.lower() or "saved" in out.lower()


def test_restore_announced_once(tmp_path):
    # The engine prints "Restoring session" / "Restore file"; the API also
    # emitted both, so the event log showed each line twice.
    restore = tmp_path / "job.restore"
    restore.write_text("dummy")
    m = _Mixin(restore)
    m._crack_manager.is_running = False
    m._crack_manager.run_restore = MagicMock()
    m.run_restore(str(restore))
    msgs = [e["data"]["message"] for e in m.emitted if e["type"] == "info"]
    assert not any(x.startswith(("Restoring session", "Restore file")) for x in msgs)
