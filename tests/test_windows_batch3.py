"""tests/test_windows_batch3.py — findings of the third Windows test (62 onwards).

See Shatter-private/docs/review/2026-12-02-code-review.md, "Windows test, third batch".
"""

import sys
import threading
import time
from pathlib import Path

import psutil
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.process import ManagedProcess

# A parent that starts a worker and waits, as John's Windows build does:
# john.exe picks the CPU build (john-avx2-omp.exe) and runs it as a child.
_PARENT = [sys.executable, "-c",
           "import subprocess, sys, time\n"
           "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
           "print(p.pid, flush=True)\n"
           "time.sleep(60)\n"]


def _start_parent(mp):
    lines = []
    got = threading.Event()

    def on_output(line):
        lines.append(line)
        got.set()

    t = threading.Thread(target=mp.stream_process,
                         args=(_PARENT, ".", on_output, lambda: None),
                         kwargs={"store_proc": True}, daemon=True)
    t.start()
    assert got.wait(15), "the parent did not report its worker"
    return t, int(lines[0].strip())


def _kill_quietly(pid):
    """Test cleanup: the worker may end between a check and the kill."""
    try:
        psutil.Process(pid).kill()
    except psutil.NoSuchProcess:
        pass


def _status_becomes(pid, stopped, timeout=3):
    """SIGSTOP and SIGCONT arrive asynchronously on POSIX: poll the status."""
    end = time.time() + timeout
    while True:
        is_stopped = psutil.Process(pid).status() == psutil.STATUS_STOPPED
        if is_stopped == stopped or time.time() >= end:
            return is_stopped == stopped
        time.sleep(0.05)


def _wait_gone(pid, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if not psutil.pid_exists(pid):
            return True
        try:
            if psutil.Process(pid).status() == psutil.STATUS_ZOMBIE:
                return True
        except psutil.NoSuchProcess:
            return True
        time.sleep(0.1)
    return False


# ── 68: Stop and Pause reach the engine's own child processes ──

def test_stop_kills_the_workers_child():
    mp = ManagedProcess()
    t, worker = _start_parent(mp)
    try:
        mp.stop()
        t.join(timeout=10)
        assert _wait_gone(worker), "Stop left the worker process running"
    finally:
        _kill_quietly(worker)


def test_pause_suspends_the_workers_child():
    mp = ManagedProcess()
    t, worker = _start_parent(mp)
    time.sleep(1.5)   # a run being paused is past its start-up
    try:
        assert mp.pause()
        assert _status_becomes(worker, stopped=True)
        assert mp.resume()
        assert _status_becomes(worker, stopped=False)
    finally:
        mp.stop()
        t.join(timeout=10)
        _kill_quietly(worker)


# John's launcher goes one step further: john.exe starts a process that
# starts the worker and exits, so the worker's parent is gone and a process
# tree no longer leads to it. Windows: a job object holds it.
_LAUNCHER = [sys.executable, "-c",
             "import subprocess, sys, time\n"
             "mid = subprocess.run([sys.executable, '-c', "
             "'import subprocess, sys; "
             "w = subprocess.Popen([sys.executable, \"-c\", \"import time; time.sleep(60)\"], "
             "creationflags=0x00000008); print(w.pid, flush=True)'], "
             "capture_output=True, text=True)\n"
             "print(mid.stdout.strip(), flush=True)\n"
             "time.sleep(60)\n"]


def _start_launcher(mp):
    lines = []
    got = threading.Event()

    def on_output(line):
        lines.append(line)
        got.set()

    t = threading.Thread(target=mp.stream_process,
                         args=(_LAUNCHER, ".", on_output, lambda: None),
                         kwargs={"store_proc": True}, daemon=True)
    t.start()
    assert got.wait(20), "the launcher did not report its worker"
    time.sleep(1.5)
    return t, int(lines[0].strip())


@pytest.mark.skipif(sys.platform != "win32", reason="job objects are Windows only")
def test_stop_kills_a_worker_whose_parent_exited():
    mp = ManagedProcess()
    t, worker = _start_launcher(mp)
    try:
        assert psutil.pid_exists(worker)
        mp.stop()
        t.join(timeout=10)
        assert _wait_gone(worker), "Stop left the orphaned worker running"
    finally:
        _kill_quietly(worker)


@pytest.mark.skipif(sys.platform != "win32", reason="job objects are Windows only")
def test_pause_suspends_a_worker_whose_parent_exited():
    mp = ManagedProcess()
    t, worker = _start_launcher(mp)
    try:
        assert mp.pause()
        assert _status_becomes(worker, stopped=True)
        assert mp.resume()
        assert _status_becomes(worker, stopped=False)
    finally:
        mp.stop()
        t.join(timeout=10)
        _kill_quietly(worker)


# ── 66: John's "Note: ... (property of the hash)" is not a cracked password ──

def test_john_note_line_is_not_a_crack():
    from core.jtr_event_parser import parse_jtr_line
    ev = parse_jtr_line("Note: Passwords longer than 7 split (property of the hash)\n")
    assert not ev or ev.get("type") != "hash_cracked"


def test_john_crack_line_still_parsed():
    from core.jtr_event_parser import parse_jtr_line
    ev = parse_jtr_line("secret123        (enc.zip/note.txt)\n")
    assert ev["type"] == "hash_cracked"
    assert ev["data"] == {"hash": "enc.zip/note.txt", "password": "secret123"}


# ── 62: hashcat's CUDA SDK warning is not a device ──

def test_cuda_sdk_warning_is_not_a_device():
    from core.hc_event_parser import parse_hc_line
    ev = parse_hc_line("* Device #1: CUDA SDK Toolkit not installed or incorrectly installed.\n")
    assert not ev or ev.get("type") != "device_info"


def test_real_device_lines_still_parsed():
    from core.hc_event_parser import parse_hc_line
    ev = parse_hc_line("* Device #01: NVIDIA GeForce RTX 5060 Laptop GPU, "
                       "8000/8123 MB (2030 MB allocatable), 26MCU\n")
    assert ev["type"] == "device_info"
    assert ev["data"]["name"] == "NVIDIA GeForce RTX 5060 Laptop GPU"
    assert ev["data"]["memory_total"] == "8123"


# ── 63: Save & exit by signal before hashcat wrote its .restore ──

def _checkpoint_api(tmp_path, *, by_signal, restore_exists, position_saved=None, queue=False):
    from unittest.mock import MagicMock
    from ui.api_crack import CrackMixin

    class Api(CrackMixin):
        def __init__(self, mgr):
            self._crack_manager = mgr
            self.emitted = []

        def _emit_event(self, ev):
            self.emitted.append(ev)

    restore = tmp_path / "job.restore"
    if restore_exists:
        restore.write_bytes(b"x")
    mgr = MagicMock()
    mgr.active_process_alive = True
    mgr.running_engine_name = "hashcat"
    if position_saved is None:
        position_saved = restore_exists
    # checkpoint_age: seconds since hashcat saved a position, None before that.
    mgr.checkpoint_age.return_value = 5.0 if position_saved else None
    mgr.checkpoint_by_signal = by_signal
    mgr.queue_active = queue
    mgr.last_session_info = ("job", str(restore))
    return Api(mgr), mgr


def test_signal_checkpoint_before_the_restore_file_is_refused(tmp_path):
    api, mgr = _checkpoint_api(tmp_path, by_signal=True, restore_exists=False)
    res = api.checkpoint_crack()
    assert res["data"]["requested"] is False
    assert "Nothing to save yet" in res["data"]["reason"]
    mgr.checkpoint.assert_not_called()


def test_signal_checkpoint_after_the_restore_file_is_sent(tmp_path):
    api, mgr = _checkpoint_api(tmp_path, by_signal=True, restore_exists=True)
    api.checkpoint_crack()
    mgr.checkpoint.assert_called_once()


def test_signal_checkpoint_before_a_saved_position_is_refused(tmp_path):
    # hashcat may write its first .restore before it has finished a word
    # (words_cur 0): the signal would keep position 0.
    api, mgr = _checkpoint_api(tmp_path, by_signal=True, restore_exists=True,
                               position_saved=False)
    res = api.checkpoint_crack()
    assert res["data"]["requested"] is False
    mgr.checkpoint.assert_not_called()


def test_signal_checkpoint_in_a_queue_is_sent(tmp_path):
    # A queue saves its step: on Restore a step without a .restore starts over.
    api, mgr = _checkpoint_api(tmp_path, by_signal=True, restore_exists=False, queue=True)
    api.checkpoint_crack()
    mgr.checkpoint.assert_called_once()


def test_key_checkpoint_before_the_restore_file_is_sent(tmp_path):
    # The [c] key makes hashcat save at its next restore point: nothing is lost.
    api, mgr = _checkpoint_api(tmp_path, by_signal=False, restore_exists=False)
    api.checkpoint_crack()
    mgr.checkpoint.assert_called_once()


# ── 65: Office and PDF hashes get the mode of their version ──

@pytest.mark.parametrize("version, mode", [("2007", "9400"), ("2010", "9500"), ("2013", "9600")])
def test_office_mode_follows_the_version(version, mode):
    from core.detector import detect_hash_type, extract_m_value
    h = f"$office$*{version}*100000*256*16*f92a7063d65515970c98514525ef0f79*ae0aed5b47*6a38b77c60"
    assert extract_m_value(detect_hash_type(h)) == mode


@pytest.mark.parametrize("head, mode", [("1*2*40", "10400"), ("2*3*128", "10500"),
                                        ("4*4*128", "10500"), ("5*5*256", "10600"),
                                        ("5*6*256", "10700")])
def test_pdf_mode_follows_the_revision(head, mode):
    from core.detector import detect_hash_type, extract_m_value
    h = f"$pdf${head}*-1028*1*16*c015cff8dbf99345ac91c84a45667784*32*1f300cd939dd5cf0920c787f12d16be2"
    assert extract_m_value(detect_hash_type(h)) == mode


# ── 69: the log file keeps libraries' debug lines (with hashes) out ──

@pytest.mark.parametrize("debug, kept", [(False, False), (True, True)])
def test_log_file_debug_lines_only_with_debug(tmp_path, monkeypatch, debug, kept):
    import logging
    from core import log_config
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    root.handlers = []
    monkeypatch.setattr(log_config, "LOG_FILE", tmp_path / "shatter.log")
    try:
        log_config.setup_logging(debug=debug)
        # name-that-hash logs every hash it looks at on the root logger
        logging.debug("5f4dcc3b5aa765d61d8327deb882cf99")
        logging.getLogger("core.x").info("an info line")
        for h in root.handlers:
            h.flush()
        text = (tmp_path / "shatter.log").read_text(encoding="utf-8")
        assert ("5f4dcc3b5aa765d61d8327deb882cf99" in text) is kept
        assert "an info line" in text
    finally:
        for h in root.handlers:
            h.close()
        root.handlers = saved_handlers
        root.setLevel(saved_level)


# ── 72: a *2john Perl script without Perl says that Perl is missing ──

def test_missing_perl_is_named(tmp_path, monkeypatch):
    import shutil
    from core import extractor
    (tmp_path / "7z2john.pl").write_text("#!/usr/bin/perl\n")
    real_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: None if n == "perl" else real_which(n, *a, **k))
    with pytest.raises(FileNotFoundError, match="Perl"):
        extractor.resolve_tool(tmp_path, "7z2john", ".pl")


# ── 64: hashcat's exit 2 names the temperature limit ──

def test_abort_message_names_the_temperature_limit():
    from core.hc_engine import HashcatEngine
    assert "temperature" in HashcatEngine._hashcat_exit_message(2).lower()


# ── John stopped by the user says so, not "exited with code 1" ──

def test_stopped_john_run_says_stopped(tmp_path, monkeypatch):
    from unittest.mock import MagicMock
    from core.jtr_engine import JtrEngine
    john = tmp_path / ("john.exe" if sys.platform == "win32" else "john")
    john.write_text("")
    eng = JtrEngine(jtr_dir=tmp_path)
    monkeypatch.setattr(eng, "prepare_input", lambda *a, **k: None)
    monkeypatch.setattr(eng, "write_input", lambda s: tmp_path / "h.txt")
    monkeypatch.setattr(eng, "_build_jtr_cmd", lambda *a: ["john"])
    eng.process = MagicMock()
    eng.process.stop_requested = True
    eng.process.stream_process.return_value = 1   # TerminateProcess(…, 1) on Windows
    out = []
    eng.set_callbacks(out.append, lambda: None)
    eng.run_crack("abc", None, {})
    text = "".join(out)
    assert "stopped" in text.lower() and "exited with code" not in text


# ── Review of PR #25: a closed job is never queried, a failed pause is undone ──

@pytest.mark.skipif(sys.platform != "win32", reason="job objects are Windows only")
def test_closed_job_does_not_reach_the_kernel():
    # A NULL job handle means "the calling process's job": pids() on a closed
    # job would list Shatter itself, and Pause would suspend it.
    from unittest.mock import MagicMock
    from core.process import _Job
    job = _Job()
    job.close()
    job._k32 = MagicMock()
    assert job.pids() == []
    job.terminate()
    job._k32.QueryInformationJobObject.assert_not_called()
    job._k32.TerminateJobObject.assert_not_called()


def test_failed_suspend_resumes_what_it_suspended(monkeypatch):
    import core.process as process_mod
    state = {}

    class FakeProc:
        def __init__(self, pid):
            self.pid = pid

        def suspend(self):
            if self.pid == 2:
                raise psutil.AccessDenied(self.pid)
            state[self.pid] = "stopped"

        def resume(self):
            state[self.pid] = "running"

    monkeypatch.setattr(process_mod, "_tree_pids", lambda proc, job=None: [1, 2, 3])
    monkeypatch.setattr(process_mod.psutil, "Process", FakeProc)
    with pytest.raises(psutil.AccessDenied):
        process_mod._suspend_tree(object())
    assert state == {1: "running"}
