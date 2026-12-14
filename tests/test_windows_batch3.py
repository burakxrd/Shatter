"""tests/test_windows_batch3.py — findings of the third Windows test (62 onwards).

See docs/review/2026-12-02-code-review.md, "Windows test, third batch".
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
        if psutil.pid_exists(worker):
            psutil.Process(worker).kill()


def test_pause_suspends_the_workers_child():
    mp = ManagedProcess()
    t, worker = _start_parent(mp)
    time.sleep(1.5)   # a run being paused is past its start-up
    try:
        assert mp.pause()
        assert psutil.Process(worker).status() == psutil.STATUS_STOPPED
        assert mp.resume()
        assert psutil.Process(worker).status() != psutil.STATUS_STOPPED
    finally:
        mp.stop()
        t.join(timeout=10)
        if psutil.pid_exists(worker):
            psutil.Process(worker).kill()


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
