"""tests/test_process.py — ManagedProcess lifecycle tests (real child processes)."""

import sys
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.process import ManagedProcess

_SLEEPER = [sys.executable, "-c", "import time; time.sleep(30)"]


def _run_in_thread(mp, cmd, on_done=None):
    result = {}
    def _target():
        result["rc"] = mp.stream_process(cmd, cwd=".", on_output=lambda l: None,
                                         on_done=on_done or (lambda: None), store_proc=True)
    t = threading.Thread(target=_target, daemon=True)
    t.start()
    return t, result


def test_stop_before_spawn_kills_process():
    mp = ManagedProcess()
    mp.arm()
    mp.stop()  # user pressed Stop while the run was still "Starting..."
    t, result = _run_in_thread(mp, _SLEEPER)
    t.join(timeout=5)
    assert not t.is_alive(), "process kept running after an early stop"
    assert result["rc"] != 0


def test_arm_clears_earlier_stop():
    mp = ManagedProcess()
    mp.stop()
    mp.arm()
    t, _ = _run_in_thread(mp, _SLEEPER)
    time.sleep(0.5)
    assert mp.is_running
    mp.stop()
    t.join(timeout=5)
    assert not t.is_alive()


def test_on_done_called_once_when_rejected():
    mp = ManagedProcess()
    first, _ = _run_in_thread(mp, _SLEEPER)
    time.sleep(0.5)
    done = MagicMock()
    rc = mp.stream_process(_SLEEPER, cwd=".", on_output=lambda l: None,
                           on_done=done, store_proc=True)
    assert rc == -1
    assert done.call_count == 1
    mp.stop()
    first.join(timeout=5)


def test_external_hashcat_does_not_block():
    fake = MagicMock()
    fake.info = {"name": "hashcat"}
    with patch("psutil.process_iter", return_value=[fake]):
        assert ManagedProcess().is_running is False
