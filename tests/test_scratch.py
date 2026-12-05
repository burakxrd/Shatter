"""tests/test_scratch.py — temp/ pruning at startup."""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import scratch
from core.scratch import prune_scratch

OLD = time.time() - 30 * 24 * 3600


def _make(folder, names, mtime=OLD):
    for n in names:
        p = folder / n
        p.write_text("x")
        os.utime(p, (mtime, mtime))


def test_prune_keeps_saved_sessions_files(tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    (sessions / "job.restore").write_bytes(b"x")
    (sessions / "q.queue.json").write_text("{}")
    keep = ["cracked_job.txt", "target_job.txt", "cracked_q_s2.txt", "show_q.txt",
            "config.json", "speeds.json", "shatter.log", "ladders.json"]
    gone = ["cracked_old.txt", "target_old.txt", "show_old.txt", "jtr_list_x_jtr.txt",
            "jtr_x.pot", "cracked_jobless.txt",
            # a saved 'job' does not shield another session named job_x
            "target_job_x.txt", "jtr_job_jtr.pot"]
    _make(tmp_path, keep + gone)
    assert prune_scratch(tmp_path, sessions) == len(gone)
    left = {p.name for p in tmp_path.iterdir()}
    assert set(keep) <= left and not (set(gone) & left)
    assert (sessions / "job.restore").exists()


def test_recent_files_are_kept(tmp_path):
    _make(tmp_path, ["target_moved.txt"], mtime=time.time() - 3600)
    assert prune_scratch(tmp_path, tmp_path / "sessions") == 0
    assert (tmp_path / "target_moved.txt").exists()


def test_skipped_while_another_shatter_runs(tmp_path, monkeypatch):
    _make(tmp_path, ["cracked_old.txt"])
    monkeypatch.setattr(scratch, "other_instance_running", lambda d: True)
    assert prune_scratch(tmp_path, tmp_path / "sessions") == 0
    assert (tmp_path / "cracked_old.txt").exists()


def test_own_or_stale_pid_is_not_another_instance(tmp_path):
    (tmp_path / "shatter.pid").write_text(str(os.getpid()))
    assert not scratch.other_instance_running(tmp_path)
    (tmp_path / "shatter.pid").write_text("999999999")
    assert not scratch.other_instance_running(tmp_path)
    (tmp_path / "shatter.pid").write_text("junk")
    assert not scratch.other_instance_running(tmp_path)
