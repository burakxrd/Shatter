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


def test_prune_keeps_saved_sessions_files(tmp_path, monkeypatch):
    # A Shatter open on this machine must not make the test skip the prune.
    monkeypatch.setattr(scratch, "other_instance_running", lambda d: False)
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


def test_instance_detection(monkeypatch):
    import psutil

    class P:
        def __init__(self, pid, exe="", cmd=()):
            self.pid, self._exe, self._cmd = pid, exe, list(cmd)
        def exe(self): return self._exe
        def name(self): return Path(self._exe).name
        def cmdline(self): return self._cmd

    me = psutil.Process()
    others = [P(me.pid, "/usr/bin/python3", ["python3", "shatter.pyw"]),
              P(1, "/usr/bin/bash", ["bash"]),
              P(424242, "/usr/bin/vim", ["vim", "shatter.pyw.bak"])]
    monkeypatch.setattr(psutil, "process_iter", lambda *a, **k: iter(others))
    assert not scratch.other_instance_running()
    others.append(P(424243, "C:/Apps/Shatter/Shatter.exe"))
    assert scratch.other_instance_running()
    others[-1] = P(424243, "/usr/bin/python3", ["python3", "/src/Shatter/shatter.pyw"])
    assert scratch.other_instance_running()


# ── What the prune must never touch ─────────────────────────────────────

def _no_other_instance(monkeypatch):
    monkeypatch.setattr(scratch, "other_instance_running", lambda d: False)


def test_a_link_with_a_scratch_name_is_not_followed_or_deleted(tmp_path, monkeypatch):
    """temp/ is private, but a link there must not make the prune delete the
    file it points to, or the link itself."""
    _no_other_instance(monkeypatch)
    temp = tmp_path / "temp"
    temp.mkdir()
    precious = tmp_path / "precious.txt"
    _make(tmp_path, ["precious.txt"])
    link = temp / "cracked_old.txt"
    try:
        os.symlink(precious, link)
    except (OSError, NotImplementedError):
        import pytest
        pytest.skip("cannot create symlinks here")
    assert prune_scratch(temp, temp / "sessions") == 0
    assert precious.exists() and link.is_symlink()


def test_folders_and_files_below_temp_are_left_alone(tmp_path, monkeypatch):
    _no_other_instance(monkeypatch)
    (tmp_path / "target_dir.txt").mkdir()            # a folder with a scratch name
    sub = tmp_path / "wordlists"
    sub.mkdir()
    _make(sub, ["cracked_old.txt"])                  # scratch name, but not in temp/ itself
    _make(tmp_path, ["hashcat.potfile", "john.pot", "cracked_old.log", "notes_cracked_old.txt"])
    assert prune_scratch(tmp_path, tmp_path / "sessions") == 0
    assert (tmp_path / "target_dir.txt").is_dir()
    assert (sub / "cracked_old.txt").exists()
    for n in ["hashcat.potfile", "john.pot", "cracked_old.log", "notes_cracked_old.txt"]:
        assert (tmp_path / n).exists(), n


def test_session_names_with_regex_characters_are_matched_literally(tmp_path, monkeypatch):
    """A saved session named 'a.b' keeps its own files and nothing else: the
    dot is not a wildcard that would also shield 'aXb'."""
    _no_other_instance(monkeypatch)
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    (sessions / "a.b.restore").write_bytes(b"x")
    (sessions / "q+1.queue.json").write_text("{}")
    keep = ["cracked_a.b.txt", "target_q+1_s3.txt", "show_q+1.txt"]
    gone = ["cracked_aXb.txt", "target_qq1_s3.txt", "show_q+11.txt"]
    _make(tmp_path, keep + gone)
    assert prune_scratch(tmp_path, sessions) == len(gone)
    left = {p.name for p in tmp_path.iterdir()}
    assert set(keep) <= left and not (set(gone) & left)


def test_a_week_is_the_line(tmp_path, monkeypatch):
    _no_other_instance(monkeypatch)
    now = time.time()
    _make(tmp_path, ["target_six.txt"], mtime=now - 6 * 24 * 3600)
    _make(tmp_path, ["target_eight.txt"], mtime=now - 8 * 24 * 3600)
    assert prune_scratch(tmp_path, tmp_path / "sessions", now=now) == 1
    assert (tmp_path / "target_six.txt").exists()
    assert not (tmp_path / "target_eight.txt").exists()


def test_missing_temp_folder_is_not_an_error(tmp_path, monkeypatch):
    _no_other_instance(monkeypatch)
    assert prune_scratch(tmp_path / "gone", tmp_path / "sessions") == 0


def test_without_psutil_nothing_is_pruned(tmp_path, monkeypatch):
    """When it cannot tell whether another Shatter is running, it keeps the files."""
    import builtins
    real_import = builtins.__import__

    def no_psutil(name, *a, **k):
        if name == "psutil":
            raise ImportError("no psutil")
        return real_import(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", no_psutil)
    _make(tmp_path, ["cracked_old.txt"])
    assert prune_scratch(tmp_path, tmp_path / "sessions") == 0
    assert (tmp_path / "cracked_old.txt").exists()
