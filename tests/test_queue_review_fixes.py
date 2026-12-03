"""tests/test_queue_review_fixes.py — findings of the final review of the attack queue."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
import ui.api_config as api_config
from core.attack_queue import QueueFile, queue_file_path
from core.crack_manager import CrackManager
from tests.test_queue_runner import STEPS, env  # noqa: F401  (fixture)


def _saved(tmp_path, **kw):
    q = QueueFile(session="q1", steps=STEPS, states=["done", "running", "waiting"],
                  cracked=[0, 0, 0], current=1, hash_value="5f4dcc3b5aa765d61d8327deb882cf99",
                  m_value="0", settings={"session_name": "q1"}, rows=[], potfile=None)
    for k, v in kw.items():
        setattr(q, k, v)
    return q


# ── I1: Save & exit between two steps ──

def test_checkpoint_between_steps_saves_queue(env):
    mgr, plan, calls, run, tmp = env
    orig = mgr.hc_engine.run_crack

    def step_then_checkpoint(h, m, s):
        orig(h, m, s)
        if len(calls) == 1:
            mgr.checkpoint()          # pressed after step 1's hashcat has ended
    mgr.hc_engine.run_crack = step_then_checkpoint
    out = run(session_name="q1")
    assert len(calls) == 1
    q = QueueFile.load(queue_file_path("q1"))
    assert q.current == 1 and q.states == ["done", "waiting", "waiting"]
    assert any("Queue saved" in t for t in out["text"])


# ── I2: queue file values are validated before they are used for files ──

def test_load_rejects_bad_session(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path)
    p = tmp_path / "q1.queue.json"
    _saved(tmp_path, session="../../x").save(p)
    with pytest.raises(ValueError):
        QueueFile.load(p)


def test_load_rejects_foreign_potfile(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path)
    p = tmp_path / "q1.queue.json"
    _saved(tmp_path, potfile=str(tmp_path / "thesis.docx")).save(p)
    with pytest.raises(ValueError):
        QueueFile.load(p)
    _saved(tmp_path, potfile=str(tmp_path / "q1.pot")).save(p)
    assert QueueFile.load(p).potfile == str(tmp_path / "q1.pot")


# ── I3: restore works on the file the user picked ──

def test_renamed_queue_refused_and_files_kept(env):
    mgr, plan, calls, run, tmp = env
    s = tmp / "s"
    _saved(tmp).save(s / "bar.queue.json")          # saved as q1, renamed to bar
    (s / "q1.restore").write_text("someone else's checkpoint")
    out = {"text": [], "done": 0}
    mgr.mark_starting()
    mgr.run_queue_restore(str(s / "bar.queue.json"), out["text"].append,
                          lambda: out.__setitem__("done", 1))
    assert not calls and out["done"] == 1
    assert (s / "bar.queue.json").exists() and (s / "q1.restore").exists()
    assert any("saved as" in t for t in out["text"])


def test_queue_outside_sessions_folder_refused(env):
    mgr, plan, calls, run, tmp = env
    other = tmp / "elsewhere"
    other.mkdir()
    _saved(tmp).save(other / "q1.queue.json")
    out = {"text": []}
    mgr.mark_starting()
    mgr.run_queue_restore(str(other / "q1.queue.json"), out["text"].append, lambda: None)
    assert not calls and (other / "q1.queue.json").exists()
    assert any("sessions folder" in t for t in out["text"])


# ── M1 → Important: a failed queue save keeps the checkpoint ──

def test_failed_save_keeps_checkpoint(env, monkeypatch):
    mgr, plan, calls, run, tmp = env
    plan[1] = ([], "saved")

    def no_space(self, path):
        raise OSError("No space left on device")
    monkeypatch.setattr(QueueFile, "save", no_space)
    out = run(session_name="q1", disable_potfile=True)
    assert (tmp / "s" / "q1.restore").exists()
    assert any("No space left" in t for t in out["text"])


# ── M2 → Important: saved queues live in their own file ──

def test_ladders_file_separate_from_config(tmp_path, monkeypatch):
    monkeypatch.setattr(api_config, "CONFIG_FILE", tmp_path / "config.json")
    monkeypatch.setattr(api_config, "LADDERS_FILE", tmp_path / "ladders.json")
    from tests.test_api_queue import FakeApi
    from unittest.mock import MagicMock
    api = FakeApi(MagicMock())
    api.save_ladder("mine", STEPS, False)
    stale = {"mask": "?a"}                     # an autosave built before the ladder
    api.save_config(stale)
    assert json.loads((tmp_path / "ladders.json").read_text())["mine"] == STEPS
    assert "ladders" not in json.loads((tmp_path / "config.json").read_text())
