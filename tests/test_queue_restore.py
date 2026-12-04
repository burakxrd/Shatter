"""tests/test_queue_restore.py — Restore of a queue saved by Save & exit."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
from core.attack_queue import QueueFile, queue_file_path
from core.crack_manager import CrackManager

A = "5f4dcc3b5aa765d61d8327deb882cf99"
B = "098f6bcd4621d373cade4e832627b4f6"
C = "e10adc3949ba59abbe56e057f20f883e"
STEPS = [{"attack_mode": "0", "wordlist": "/w.txt"},
         {"attack_mode": "3", "mask": "?d?d?d?d"},
         {"attack_mode": "3", "mask": "?a?a?a"}]


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path / "s")
    (tmp_path / "s").mkdir()
    mgr = CrackManager()
    eng = mgr.hc_engine
    monkeypatch.setattr(eng, "show_lines", lambda *a, **k: [])
    calls = []

    def fake_crack(hash_value, m_value, settings):
        calls.append(("crack", settings.get("outfile_suffix")))
        eng.prepare_input(hash_value, m_value, settings)
        eng.last_outfile = eng.outfile_path(settings["session_name"] + settings["outfile_suffix"])
        eng.last_outfile.write_text(f"{C}:123456\n" if settings["outfile_suffix"] == "_s3" else "")
        eng.last_outcome = "exhausted"
        eng._on_done()

    def fake_restore(session, restore_file):
        calls.append(("restore", session))
        out = eng.outfile_path(f"{session}_s2")
        out.write_text(f"{B}:test\n")
        eng.last_outcome = "exhausted"
        eng._on_done()
    eng.run_crack = fake_crack
    eng.run_restore = fake_restore
    monkeypatch.setattr(hc.HashcatEngine, "restore_outfile",
                        staticmethod(lambda p: tmp_path / "cracked_q1_s2.txt"))

    def saved(**kw):
        q = QueueFile(session="q1", steps=STEPS, states=["done", "running", "waiting"],
                      cracked=[1, 0, 0], current=1, hash_value=f"{A}\n{B}\n{C}", m_value="0",
                      settings={"session_name": "q1", "device": "1"},
                      rows=[{"key": "e1", "step": 1, "account": None, "hash": A,
                             "password": "password", "source": "run"}], potfile=None)
        for k, v in kw.items():
            setattr(q, k, v)
        q.save(queue_file_path("q1"))
        return q

    out = {"rows": [], "steps": [], "text": [], "done": 0, "summaries": []}

    def restore(path):
        mgr.mark_starting()
        mgr.run_queue_restore(str(path), out["text"].append,
                              lambda: out.__setitem__("done", out["done"] + 1),
                              lambda rows, s: (out["rows"].extend(rows), out["summaries"].append(s)),
                              lambda i, st, n: out["steps"].append((i, st, n)))
        return out
    return mgr, calls, saved, restore, tmp_path


def test_restore_from_queue_file_without_restore(env):
    mgr, calls, saved, restore, tmp = env
    saved()
    out = restore(queue_file_path("q1"))
    assert calls == [("crack", "_s2"), ("crack", "_s3")]
    assert any("Step 2 had not saved a position yet" in t for t in out["text"])
    assert out["done"] == 1 and not mgr.is_running


def test_restore_from_restore_file_resumes_step(env):
    mgr, calls, saved, restore, tmp = env
    saved()
    rf = tmp / "s" / "q1.restore"
    rf.write_text("x")
    out = restore(rf)
    assert calls == [("restore", "q1"), ("crack", "_s3")]
    assert sorted((r.hash, r.step) for r in out["rows"]) == sorted([(A, 1), (B, 2), (C, 3)])


def test_restore_pasted_target_and_rows(env):
    mgr, calls, saved, restore, tmp = env
    saved()
    out = restore(queue_file_path("q1"))
    first = out["rows"][0]
    assert (first.hash, first.password, first.step) == (A, "password", 1)
    assert out["summaries"][0] == (1, 3)


def test_restore_removes_queue_file_when_done(env):
    mgr, calls, saved, restore, tmp = env
    saved()
    restore(queue_file_path("q1"))
    assert not queue_file_path("q1").exists()


def test_queue_for_plain_restore_is_none(env):
    mgr, calls, saved, restore, tmp = env
    rf = tmp / "s" / "solo.restore"
    rf.write_text("x")
    assert mgr.queue_for(str(rf)) is None
    saved()
    assert mgr.queue_for(str(tmp / "s" / "q1.restore")).session == "q1"
    assert mgr.queue_for(str(queue_file_path("q1"))).current == 1


def test_failed_restore_keeps_queue_and_checkpoint(env):
    """A restored queue whose resumed step fails keeps its files for a retry."""
    mgr, calls, saved, restore, tmp = env
    saved()
    rf = tmp / "s" / "q1.restore"
    rf.write_text("x")
    eng = mgr.hc_engine

    def broken_restore(session, restore_file):
        raise OSError("hashcat not found")
    eng.run_restore = broken_restore
    out = restore(rf)
    assert out["done"] == 1 and not mgr.is_running
    assert rf.exists()
    q = QueueFile.load(queue_file_path("q1"))
    assert q.current == 1
    assert any("Queue kept" in t for t in out["text"])
    # The retry resumes the same step.
    eng.run_restore = lambda s, f: (calls.append(("restore", s)),
                                    setattr(eng, "last_outcome", "exhausted"), eng._on_done())
    calls.clear()
    restore(rf)
    assert calls == [("restore", "q1"), ("crack", "_s3")]
    assert not queue_file_path("q1").exists() and not rf.exists()


def test_failed_later_step_of_restore_saves_that_step(env):
    """Step 3 fails after the restored step 2 finished: the kept queue resumes at step 3."""
    mgr, calls, saved, restore, tmp = env
    saved()
    eng = mgr.hc_engine

    def crack(hash_value, m_value, settings):
        calls.append(("crack", settings["outfile_suffix"]))
        if settings["outfile_suffix"] == "_s3":
            eng.last_outcome = "failed"
        else:
            eng.last_outcome = "exhausted"
        eng._on_done()
    eng.run_crack = crack
    restore(queue_file_path("q1"))
    q = QueueFile.load(queue_file_path("q1"))
    assert q.current == 2
    assert q.states[1] == "done"


def test_failed_fresh_queue_still_cleans_up(env):
    mgr, calls, saved, restore, tmp = env
    eng = mgr.hc_engine

    def crack(hash_value, m_value, settings):
        eng.prepare_input(hash_value, m_value, settings)
        eng.last_outcome = "failed"
        eng._on_done()
    eng.run_crack = crack
    mgr.mark_starting()
    mgr.run_queue(f"{A}\n{B}", "0", {"session_name": "fresh", "device": "1"}, STEPS,
                  lambda t: None, lambda: None)
    assert not queue_file_path("fresh").exists()


def test_speed_probe_falls_back_to_optimized(env):
    """hashcat 7 has no -B: the pure probe finds nothing, then -b is used."""
    mgr, calls, saved, restore, tmp = env
    eng = mgr.hc_engine
    asked = []

    def fake_measure(mode, device, pure=False):
        asked.append(pure)
        return None if pure else 42.0
    eng.measure_speed = fake_measure
    got = []
    mgr.mark_starting()
    mgr.run_speed_probe("0", "1", True, lambda l: None, lambda h, k: got.append((h, k)))
    assert asked == [True, False] and got == [(42.0, "optimized")]
    assert not mgr.is_running


def test_speed_probe_error_ends_cleanly(env):
    mgr, calls, saved, restore, tmp = env

    def boom(mode, device, pure=False):
        raise FileNotFoundError("Hashcat not configured.")
    mgr.hc_engine.measure_speed = boom
    got, out = [], []
    mgr.mark_starting()
    mgr.run_speed_probe("0", "1", False, out.append, lambda h, k: got.append((h, k)))
    assert got == [(None, "optimized")] and any("not configured" in o for o in out)
    assert not mgr.is_running


# ── Stop on a restored queue keeps it (Windows test batch 2, open item 11) ──

def test_stopped_restore_keeps_queue_and_checkpoint(env):
    """Stop while the restored step resumes: the saved queue was there before
    this run, so it stays for a later Restore instead of being deleted."""
    mgr, calls, saved, restore, tmp = env
    saved()
    rf = tmp / "s" / "q1.restore"
    rf.write_text("x")
    eng = mgr.hc_engine

    def stopped_restore(session, restore_file):
        calls.append(("restore", session))
        eng.last_outcome = "stopped"
        eng._on_done()
    eng.run_restore = stopped_restore
    out = restore(rf)
    assert calls == [("restore", "q1")]
    assert out["done"] == 1 and not mgr.is_running
    assert rf.exists()
    q = QueueFile.load(queue_file_path("q1"))
    assert q.current == 1
    assert any("Queue kept" in t for t in out["text"])


def test_stopped_later_step_of_restore_saves_that_step(env):
    """Stop in step 3 after the restored step 2 finished: the kept queue
    resumes at step 3."""
    mgr, calls, saved, restore, tmp = env
    saved()
    eng = mgr.hc_engine

    def crack(hash_value, m_value, settings):
        calls.append(("crack", settings["outfile_suffix"]))
        eng.last_outcome = "stopped" if settings["outfile_suffix"] == "_s3" else "exhausted"
        eng._on_done()
    eng.run_crack = crack
    restore(queue_file_path("q1"))
    q = QueueFile.load(queue_file_path("q1"))
    assert q.current == 2
    assert q.states[1] == "done" and q.states[2] == "waiting"


def test_stopped_fresh_queue_still_cleans_up(env):
    """A new queue has no saved state to lose: Stop discards it as before."""
    mgr, calls, saved, restore, tmp = env
    eng = mgr.hc_engine

    def crack(hash_value, m_value, settings):
        eng.prepare_input(hash_value, m_value, settings)
        (tmp / "s" / "fresh.restore").write_text("x")
        eng.last_outcome = "stopped"
        eng._on_done()
    eng.run_crack = crack
    mgr.mark_starting()
    mgr.run_queue(f"{A}\n{B}", "0", {"session_name": "fresh", "device": "1"}, STEPS,
                  lambda t: None, lambda: None)
    assert not queue_file_path("fresh").exists()
    assert not (tmp / "s" / "fresh.restore").exists()
