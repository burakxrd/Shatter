"""tests/test_queue_runner.py — CrackManager.run_queue with a fake hashcat."""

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
    plan = {}          # step number -> (lines, outcome)
    calls = []
    monkeypatch.setattr(eng, "show_lines", lambda *a, **k: [])

    def fake_run(hash_value, m_value, settings):
        n = len(calls) + 1
        calls.append(dict(settings))
        eng.prepare_input(hash_value, m_value, settings)
        sess = settings["session_name"]
        eng._last_session = sess
        eng._last_restore_file = tmp_path / "s" / f"{sess}.restore"
        eng.last_outfile = eng.outfile_path(sess + settings.get("outfile_suffix", ""))
        lines, outcome = plan.get(n, ([], "exhausted"))
        eng.last_outfile.write_text("".join(f"{l}\n" for l in lines))
        if outcome == "saved":
            eng._last_restore_file.write_text("restore")
        eng.last_outcome = outcome
        eng._on_done()
    eng.run_crack = fake_run

    out = {"rows": [], "steps": [], "text": [], "done": 0}

    def run(hash_value=f"{A}\n{B}\n{C}", steps=STEPS, **settings):
        s = {"engine": "hashcat", "device": "1"}
        s.update(settings)
        mgr.mark_starting()
        mgr.run_queue(hash_value, "0", s, steps,
                      out["text"].append, lambda: out.__setitem__("done", out["done"] + 1),
                      lambda rows, summary: out["rows"].extend(rows),
                      lambda i, state, n: out["steps"].append((i, state, n)))
        return out
    return mgr, plan, calls, run, tmp_path


def test_runs_steps_in_order_and_stamps_step(env):
    mgr, plan, calls, run, _ = env
    plan[2] = ([f"{B}:test"], "exhausted")
    out = run(session_name="q1")
    assert [c.get("mask") for c in calls] == [None, "?d?d?d?d", "?a?a?a"]
    assert [(r.hash, r.step) for r in out["rows"]] == [(B, 2)]
    assert out["steps"] == [(0, "running", 0), (0, "done", 0), (1, "running", 0),
                            (1, "done", 1), (2, "running", 0), (2, "done", 0)]
    assert out["done"] == 1 and not mgr.is_running


def test_stops_when_all_cracked(env):
    mgr, plan, calls, run, _ = env
    plan[1] = ([f"{A}:password", f"{B}:test", f"{C}:123456"], "finished")
    out = run(session_name="q1")
    assert len(calls) == 1
    assert out["steps"][-2:] == [(1, "skipped", 0), (2, "skipped", 0)]


def test_stop_leaves_rest_waiting_and_cleans_up(env):
    mgr, plan, calls, run, tmp = env
    plan[2] = ([], "stopped")
    out = run(session_name="q1", disable_potfile=True)
    assert len(calls) == 2
    assert (2, "running", 0) not in out["steps"]
    assert not queue_file_path("q1").exists()
    assert not list((tmp / "s").glob("q1*"))


def test_failed_step_ends_queue(env):
    mgr, plan, calls, run, _ = env
    plan[1] = ([], "failed")
    out = run(session_name="q1")
    assert len(calls) == 1
    assert (0, "failed", 0) in out["steps"] and out["done"] == 1


def test_engine_exception_fails_step(env):
    mgr, plan, calls, run, _ = env
    def boom(*a):
        raise ValueError('Session "q1" already has a saved checkpoint.')
    mgr.hc_engine.run_crack = boom
    out = run(session_name="q1")
    assert (0, "failed", 0) in out["steps"]
    assert any("already has a saved checkpoint" in t for t in out["text"])
    assert out["done"] == 1 and not mgr.is_running


def test_save_writes_queue_file(env):
    mgr, plan, calls, run, _ = env
    plan[1] = ([f"{A}:password"], "exhausted")
    plan[2] = ([f"{B}:test"], "saved")
    run(session_name="q1")
    q = QueueFile.load(queue_file_path("q1"))
    assert q.current == 1 and q.states == ["done", "running", "waiting"]
    assert q.cracked == [1, 1, 0]
    assert [(r["hash"], r["step"]) for r in q.rows] == [(A, 1), (B, 2)]
    assert q.hash_value == f"{A}\n{B}\n{C}" and q.m_value == "0"
    assert q.settings["session_name"] == "q1"


def test_potfile_off_uses_queue_potfile(env):
    mgr, plan, calls, run, tmp = env
    run(session_name="q1", disable_potfile=True)
    pot = str(tmp / "s" / "q1.pot")
    assert all(c.get("potfile_path") == pot and not c.get("disable_potfile") for c in calls)
    assert not Path(pot).exists()


def test_each_step_own_outfile(env):
    mgr, plan, calls, run, _ = env
    run(session_name="q1")
    assert [c["outfile_suffix"] for c in calls] == ["_s1", "_s2", "_s3"]


def test_default_session_name_used(env):
    mgr, plan, calls, run, _ = env
    run()
    assert calls[0]["session_name"].startswith("queue-")


def test_john_refused(env):
    mgr, plan, calls, run, _ = env
    out = run(engine="jtr")
    assert not calls and out["done"] == 1
    assert any("needs hashcat" in t for t in out["text"])


def test_step_problem_refused(env):
    mgr, plan, calls, run, _ = env
    out = run(steps=[STEPS[0], {"attack_mode": "3"}])
    assert not calls and any("Step 2 needs a mask" in t for t in out["text"])


def test_existing_queue_name_refused(env):
    mgr, plan, calls, run, _ = env
    queue_file_path("q1").write_text("{}")
    out = run(session_name="q1")
    assert not calls and any("q1" in t and "saved queue" in t for t in out["text"])


def test_leftover_restore_of_own_step_removed(env):
    """hashcat may keep the session's .restore after a finished step; the next
    step of the same queue must start without it (a named session with a
    .restore is refused)."""
    mgr, plan, calls, run, tmp = env
    orig = mgr.hc_engine.run_crack
    seen = []

    def run_and_leave(h, m, s):
        seen.append((tmp / "s" / f"{s['session_name']}.restore").exists())
        orig(h, m, s)
        (tmp / "s" / f"{s['session_name']}.restore").write_text("x")
    mgr.hc_engine.run_crack = run_and_leave
    run(session_name="q1")
    assert seen == [False, False, False]


def test_existing_checkpoint_of_same_name_kept(env):
    """A .restore the user saved earlier under this session name is never
    deleted: the queue is refused instead."""
    mgr, plan, calls, run, tmp = env
    ck = tmp / "s" / "work.restore"
    ck.write_text("user checkpoint")
    out = run(session_name="work")
    assert not calls and ck.read_text() == "user checkpoint"
    assert any("work" in t and "checkpoint" in t for t in out["text"])
