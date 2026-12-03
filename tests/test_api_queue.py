"""tests/test_api_queue.py — queue and ladder API."""

import json
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import ui.api_config as api_config
from core.attack_queue import QueueFile
from ui.api_config import ConfigMixin
from ui.api_crack import CrackMixin

STEPS = [{"attack_mode": "0", "wordlist": "/w/rockyou.txt"},
         {"attack_mode": "3", "mask": "?d?d"}]


class FakeApi(ConfigMixin, CrackMixin):
    def __init__(self, mgr):
        self._crack_manager = mgr
        self.emitted = []
        self._window = None

    def _emit_event(self, ev):
        self.emitted.append(ev)


def _join():
    for t in threading.enumerate():
        if t is not threading.current_thread() and t.daemon:
            t.join(timeout=5)


@pytest.fixture
def mgr():
    m = MagicMock()
    m.is_running = False
    m.resolve_engine = lambda s, mv: "hashcat"
    m.queue_for = lambda p: None
    m.last_session_info = (None, None)
    return m


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    f = tmp_path / "config.json"
    monkeypatch.setattr(api_config, "CONFIG_FILE", f)
    monkeypatch.setattr(api_config, "LADDERS_FILE", tmp_path / "ladders.json")
    return f


def _ladders(cfg):
    return json.loads((cfg.parent / "ladders.json").read_text())


def test_run_queue_passes_steps_and_step_events(mgr):
    api = FakeApi(mgr)
    res = api.run_queue("abc", "0", {"device": "1"}, STEPS)
    assert res["success"]
    _join()
    args = mgr.run_queue.call_args.args
    assert args[0] == "abc" and args[1] == "0" and args[3] == STEPS
    assert args[2]["engine"] == "hashcat"
    on_step = args[7]
    on_step(1, "done", 4)
    assert {"type": "queue_step", "data": {"index": 1, "state": "done", "cracked": 4}} in api.emitted


def test_run_queue_refused_while_running(mgr):
    mgr.is_running = True
    assert not FakeApi(mgr).run_queue("abc", "0", {}, STEPS)["success"]


def test_restore_of_queue_emits_queue_loaded(mgr, tmp_path):
    q = QueueFile(session="q1", steps=STEPS, states=["done", "running"], cracked=[2, 0],
                  current=1, hash_value="abc", m_value="0", settings={})
    p = tmp_path / "q1.queue.json"
    p.write_text("{}")
    mgr.queue_for = lambda path: q
    api = FakeApi(mgr)
    assert api.run_restore(str(p))["success"]
    _join()
    ev = [e for e in api.emitted if e["type"] == "queue_loaded"][0]["data"]
    assert ev["steps"] == STEPS and ev["states"] == ["done", "running"] and ev["cracked"] == [2, 0]
    assert ev["labels"] == ["Wordlist rockyou.txt", "Mask ?d?d"]
    assert mgr.run_queue_restore.called and not mgr.run_restore.called


def test_plain_restore_unchanged(mgr, tmp_path):
    p = tmp_path / "solo.restore"
    p.write_text("x")
    api = FakeApi(mgr)
    api.run_restore(str(p))
    _join()
    assert mgr.run_restore.called and not mgr.run_queue_restore.called


def test_damaged_queue_file_error(mgr, tmp_path):
    p = tmp_path / "q.queue.json"
    p.write_text("x")
    def bad(path):
        raise ValueError("Not a Shatter queue file")
    mgr.queue_for = bad
    res = FakeApi(mgr).run_restore(str(p))
    assert not res["success"] and "queue file" in res["error"]


def test_get_ladders_builtins_then_saved(mgr, cfg):
    (cfg.parent / "ladders.json").write_text(json.dumps({"zeta": STEPS, "alpha": [{"attack_mode": "0"}]}))
    data = FakeApi(mgr).get_ladders("/w/rockyou.txt")["data"]["ladders"]
    names = [l["name"] for l in data]
    assert names[:4] == ["Quick check", "Common passwords with variations",
                         "Short brute force", "Thorough"]
    assert names[4:] == ["alpha", "zeta"]
    alpha = data[4]
    assert alpha["builtin"] is False and alpha["problems"] == ["needs a wordlist"]
    assert data[0]["labels"] == ["Wordlist rockyou.txt"]


def test_save_ladder_and_exists(mgr, cfg):
    api = FakeApi(mgr)
    assert api.save_ladder("mine", STEPS, False)["success"]
    res = api.save_ladder("mine", STEPS[:1], False)
    assert not res["success"] and res["error"] == "exists"
    assert api.save_ladder("mine", STEPS[:1], True)["success"]
    assert _ladders(cfg)["mine"] == STEPS[:1]


def test_save_ladder_builtin_name_refused(mgr, cfg):
    res = FakeApi(mgr).save_ladder("Thorough", STEPS, True)
    assert not res["success"]


def test_save_ladder_keeps_other_config(mgr, cfg):
    cfg.write_text(json.dumps({"hc_path": "/opt/hashcat", "mask": "?d"}))
    FakeApi(mgr).save_ladder("mine", STEPS, False)
    data = json.loads(cfg.read_text())
    assert data["hc_path"] == "/opt/hashcat" and data["mask"] == "?d"


def test_save_config_keeps_ladders(mgr, cfg):
    api = FakeApi(mgr)
    api.save_ladder("mine", STEPS, False)
    api.save_config({"mask": "?a"})        # the form's autosave sends no ladders
    assert _ladders(cfg)["mine"] == STEPS


def test_delete_ladder(mgr, cfg):
    api = FakeApi(mgr)
    api.save_ladder("mine", STEPS, False)
    assert api.delete_ladder("mine")["success"]
    assert "mine" not in _ladders(cfg)
    assert not api.delete_ladder("Thorough")["success"]
