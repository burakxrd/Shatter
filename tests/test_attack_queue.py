"""tests/test_attack_queue.py — queue steps, labels, ladders and the queue file."""

import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
from core import attack_queue as aq
from core.sanitizer import require

WL = "/data/lists/rockyou.txt"


def test_step_keeps_only_attack_keys():
    s = aq.step_from_settings({"attack_mode": "0", "wordlist": WL, "rules": ["/r/best66.rule"],
                               "session_name": "x", "device": "1", "hash": "abc", "mask": "",
                               "increment": False})
    assert s == {"attack_mode": "0", "wordlist": WL, "rules": ["/r/best66.rule"]}


@pytest.mark.parametrize("step,label", [
    ({"attack_mode": "0", "wordlist": WL}, "Wordlist rockyou.txt"),
    ({"attack_mode": "0", "wordlist": WL, "rules": ["/r/best66.rule"]},
     "Wordlist rockyou.txt + best66.rule"),
    ({"attack_mode": "0", "wordlist": WL, "rules": ["/r/a.rule", "/r/b.rule"]},
     "Wordlist rockyou.txt + a.rule + b.rule"),
    ({"attack_mode": "1", "wordlist": "/x/a.txt", "wordlist2": "C:\\w\\b.txt"}, "Combinator a.txt + b.txt"),
    ({"attack_mode": "3", "mask": "?a?a?a?a?a?a"}, "Mask ?a?a?a?a?a?a"),
    ({"attack_mode": "3", "mask": "?a?a?a?a?a?a", "increment": True, "increment_min": "1",
      "increment_max": "6"}, "Mask ?a?a?a?a?a?a, lengths 1–6"),
    ({"attack_mode": "6", "wordlist": WL, "mask": "?d?d"}, "Hybrid rockyou.txt + ?d?d"),
    ({"attack_mode": "7", "wordlist": WL, "mask": "?d?d"}, "Hybrid ?d?d + rockyou.txt"),
])
def test_step_label(step, label):
    assert aq.step_label(step) == label


@pytest.mark.parametrize("step,problem", [
    ({"attack_mode": "0"}, "needs a wordlist"),
    ({"attack_mode": "1", "wordlist": WL}, "needs a wordlist"),
    ({"attack_mode": "3"}, "needs a mask"),
    ({"attack_mode": "6", "wordlist": WL}, "needs a mask"),
    ({"attack_mode": "0", "wordlist": WL}, None),
    ({"attack_mode": "3", "mask": "?d"}, None),
])
def test_step_problem(step, problem):
    assert aq.step_problem(step) == problem


def _rules(tmp_path, *names):
    d = tmp_path / "rules"
    d.mkdir()
    for n in names:
        (d / n).write_text(":\n")
    return d


def test_rules_dir(tmp_path):
    d = _rules(tmp_path, "best66.rule")
    assert aq.rules_dir(tmp_path) == d


def test_builtin_ladders(tmp_path):
    d = _rules(tmp_path, "best66.rule", "rockyou-30000.rule")
    ladders = aq.builtin_ladders(WL, d)
    assert [l["name"] for l in ladders] == ["Quick check", "Common passwords with variations",
                                           "Short brute force", "Thorough"]
    assert all(l["builtin"] for l in ladders)
    labels = {l["name"]: [aq.step_label(s) for s in l["steps"]] for l in ladders}
    assert labels["Quick check"] == ["Wordlist rockyou.txt"]
    assert labels["Common passwords with variations"] == [
        "Wordlist rockyou.txt", "Wordlist rockyou.txt + best66.rule"]
    assert labels["Short brute force"] == ["Mask ?a?a?a?a?a?a, lengths 1–6"]
    assert labels["Thorough"] == [
        "Wordlist rockyou.txt", "Wordlist rockyou.txt + best66.rule",
        "Wordlist rockyou.txt + rockyou-30000.rule",
        "Hybrid rockyou.txt + ?d?d?d?d, lengths 1–4", "Mask ?a?a?a?a?a?a?a, lengths 1–7"]
    for l in ladders:
        for s in l["steps"]:
            for r in s.get("rules", []):
                assert Path(r).parent == d


def test_best64_fallback(tmp_path):
    d = _rules(tmp_path, "best64.rule")
    steps = aq.builtin_ladders(WL, d)[1]["steps"]
    assert aq.step_label(steps[1]) == "Wordlist rockyou.txt + best64.rule"


def test_missing_rule_dropped(tmp_path):
    d = _rules(tmp_path)
    steps = aq.builtin_ladders(WL, d)[1]["steps"]
    assert [aq.step_label(s) for s in steps] == ["Wordlist rockyou.txt", "Wordlist rockyou.txt"]


def test_no_wordlist_steps_report_problem(tmp_path):
    steps = aq.builtin_ladders(None, None)[0]["steps"]
    assert aq.step_problem(steps[0]) == "needs a wordlist"


def test_queue_file_roundtrip(tmp_path):
    q = aq.QueueFile(session="queue-1", steps=[{"attack_mode": "3", "mask": "?d"}],
                     states=["running"], cracked=[0], current=0, hash_value="abc\ndef",
                     m_value="0", settings={"device": "1"},
                     rows=[{"account": None, "hash": "abc", "password": "p:w", "step": 1}],
                     potfile=None)
    p = tmp_path / "q.queue.json"
    q.save(p)
    assert aq.QueueFile.load(p) == q
    assert not list(tmp_path.glob("*.tmp"))


def test_queue_file_rejects_other_json(tmp_path):
    p = tmp_path / "x.queue.json"
    p.write_text(json.dumps({"hello": 1}))
    with pytest.raises(ValueError):
        aq.QueueFile.load(p)
    p.write_text("not json")
    with pytest.raises(ValueError):
        aq.QueueFile.load(p)


def test_queue_file_path(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path)
    assert aq.queue_file_path("abc") == tmp_path / "abc.queue.json"


def test_default_session_name():
    name = aq.default_session_name(datetime(2026, 12, 3, 14, 5, 9))
    assert name == "queue-20261203-140509"
    assert require("session_name", name) == name


def test_builtin_ladders_have_plain_descriptions():
    for l in aq.builtin_ladders(None, None):
        d = l["description"]
        assert d and d.endswith(".") and len(d) < 140, l["name"]
