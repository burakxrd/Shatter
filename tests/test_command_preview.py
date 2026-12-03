"""tests/test_command_preview.py — the command Start would run, built without side effects."""

import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
import core.jtr_engine as je
from core.command_preview import preview
from core.crack_manager import CrackManager

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path / "s")
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    (tmp_path / "s").mkdir()
    exe = tmp_path / "hashcat"
    exe.write_text("")
    john = tmp_path / "john"
    john.write_text("")
    m = CrackManager()
    m.hc_engine.hashcat_exe, m.hc_engine.hashcat_dir = exe, tmp_path
    m.jtr_engine.jtr_dir = tmp_path
    monkeypatch.setattr(m, "_hashcat_available", lambda: True)
    monkeypatch.setattr(m, "_jtr_available", lambda: True)
    return m


def S(**kw):
    base = {"engine": "hashcat", "attack_mode": "0", "wordlist": "/w/rock you.txt",
            "device": "1", "workload_profile": "2", "session_name": "shatter"}
    base.update(kw)
    return base


def test_hashcat_command_matches_builder(mgr, tmp_path):
    r = preview(mgr, MD5, "0", S())
    assert r["error"] is None and r["engine"] == "hashcat"
    (c,) = r["commands"]
    argv = c["argv"]
    assert argv[0] == str(tmp_path / "hashcat")
    assert argv[argv.index("-m") + 1] == "0" and argv[-1] == "/w/rock you.txt"
    assert str(tmp_path / "target_shatter.txt") in argv
    if sys.platform != "win32":
        assert shlex.split(c["text"]) == argv
    assert any("the pasted hash to target_shatter.txt" in n for n in r["notes"])


def test_preview_has_no_side_effects(mgr, tmp_path):
    eng = mgr.hc_engine
    eng._last_session = "running"
    before = sorted(p.name for p in tmp_path.rglob("*"))
    preview(mgr, MD5, "0", S(rules=["/r/best64.rule"]))
    preview(mgr, MD5, "", S(engine="jtr", disable_potfile=True))
    assert eng._last_session == "running" and eng.last_outfile is None
    assert sorted(p.name for p in tmp_path.rglob("*")) == before


def test_parts_explain_every_token(mgr):
    (c,) = preview(mgr, MD5, "0", S(rules=["/r/best64.rule"], optimized_kernel=True))["commands"]
    joined = " ".join(p["text"] for p in c["parts"])
    assert joined.split() == " ".join(c["argv"]).split()
    assert all(p["help"] for p in c["parts"])
    helps = {p["text"].split()[0]: p["help"] for p in c["parts"]}
    assert "wordlist" in helps["-a"].lower()
    assert "rule" in helps["-r"].lower()
    assert "-O" in helps


def test_session_with_checkpoint_is_an_error(mgr, tmp_path):
    (tmp_path / "s" / "mine.restore").write_text("x")
    r = preview(mgr, MD5, "0", S(session_name="mine"))
    assert r["commands"] == [] and "checkpoint" in r["error"]


def test_john_command(mgr, tmp_path):
    r = preview(mgr, MD5, "", S(engine="jtr", jtr_format="raw-md5", disable_potfile=True))
    (c,) = r["commands"]
    assert r["engine"] == "jtr"
    assert c["argv"][0] == str(tmp_path / "john")
    assert "--format=raw-md5" in c["argv"] and "--wordlist=/w/rock you.txt" in c["argv"]
    assert any(a.startswith("--pot=") for a in c["argv"])
    assert all(p["help"] for p in c["parts"])


def test_john_refuses_hybrid(mgr):
    r = preview(mgr, MD5, "", S(engine="jtr", attack_mode="6", mask="?d"))
    assert r["commands"] == [] and "hashcat" in r["error"]


def test_queue_one_command_per_step(mgr):
    steps = [{"attack_mode": "0", "wordlist": "/w/a.txt"},
             {"attack_mode": "3", "mask": "?d?d", "increment": True}]
    r = preview(mgr, MD5, "0", S(session_name="q1"), steps)
    assert [c["label"] for c in r["commands"]] == ["Step 1", "Step 2"]
    a, b = (c["argv"] for c in r["commands"])
    assert a[-1] == "/w/a.txt" and b[-1] == "?d?d" and "--increment" in b
    assert any(x.endswith("cracked_q1_s2.txt") for x in b)


def test_queue_refused_for_john(mgr):
    r = preview(mgr, MD5, "", S(engine="jtr"), [{"attack_mode": "0", "wordlist": "/w"}])
    assert r["commands"] == [] and "hashcat" in r["error"].lower()


def test_needs_a_target(mgr):
    r = preview(mgr, "", "0", S())
    assert r["commands"] == [] and r["error"]


def test_hashcat_missing(mgr):
    mgr.hc_engine.hashcat_exe = None
    mgr.hc_engine.hashcat_dir = None
    r = preview(mgr, MD5, "0", S())
    assert r["commands"] == [] and "not configured" in r["error"].lower()


def test_list_file_is_given_as_is(mgr, tmp_path):
    lst = tmp_path / "list.txt"
    lst.write_text(f"{MD5}\n{MD5}\n")
    r = preview(mgr, "", "0", S(hash_file_path=str(lst)))
    assert str(lst) in r["commands"][0]["argv"]
    assert not any("pasted" in n for n in r["notes"])


def test_windows_quoting(mgr, monkeypatch):
    import core.command_preview as cp
    monkeypatch.setattr(cp, "_WINDOWS", True)
    (c,) = preview(mgr, MD5, "0", S())["commands"]
    assert '"/w/rock you.txt"' in c["text"]
