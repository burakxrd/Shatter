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
JOHN = "john.exe" if sys.platform == "win32" else "john"


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path / "s")
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    (tmp_path / "s").mkdir()
    exe = tmp_path / "hashcat"
    exe.write_text("")
    john = tmp_path / JOHN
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
    assert c["argv"][0] == str(tmp_path / JOHN)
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


def test_windows_text_is_powershell(mgr, monkeypatch):
    import core.command_preview as cp
    monkeypatch.setattr(cp, "_WINDOWS", True)
    r = preview(mgr, MD5, "0", S(mask="pa$s?d", attack_mode="6"))
    t = r["commands"][0]["text"]
    assert "'/w/rock you.txt'" in t and "'1,2'" in t and "'pa$s?d'" in t
    assert any("PowerShell" in n for n in r["notes"])


def test_powershell_quoting():
    from core.command_preview import ps_join
    assert ps_join([r"C:\Program Files\hc.exe", "-a", "0"]) == r"& 'C:\Program Files\hc.exe' -a 0"
    assert ps_join([r"C:\hc\hashcat.exe", "it's"]) == r"C:\hc\hashcat.exe 'it''s'"


def test_john_uses_the_live_exe(mgr, tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    exe = run / "john"
    exe.write_text("")
    (tmp_path / JOHN).unlink()
    mgr.jtr_engine.jtr_exe = exe
    (c,) = preview(mgr, MD5, "", S(engine="jtr"))["commands"]
    assert c["argv"][0] == str(exe)


@pytest.mark.parametrize("kw,needle", [
    ({"wordlist": None}, "wordlist"),
    ({"attack_mode": "1", "wordlist2": None}, "second"),
    ({"attack_mode": "3", "wordlist": None}, "mask"),
])
def test_start_checks_are_mirrored(mgr, kw, needle):
    r = preview(mgr, MD5, "0", S(**kw))
    assert r["commands"] == [] and needle in r["error"].lower()


def test_hashcat_needs_a_mode(mgr):
    r = preview(mgr, MD5, "", S())
    assert r["commands"] == [] and "-m" in r["error"]


def test_john_mask_needed(mgr):
    r = preview(mgr, MD5, "", S(engine="jtr", attack_mode="3"))
    assert r["commands"] == [] and "mask" in r["error"].lower()


def test_list_read_once_for_a_queue(mgr, tmp_path, monkeypatch):
    import core.command_preview as cp
    lst = tmp_path / "list.txt"
    lst.write_text(f"{MD5}\n")
    calls = []
    real = cp._load_target
    monkeypatch.setattr(cp, "_load_target", lambda *a: calls.append(1) or real(*a))
    steps = [{"attack_mode": "0", "wordlist": "/w/a"}, {"attack_mode": "3", "mask": "?d"}]
    preview(mgr, "", "0", S(hash_file_path=str(lst)), steps)
    assert len(calls) == 1


def test_bad_list_path_is_refused(mgr):
    r = preview(mgr, "", "0", S(hash_file_path="/nope/\x00bad.txt"))
    assert r["commands"] == [] and r["error"]


def test_failure_drops_notes(mgr):
    steps = [{"attack_mode": "0", "wordlist": "/w/a"}, {"attack_mode": "0", "wordlist": "/w/\x00bad"}]
    r = preview(mgr, MD5, "0", S(), steps)
    assert r["commands"] == [] and r["error"] and r["notes"] == []


def test_big_list_format_read_from_every_line(mgr, tmp_path, monkeypatch):
    """A big list whose later lines break the user:hash pattern is plain, as at Start."""
    import core.command_preview as cp
    monkeypatch.setattr(cp, "_FULL_READ_LIMIT", 100)
    monkeypatch.setattr(cp, "_SAMPLE_LINES", 3)
    lst = tmp_path / "big.txt"
    lst.write_text("".join(f"user{i}:{MD5}\n" for i in range(5)) + f"{MD5}\n")
    from core.hashlist import load_hashlist
    real = load_hashlist(lst.read_text(), "0")
    assert real.kind == "plain"
    (c,) = preview(mgr, "", "0", S(hash_file_path=str(lst)))["commands"]
    assert "--username" not in c["argv"] and str(lst) in c["argv"]
    lst.write_text("".join(f"user{i}:{MD5}\n" for i in range(6)))
    (c,) = preview(mgr, "", "0", S(hash_file_path=str(lst)))["commands"]
    assert "--username" in c["argv"]
