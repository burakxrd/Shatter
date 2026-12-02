"""tests/test_ultrareview_fixes.py — regressions found by the cloud review of PR #1."""

import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.downloader as dl
import core.hc_engine as hc
import core.jtr_engine as je
import core.tool_paths as tp
from core.crack_manager import CrackManager
from core.hc_engine import HashcatEngine
from core.jtr_engine import JtrEngine


# ── 1. Reinstalling keeps files the archive does not contain ──

def test_7z_reinstall_keeps_existing_potfile(tmp_path, monkeypatch):
    dest = tmp_path / "hashcat"
    (dest / "hashcat-7").mkdir(parents=True)
    (dest / "hashcat-7" / "hashcat.potfile").write_text("h:p\n")
    (dest / "hashcat-7" / "hashcat.bin").write_text("old")

    def fake(archive, target):
        (target / "hashcat-7").mkdir()
        (target / "hashcat-7" / "hashcat.bin").write_text("new")
    monkeypatch.setattr(dl, "_extract_7z_raw", fake)
    dl._extract_7z(tmp_path / "a.7z", dest)

    assert (dest / "hashcat-7" / "hashcat.potfile").read_text() == "h:p\n"
    assert (dest / "hashcat-7" / "hashcat.bin").read_text() == "new"


# ── 2. The potfile is the one the configured tool uses, never a fallback ──

@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setattr(tp.sys, "platform", "linux")
    return tmp_path


def test_portable_hashcat_never_falls_through_to_distro_potfile(home, monkeypatch):
    distro = home / ".local/share/hashcat/hashcat.potfile"
    distro.parent.mkdir(parents=True)
    distro.write_text("h:p\n")
    portable = home / "hashcat"
    portable.mkdir()
    monkeypatch.setattr(tp, "hashcat_dir", portable)
    monkeypatch.setattr(tp, "jtr_dir", None)
    assert tp.active_hashcat_potfile() == portable / "hashcat.potfile"
    assert distro not in tp.shown_potfiles()


def test_system_hashcat_uses_profile_potfile(home, monkeypatch):
    monkeypatch.setattr(tp, "hashcat_dir", Path("/usr/bin"))
    assert tp.active_hashcat_potfile() == home / ".local/share/hashcat/hashcat.potfile"
    (home / ".hashcat").mkdir()
    assert tp.active_hashcat_potfile() == home / ".hashcat/hashcat.potfile"


def test_distro_john_uses_home_pot(home, monkeypatch):
    monkeypatch.setattr(tp, "jtr_dir", Path("/usr/lib/john"))
    assert tp.active_jtr_potfile() == home / ".john/john.pot"


def test_jumbo_run_dir_john_uses_its_own_pot(home, monkeypatch):
    run = home / "john/run"
    run.mkdir(parents=True)
    (run / "john").write_text("")
    monkeypatch.setattr(tp, "jtr_dir", run)
    assert tp.active_jtr_potfile() == run / "john.pot"


# ── 3/4. A refused run touches nothing; files follow the picked session ──

@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path)
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    e = HashcatEngine(hashcat_exe=tmp_path / "hashcat", hashcat_dir=tmp_path)
    e.set_callbacks(lambda s: None, lambda: None)
    return e


def _s(**kw):
    base = {"attack_mode": "3", "device": "1", "mask": "?d?d", "workload_profile": "2"}
    base.update(kw)
    return base


def test_refused_run_leaves_checkpoint_files_alone(engine, tmp_path):
    (tmp_path / "work.restore").write_text("state")
    (tmp_path / "target_work.txt").write_text("original-hash")
    (tmp_path / "cracked_work.txt").write_text("found-before\n")
    engine._run_hashcat = MagicMock(return_value=0)
    with pytest.raises(ValueError):
        engine.run_crack("new-hash", "0", _s(session_name="work"))
    assert (tmp_path / "target_work.txt").read_text() == "original-hash"
    assert (tmp_path / "cracked_work.txt").read_text() == "found-before\n"


def test_outfile_follows_picked_session(engine, tmp_path):
    (tmp_path / "shatter.restore").write_text("state")
    (tmp_path / "cracked_shatter.txt").write_text("from-A\n")
    captured = {}
    engine._run_hashcat = lambda cmd, *a: captured.setdefault("cmd", cmd) and 0
    engine.run_crack("abc", "0", _s(session_name="shatter"))
    cmd = captured["cmd"]
    assert cmd[cmd.index("--outfile") + 1].endswith("cracked_shatter1.txt")
    assert (tmp_path / "cracked_shatter.txt").read_text() == "from-A\n"
    assert engine.last_outfile.name == "cracked_shatter1.txt"


def test_potfile_check_does_not_touch_run_target_file(engine, tmp_path):
    (tmp_path / "target_work.txt").write_text("original-hash")
    engine.process.run_quiet = MagicMock(return_value=MagicMock(stdout=""))
    engine.check_potfile("other", "0", _s(session_name="work"))
    assert (tmp_path / "target_work.txt").read_text() == "original-hash"


# ── 5. --show output that re-encodes the hash ──

def test_show_single_line_with_reencoded_hash(engine):
    engine.process.run_quiet = MagicMock(return_value=MagicMock(
        stdout="d2f0a1b2c3d4:001122334455:66778899aabb:MyWifi:hunter22\n"))
    assert engine._hashcat_show("22000", Path("h.txt"), "WPA*02*d2f0a1b2c3d4*...") == "hunter22"


# ── 6. John found only on PATH can still start ──

def test_jtr_cwd_falls_back_to_binary_dir(tmp_path, monkeypatch):
    john = tmp_path / "bin" / "john"
    john.parent.mkdir()
    john.write_text("")
    monkeypatch.setattr("shutil.which", lambda n: str(john) if n == "john" else None)
    eng = JtrEngine(jtr_dir=None)
    assert eng._get_jtr_cwd() == john.parent


# ── 7. Busy until the post-run report is done ──

def test_running_until_report_finishes(monkeypatch):
    mgr = CrackManager()
    seen = {}

    def slow_check(*a):
        seen["running_during_report"] = mgr.is_running
        return None
    monkeypatch.setattr(mgr.hc_engine, "check_potfile", slow_check)
    monkeypatch.setattr(mgr.hc_engine, "read_plains", staticmethod(lambda p: []))
    mgr.mark_starting()
    mgr._on_engine_done(lambda: None, mgr.hc_engine, "abc", "0", {}, lambda s: None)
    assert seen["running_during_report"] is True
    assert mgr.is_running is False


# ── 8. A finished hashcat session is not reported by later runs ──

def test_other_runs_forget_hashcat_session(monkeypatch, tmp_path):
    mgr = CrackManager()
    mgr.hc_engine._last_session = "shatter"
    mgr.hc_engine._last_restore_file = tmp_path / "shatter.restore"
    monkeypatch.setattr(mgr.jtr_engine, "check_potfile", lambda *a: None)
    monkeypatch.setattr(mgr.jtr_engine, "run_crack", lambda *a: None)
    mgr.run_crack("abc", "", {"engine": "jtr"}, lambda s: None, lambda: None)
    assert mgr.last_session_info == (None, None)


# ── 9. The UI gets tool availability from the backend ──

def test_set_tool_paths_reports_availability(monkeypatch):
    from ui.api import Api
    api = Api()
    monkeypatch.setattr(api._crack_manager, "_hashcat_available", lambda: False)
    monkeypatch.setattr(api._crack_manager, "_jtr_available", lambda: True)
    data = api.set_tool_paths("", "")["data"]
    assert data["hashcat_available"] is False and data["jtr_available"] is True


# ── 10. One session-id rule in JtrEngine ──

def test_jtr_session_id_helper():
    assert JtrEngine._session_id({}) == "shatter_jtr"
    assert JtrEngine._session_id({"session_name": "x"}) == "x"
    with pytest.raises(ValueError):
        JtrEngine._session_id({"session_name": "../x"})
