"""tests/test_review_fixes.py — regressions found by the whole-branch review."""

import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
import core.tool_paths as tp
from core.crack_manager import CrackManager
from core.hc_engine import HashcatEngine


@pytest.fixture
def engine(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path)
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    return HashcatEngine(hashcat_exe=tmp_path / "hashcat", hashcat_dir=tmp_path)


def _settings(**kw):
    base = {"attack_mode": "3", "device": "1", "workload_profile": "2", "mask": "?d?d"}
    base.update(kw)
    return base


# ── Restored runs report their plains ──

def test_restore_outfile_is_read_from_restore_file(tmp_path, monkeypatch):
    import core.hc_engine as hc
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    restore = tmp_path / "s.restore"
    out = tmp_path / "cracked_s.txt"
    restore.write_bytes(b"*\x03\x00/x\n\x10\nhashcat\n-a\n3\n--outfile\n" + str(out).encode() + b"\n--outfile-format\n2\nh.txt\n")
    assert HashcatEngine.restore_outfile(restore) == out


def test_restore_reports_password(tmp_path, monkeypatch):
    out = tmp_path / "cracked_s.txt"
    out.write_text("")
    mgr = CrackManager()
    monkeypatch.setattr(HashcatEngine, "restore_outfile", staticmethod(lambda p: out))

    def fake_restore(session, path):
        # The restored run cracks while it runs; rows arrive at the end.
        out.write_text("5f4dcc3b5aa765d61d8327deb882cf99:password\n")
        mgr.hc_engine._on_done()
    monkeypatch.setattr(mgr.hc_engine, "run_restore", fake_restore)

    rows = []
    mgr.run_restore("s", str(tmp_path / "s.restore"), lambda s: None, lambda: None,
                    lambda new, summary: rows.extend(new))
    assert [r.password for r in rows] == ["password"]


# ── Masks and workload are validated, not dropped ──

def test_invalid_mask_raises(engine):
    with pytest.raises(ValueError):
        engine._build_hashcat_cmd("0", _settings(mask="-?d"), Path("h.txt"))


@pytest.mark.parametrize("mask", ["Pa'ss?d?d", "şifre?d", 'a"b<c>?d', "`x?d"])
def test_mask_accepts_printable_characters(engine, mask):
    cmd = engine._build_hashcat_cmd("0", _settings(mask=mask), Path("h.txt"))
    assert cmd[-1] == mask


def test_invalid_workload_raises(engine):
    with pytest.raises(ValueError):
        engine._build_hashcat_cmd("0", _settings(workload_profile="9"), Path("h.txt"))


# ── Clear potfile removes only the potfile that is shown ──

def test_clear_potfile_only_touches_shown_file(tmp_path, monkeypatch):
    from ui.api import Api
    shown, other = tmp_path / "a.potfile", tmp_path / "b.potfile"
    shown.write_text("h:p\n")
    other.write_text("h2:p2\n")
    monkeypatch.setattr(tp, "active_hashcat_potfile", lambda: shown)
    monkeypatch.setattr(tp, "active_jtr_potfile", lambda: None)
    Api().clear_potfile()
    assert not shown.exists()
    assert other.exists()


def test_legacy_hashcat_dir_wins_over_xdg(monkeypatch, tmp_path):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    monkeypatch.setattr(tp, "hashcat_dir", None)
    c = tp.hashcat_potfile_candidates()
    assert c.index(tmp_path / ".hashcat" / "hashcat.potfile") < c.index(
        tmp_path / ".local" / "share" / "hashcat" / "hashcat.potfile")


# ── Stop discards the checkpoint this run created; checkpoint keeps it ──

def _run_with(engine, tmp_path, stop: bool):
    def fake_run(cmd, session_name=None, restore_file=None):
        restore_file.write_text("state")
        if stop:
            engine.process.stop()
        return -9 if stop else 3
    engine._run_hashcat = fake_run
    engine.set_callbacks(lambda s: None, lambda: None)
    engine.run_crack("abc", "0", _settings(session_name="job"))
    return tmp_path / "job.restore"


def test_stop_discards_new_restore_file(engine, tmp_path):
    engine.process.arm()
    assert not _run_with(engine, tmp_path, stop=True).exists()


def test_checkpoint_keeps_restore_file(engine, tmp_path):
    engine.process.arm()
    assert _run_with(engine, tmp_path, stop=False).exists()


def test_unnamed_run_clears_last_session(engine):
    engine._last_session = "old"
    engine._last_restore_file = Path("old.restore")
    engine._build_hashcat_cmd("0", _settings(), Path("h.txt"))
    assert engine._last_session is None and engine._last_restore_file is None


# ── Exit messages follow what actually happened ──

def test_stopped_message_uses_stop_flag():
    assert "stopped" in HashcatEngine._hashcat_exit_message(1, stopped=True).lower()


def test_negative_rc_without_stop_is_not_reported_as_stopped():
    assert "stopped" not in HashcatEngine._hashcat_exit_message(-1, stopped=False).lower()


# ── Displayed passwords keep their spaces ──

def test_password_with_spaces_survives_display():
    # Results now come from the outfile, not from parsed display lines.
    from core.hashlist import load_hashlist
    from core.results import ResultCollector
    c = ResultCollector(load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99\n", "0"))
    (row,) = c.add_outfile_lines(["5f4dcc3b5aa765d61d8327deb882cf99: pw \n"])
    assert row.password == " pw "
