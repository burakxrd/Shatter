"""tests/test_engine_choice.py — the Auto engine picks hashcat or John."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from core.crack_manager import CrackManager


@pytest.fixture
def mgr(monkeypatch):
    m = CrackManager()
    monkeypatch.setattr(m, "_hashcat_available", lambda: True)
    monkeypatch.setattr(m, "_jtr_available", lambda: True)
    return m


@pytest.mark.parametrize("choice", ["hashcat", "jtr"])
def test_explicit_choice_is_kept(mgr, choice):
    assert mgr.resolve_engine({"engine": choice}, "0") == choice


def test_auto_defaults_to_hashcat(mgr):
    assert mgr.resolve_engine({"engine": "auto"}, "0") == "hashcat"


def test_missing_engine_means_auto(mgr):
    assert mgr.resolve_engine({}, "0") == "hashcat"


def test_auto_uses_john_for_2john_output(mgr):
    assert mgr.resolve_engine({"engine": "auto", "engine_hint": "jtr"}, "0") == "jtr"


def test_auto_uses_john_when_mode_unknown(mgr):
    assert mgr.resolve_engine({"engine": "auto"}, "") == "jtr"


def test_auto_uses_john_without_hashcat(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "_hashcat_available", lambda: False)
    assert mgr.resolve_engine({"engine": "auto"}, "0") == "jtr"


def test_auto_keeps_hashcat_when_john_missing(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "_jtr_available", lambda: False)
    assert mgr.resolve_engine({"engine": "auto", "engine_hint": "jtr"}, "") == "hashcat"


def test_unknown_engine_rejected(mgr):
    with pytest.raises(ValueError):
        mgr.resolve_engine({"engine": "aircrack"}, "0")


def test_api_run_crack_uses_resolved_engine(monkeypatch):
    from ui.api import Api
    api = Api()
    events = []
    api._emit_event = events.append
    monkeypatch.setattr(api._crack_manager, "resolve_engine", lambda s, m: "jtr")
    captured = {}
    monkeypatch.setattr(api, "_spawn_worker", lambda target, args, done: captured.update(args=args))
    api.run_crack("abc", "", {"engine": "auto"})
    assert captured["args"][2]["engine"] == "jtr"
    assert any(e.get("data", {}).get("version") == "John the Ripper" for e in events)


# ── John command line ──

def _jtr(tmp_path):
    from core.jtr_engine import JtrEngine
    john = tmp_path / ("john.exe" if sys.platform == "win32" else "john")
    john.write_text("")
    return JtrEngine(jtr_dir=tmp_path)


def test_jtr_uses_progress_every_not_status_timer(tmp_path):
    cmd = _jtr(tmp_path)._build_jtr_cmd(None, {"wordlist": "/w.txt"}, Path("/h.txt"))
    assert "--status-timer=2" not in cmd
    assert "--progress-every=2" in cmd


def test_jtr_mask_attack(tmp_path):
    cmd = _jtr(tmp_path)._build_jtr_cmd(None, {"attack_mode": "3", "mask": "?l?l?d"}, Path("/h.txt"))
    assert "--mask=?l?l?d" in cmd
    assert not any(a.startswith("--wordlist") for a in cmd)


def test_jtr_rejects_hashcat_only_modes(tmp_path):
    with pytest.raises(ValueError, match="John"):
        _jtr(tmp_path)._build_jtr_cmd(None, {"attack_mode": "1", "wordlist": "/a", "wordlist2": "/b"}, Path("/h.txt"))


# ── John status lines that end in "(see FAQ)" are not cracked passwords ──

def test_jtr_nothing_left_is_not_a_password():
    from core.jtr_event_parser import parse_jtr_line
    ev = parse_jtr_line("No password hashes left to crack (see FAQ)")
    assert ev["type"] == "info"
    assert "potfile" in ev["data"]["message"]


def test_jtr_nothing_loaded_is_an_error():
    from core.jtr_event_parser import parse_jtr_line
    ev = parse_jtr_line("No password hashes loaded (see FAQ)")
    assert ev["type"] == "error"


def test_jtr_disable_potfile_uses_a_scratch_pot(tmp_path, monkeypatch):
    import core.jtr_engine as je
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    cmd = _jtr(tmp_path)._build_jtr_cmd(None, {"disable_potfile": True, "session_name": "s"}, Path("/h.txt"))
    pot = next(a for a in cmd if a.startswith("--pot="))
    assert Path(pot[len("--pot="):]).parent == tmp_path


def test_jtr_build_cmd_leaves_scratch_pot_alone(tmp_path, monkeypatch):
    """Building the argv (also done by the command preview) deletes nothing."""
    import core.jtr_engine as je
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    pot = tmp_path / "jtr_s.pot"
    pot.write_text("x")
    _jtr(tmp_path)._build_jtr_cmd(None, {"disable_potfile": True, "session_name": "s"}, Path("/h.txt"))
    assert pot.exists()


def test_jtr_run_starts_with_a_fresh_scratch_pot(tmp_path, monkeypatch):
    import core.jtr_engine as je
    from unittest.mock import MagicMock
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    pot = tmp_path / "jtr_s.pot"
    pot.write_text("old")
    eng = _jtr(tmp_path)
    seen = {}
    eng.process.stream_process = lambda cmd, **k: seen.setdefault("exists", pot.exists()) and 0 or 0
    eng.set_callbacks(MagicMock(), MagicMock())
    eng.run_crack("5f4dcc3b5aa765d61d8327deb882cf99", None,
                  {"disable_potfile": True, "session_name": "s", "attack_mode": "0"})
    assert seen["exists"] is False


def test_john_input_path_matches_writer(tmp_path):
    from core.hashlist import load_hashlist, john_input_path, write_john_input
    orig = tmp_path / "list.txt"
    orig.write_text("u:$1$x$y\n")
    for text, original in (("5f4dcc3b5aa765d61d8327deb882cf99\n", None),
                           ("alice:5f4dcc3b5aa765d61d8327deb882cf99\n", orig),
                           ("alice:5f4dcc3b5aa765d61d8327deb882cf99\n", None)):
        hl = load_hashlist(text, None)
        dest = tmp_path / "dest.txt"
        assert john_input_path(hl, original, dest) == write_john_input(hl, original, dest)
