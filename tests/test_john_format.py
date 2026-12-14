"""tests/test_john_format.py — John gets the detected hash type as --format.

Without --format John guesses: 32 hex digits load as LM, so a raw MD5 run
found nothing (Windows test, third batch, finding 67).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from core.john_formats import john_format_for
from tests.test_command_preview import MD5, S, mgr  # noqa: F401  (fixture)
from core.command_preview import preview


@pytest.mark.parametrize("mode, fmt", [
    ("0", "Raw-MD5"), ("100", "Raw-SHA1"), ("1400", "Raw-SHA256"),
    ("1700", "Raw-SHA512"), ("1000", "NT"), ("3200", "bcrypt"),
])
def test_detected_mode_gives_the_format(mode, fmt):
    got, note = john_format_for({}, mode)
    assert got == fmt
    assert fmt in note and mode in note


def test_a_format_the_user_set_wins():
    assert john_format_for({"jtr_format": " raw-sha1 "}, "0") == ("raw-sha1", None)


def test_unknown_mode_lets_john_pick_and_says_so():
    fmt, note = john_format_for({}, "99999")
    assert fmt is None and "John picks" in note


def test_no_mode_no_format_no_note():
    assert john_format_for({}, "") == (None, None)


def test_preview_passes_the_detected_format(mgr):  # noqa: F811
    r = preview(mgr, MD5, "0", S(engine="jtr", disable_potfile=True))
    (c,) = r["commands"]
    assert "--format=Raw-MD5" in c["argv"]
    assert any("Raw-MD5" in n for n in r["notes"])


def test_run_passes_the_detected_format(monkeypatch):
    from core.crack_manager import CrackManager
    m = CrackManager()
    got = {}
    monkeypatch.setattr(m.jtr_engine, "prepare_input", lambda h, f, s: None)
    monkeypatch.setattr(m, "_start_results", lambda hl, cb: None)
    monkeypatch.setattr(m, "_potfile_check", lambda e, f, s: got.setdefault("pot", f))
    m._collector = type("C", (), {"all_cracked": False})()
    monkeypatch.setattr(m.jtr_engine, "run_crack", lambda h, f, s: got.setdefault("run", f))
    out = []
    m.run_crack(MD5, "0", {"engine": "jtr"}, out.append, lambda: None)
    assert got == {"pot": "Raw-MD5", "run": "Raw-MD5"}
    assert any("Raw-MD5" in line for line in out)
