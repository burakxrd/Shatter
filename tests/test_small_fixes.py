"""tests/test_small_fixes.py — ROADMAP items 19 and 20 (Windows test, third batch)."""

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import build
import core.downloader as dl
import core.wordlists as wl
from tests.test_wordlists import _fake_download


# ── 20: a checksum mismatch names both full SHA-256 values ──

def test_tool_checksum_mismatch_shows_full_digests(tmp_path):
    f = tmp_path / "hashcat.7z"
    f.write_bytes(b"tampered")
    actual = hashlib.sha256(b"tampered").hexdigest()
    expected = "a" * 64
    with pytest.raises(ValueError) as e:
        dl.verify_download(f, {"digest": f"sha256:{expected}"})
    assert expected in str(e.value) and actual in str(e.value)


def test_wordlist_checksum_mismatch_shows_full_digests(tmp_path, monkeypatch):
    monkeypatch.setattr(wl, "_download_file", _fake_download(b"tampered\n"))
    with pytest.raises(ValueError) as e:
        wl.download_wordlist("ncsc-100k", tmp_path)
    assert hashlib.sha256(b"tampered\n").hexdigest() in str(e.value)


# ── 19: build.py reads its arguments ──

def _no_build(monkeypatch, tmp_path):
    called = []
    monkeypatch.setattr(build, "DIST_DIR", tmp_path)
    monkeypatch.setattr(build, "build", lambda: called.append("build"))
    monkeypatch.setattr(build, "check_tag", lambda: None)
    return called


def test_help_prints_usage_and_builds_nothing(monkeypatch, capsys, tmp_path):
    called = _no_build(monkeypatch, tmp_path)
    monkeypatch.setattr(sys, "argv", ["build.py", "--help"])
    with pytest.raises(SystemExit) as e:
        build.main()
    assert e.value.code == 0 and called == []
    assert "--package" in capsys.readouterr().out


def test_unknown_argument_builds_nothing(monkeypatch, tmp_path):
    called = _no_build(monkeypatch, tmp_path)
    monkeypatch.setattr(sys, "argv", ["build.py", "--pakage"])
    with pytest.raises(SystemExit) as e:
        build.main()
    assert e.value.code != 0 and called == []
