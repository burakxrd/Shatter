"""tests/test_ui_polish.py — command tokens for display, and the file check."""

import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.command_preview as cp

ARGV = ["/usr/bin/hashcat", "-a", "0", "-m", "1400", "--session", "job",
        "--outfile", "/home/x/Shatter/temp/cracked_job.txt", "-O",
        r"C:\Users\x\Word lists\rockyou.txt", "it's"]


def test_tokens_rejoin_to_the_posix_text(monkeypatch):
    monkeypatch.setattr(cp, "_WINDOWS", False)
    toks = cp._tokens(ARGV)
    assert " ".join(t["t"] for t in toks) == cp._quote(ARGV)
    kinds = [t["k"] for t in toks]
    assert kinds == ["prog", "flag", "value", "flag", "value", "flag", "value",
                     "flag", "path", "flag", "path", "arg"]


def test_tokens_rejoin_to_the_powershell_text(monkeypatch):
    monkeypatch.setattr(cp, "_WINDOWS", True)
    argv = [r"C:\Program Files\hashcat\hashcat.exe", *ARGV[1:]]
    toks = cp._tokens(argv)
    assert " ".join(t["t"] for t in toks) == cp._quote(argv)
    assert toks[0]["t"].startswith("& '")


def test_check_files(tmp_path):
    from ui.api import Api
    ok = tmp_path / "w.txt"
    ok.write_text("x")
    api = Api.__new__(Api)
    api._crack_manager = MagicMock()
    res = api.check_files([str(ok), str(tmp_path / "gone.txt"), str(tmp_path), ""])
    assert res["data"] == {str(ok): True, str(tmp_path / "gone.txt"): False,
                           str(tmp_path): False, "": False}
