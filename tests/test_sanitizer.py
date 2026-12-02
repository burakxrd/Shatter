"""tests/test_sanitizer.py — every user value is validated before reaching argv."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from core.sanitizer import require


def test_wordlist_leading_dash_rejected():
    with pytest.raises(ValueError, match="cannot start with '-'"):
        require("path", "-r.txt")


def test_path_with_spaces_accepted():
    assert require("path", "/home/u/My Lists/rock you.txt") == "/home/u/My Lists/rock you.txt"


def test_device_list_accepts_1_2():
    assert require("device", "1,2") == "1,2"


def test_skip_non_numeric_rejected():
    with pytest.raises(ValueError):
        require("skip", "10; rm")


def test_session_name_path_traversal_rejected():
    with pytest.raises(ValueError):
        require("session_name", "../x")


def test_build_cmd_raises_on_bad_attack_mode(hc_engine):
    with pytest.raises(ValueError):
        hc_engine._build_hashcat_cmd("0", {"attack_mode": "0 --stdout"}, Path("h.txt"))


def test_build_cmd_rejects_dashed_wordlist(hc_engine):
    with pytest.raises(ValueError):
        hc_engine._build_hashcat_cmd("0", {"attack_mode": "0", "wordlist": "--outfile=/tmp/x"}, Path("h.txt"))


def test_jtr_rejects_dashed_wordlist(jtr_engine):
    jtr_engine.jtr_exe = None
    jtr_engine._get_jtr_exe = lambda: Path("/usr/bin/john")
    with pytest.raises(ValueError):
        jtr_engine._build_jtr_cmd("raw-md5", {"wordlist": "-x"}, Path("h.txt"))


def test_target_file_rejects_bad_session(hc_engine):
    with pytest.raises(ValueError):
        hc_engine.check_potfile("abc", "0", {"session_name": "../../etc/x"})
