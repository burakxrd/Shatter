"""tests/test_potfile_delete.py — deleting one entry from the potfiles."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.potfile_parser import remove_potfile_entry


def test_removes_only_the_matching_lines_byte_for_byte(tmp_path):
    pot = tmp_path / "hashcat.potfile"
    data = (b"aa:p1\r\n"
            b"bb:keep\xff\n"            # not UTF-8: kept as is
            b"# comment\n"
            b"aa:p1\n"                  # a duplicate goes too
            b"aa:other\n"
            b"cc:$HEX[703a31]\n")       # "p:1"
    pot.write_bytes(data)
    assert remove_potfile_entry(pot, "aa", "p1") == 2
    assert pot.read_bytes() == b"bb:keep\xff\n# comment\naa:other\ncc:$HEX[703a31]\n"
    assert remove_potfile_entry(pot, "cc", "p:1") == 1     # matched by its decoded password
    assert b"cc:" not in pot.read_bytes()


def test_no_match_leaves_the_file_untouched(tmp_path):
    pot = tmp_path / "john.pot"
    pot.write_bytes(b"aa:p1\n")
    before = pot.stat().st_mtime_ns
    assert remove_potfile_entry(pot, "aa", "nope") == 0
    assert pot.stat().st_mtime_ns == before
    assert list(tmp_path.iterdir()) == [pot]             # no temp file left


def _api():
    from ui.api import Api
    api = Api.__new__(Api)
    api._crack_manager = MagicMock()
    return api


def test_api_deletes_from_every_shown_potfile(tmp_path):
    hc, jtr = tmp_path / "hashcat.potfile", tmp_path / "john.pot"
    hc.write_bytes(b"aa:p1\nbb:p2\n")
    jtr.write_bytes(b"aa:p1\n")
    api = _api()
    api._crack_manager.is_running = False
    with patch("core.tool_paths.shown_potfiles", return_value=[hc, jtr]):
        res = api.delete_potfile_entry("aa", "p1")
    assert res["success"] and res["data"] == {"removed": 2}
    assert hc.read_bytes() == b"bb:p2\n" and jtr.read_bytes() == b""


def test_api_refuses_while_cracking(tmp_path):
    hc = tmp_path / "hashcat.potfile"
    hc.write_bytes(b"aa:p1\n")
    api = _api()
    api._crack_manager.is_running = True
    with patch("core.tool_paths.shown_potfiles", return_value=[hc]):
        res = api.delete_potfile_entry("aa", "p1")
    assert not res["success"] and "Stop the run" in res["error"]
    assert hc.read_bytes() == b"aa:p1\n"
