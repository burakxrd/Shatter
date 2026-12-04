"""tests/test_potfile_delete.py — deleting one entry from the potfiles."""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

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
    assert remove_potfile_entry(pot, "cc", "p:1") == 0     # matched on the field as written
    assert remove_potfile_entry(pot, "cc", "$HEX[703a31]") == 1
    assert b"cc:" not in pot.read_bytes()


def test_two_passwords_that_decode_alike_stay_apart(tmp_path):
    pot = tmp_path / "hashcat.potfile"
    pot.write_bytes(b"aa:$HEX[ff]\naa:$HEX[fe]\n")
    assert remove_potfile_entry(pot, "aa", "$HEX[ff]") == 1
    assert pot.read_bytes() == b"aa:$HEX[fe]\n"


def test_keeps_mode_and_writes_through_a_symlink(tmp_path):
    import os
    import stat
    real = tmp_path / "shared.potfile"
    real.write_bytes(b"aa:p1\nbb:p2\n")
    os.chmod(real, 0o644)
    link = tmp_path / "hashcat.potfile"
    try:
        link.symlink_to(real)
    except OSError:
        pytest.skip("symlinks need Developer Mode or admin rights on Windows")
    assert remove_potfile_entry(link, "aa", "p1") == 1
    assert link.is_symlink()
    assert real.read_bytes() == b"bb:p2\n"
    if os.name == "posix":   # Windows keeps no POSIX mode bits
        assert stat.S_IMODE(real.stat().st_mode) == 0o644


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
    assert res["success"] and res["data"] == {"removed": 2, "failed": []}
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


def test_api_keeps_going_when_one_file_fails(tmp_path):
    hc, jtr = tmp_path / "hashcat.potfile", tmp_path / "john.pot"
    hc.write_bytes(b"aa:p1\n")
    jtr.write_bytes(b"aa:p1\n")
    api = _api()
    api._crack_manager.is_running = False
    import core.potfile_parser as pp
    real = pp.remove_potfile_entry

    def flaky(pot, h, pw):
        if pot.name == "hashcat.potfile":
            raise PermissionError(13, "Permission denied")
        return real(pot, h, pw)

    with patch("core.tool_paths.shown_potfiles", return_value=[hc, jtr]), \
         patch.object(pp, "remove_potfile_entry", flaky):
        res = api.delete_potfile_entry("aa", "p1")
    assert res["data"]["removed"] == 1
    assert res["data"]["failed"] == ["hashcat.potfile: Permission denied"]
    assert jtr.read_bytes() == b""


def test_concurrent_deletes_both_stick(tmp_path):
    import threading
    pot = tmp_path / "hashcat.potfile"
    pot.write_bytes(b"".join(b"h%d:p%d\n" % (i, i) for i in range(200)))
    threads = [threading.Thread(target=remove_potfile_entry, args=(pot, f"h{i}", f"p{i}"))
               for i in range(0, 200, 2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    lines = pot.read_bytes().splitlines()
    assert len(lines) == 100 and all(int(l.split(b":")[0][1:]) % 2 for l in lines)
