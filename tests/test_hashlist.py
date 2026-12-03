"""tests/test_hashlist.py — hash list model and username detection."""

import sys

import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.hashlist import load_hashlist, write_hashcat_input, write_john_input

PW = "admin:500:aad3b435b51404eeaad3b435b51404ee:8846F7EAEE8FB117AD06BDD830B7586C:::\n"


def test_plain_list():
    hl = load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99\n098f6bcd4621d373cade4e832627b4f6\n", "0")
    assert hl.kind == "plain" and len(hl.entries) == 2 and not hl.has_accounts


def test_pwdump_uses_nt_hash_lowercase_lookup():
    hl = load_hashlist(PW, "1000")
    assert hl.kind == "pwdump" and not hl.needs_username
    assert hl.find("8846f7eaee8fb117ad06bdd830b7586c")[0].account == "admin"


def test_user_hash_list():
    hl = load_hashlist("alice:5f4dcc3b5aa765d61d8327deb882cf99\n", "0")
    assert hl.kind == "user" and hl.needs_username and hl.entries[0].account == "alice"


def test_shadow():
    hl = load_hashlist("root:$6$salt$abc:19000:0:99999:7:::\n", "1800")
    assert hl.kind == "shadow" and hl.entries[0].hash == "$6$salt$abc"


def test_wpa_lines_are_never_user():
    hl = load_hashlist("WPA*02*aa*bb*cc*dd*ee*ff*01\n", "22000")
    assert hl.kind == "plain"


def test_salted_hash_is_not_user():
    assert load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99:somesalt\n", "10").kind == "plain"


def test_override_no():
    assert load_hashlist("alice:5f4d\n", "0", usernames="no").kind == "plain"


def test_override_yes():
    hl = load_hashlist("x1:abc\n", "0", usernames="yes")
    assert hl.kind == "user" and hl.entries[0].account == "x1"


def test_crlf_and_blank_lines():
    hl = load_hashlist(
        "alice:5f4dcc3b5aa765d61d8327deb882cf99\r\n\r\nbob:098f6bcd4621d373cade4e832627b4f6\r\n", "0")
    assert [e.account for e in hl.entries] == ["alice", "bob"] and hl.entries[1].line_no == 2


def test_hashcat_input_keeps_pwdump_file(tmp_path):
    orig = tmp_path / "dump.txt"
    orig.write_text(PW)
    assert write_hashcat_input(load_hashlist(PW, "1000"), orig, tmp_path / "x.txt") == orig


def test_hashcat_input_normalises_shadow(tmp_path):
    hl = load_hashlist("root:$6$salt$abc:19000:0:99999:7:::\n", "1800")
    out = write_hashcat_input(hl, tmp_path / "shadow", tmp_path / "x.txt")
    assert out.read_text() == "root:$6$salt$abc\n"


def test_john_input_labels_plain_lists(tmp_path):
    hl = load_hashlist("aaa\nbbb\n", "0")
    out = write_john_input(hl, None, tmp_path / "j.txt")
    assert out.read_text() == "#1:aaa\n#2:bbb\n"


@pytest.mark.parametrize("text,mode,usernames", [
    ("alice:5f4dcc3b5aa765d61d8327deb882cf99\nbob:5f4dcc3b5aa765d61d8327deb882cf99\n", "0", "auto"),
    ("alice:5f4dcc3b5aa765d61d8327deb882cf99\n5f4dcc3b5aa765d61d8327deb882cf99\n", "0", "auto"),
    ("Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n", "1000", "auto"),
    ("root:$6$abc$def:19000:0:99999:7:::\n", "1800", "auto"),
    ("a:b\n", "5600", "auto"),
    ("5f4dcc3b5aa765d61d8327deb882cf99\n", "0", "yes"),
    ("", "0", "auto"),
])
def test_scan_kind_matches_load(text, mode, usernames):
    from core.hashlist import load_hashlist, scan_kind
    hl = load_hashlist(text, mode, usernames)
    kind, colon = scan_kind(text.splitlines(), mode, usernames)
    assert kind == hl.kind
    assert colon == any(":" in ln for ln in text.splitlines())
