"""tests/test_engine_lists.py — engines read hash lists and report per hash."""

import struct
import sys
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
import core.jtr_engine as je
from core.hc_engine import HashcatEngine
from core.jtr_engine import JtrEngine

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"
NT = "8846f7eaee8fb117ad06bdd830b7586c"
PW = f"admin:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"


@pytest.fixture
def eng(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path / "s")
    e = HashcatEngine(hashcat_exe=tmp_path / "hashcat", hashcat_dir=tmp_path)
    e.set_callbacks(lambda s: None, lambda: None)
    e.captured = {}
    e._run_hashcat = lambda cmd, *a: e.captured.setdefault("cmd", cmd) and 0
    return e


def _s(**kw):
    base = {"attack_mode": "0", "wordlist": "w.txt", "device": "1", "workload_profile": "2"}
    base.update(kw)
    return base


def _hash_arg(cmd):
    rest = cmd[cmd.index("--outfile-format") + 2:]
    return rest[1] if rest[0] == "--username" else rest[0]


def test_cmd_uses_outfile_format_1_2(eng):
    eng.run_crack(MD5, "0", _s())
    cmd = eng.captured["cmd"]
    assert cmd[cmd.index("--outfile-format") + 1] == "1,2"


def test_username_flag_for_user_lists(eng):
    eng.run_crack(f"alice:{MD5}", "0", _s())
    cmd = eng.captured["cmd"]
    assert "--username" in cmd
    assert Path(_hash_arg(cmd)).read_text() == f"alice:{MD5}\n"
    assert eng.last_hashlist.entries[0].account == "alice"


def test_plain_hash_has_no_username_flag(eng):
    eng.run_crack(MD5, "0", _s())
    assert "--username" not in eng.captured["cmd"]


def test_pwdump_file_passed_unchanged(eng, tmp_path):
    dump = tmp_path / "dump file.txt"
    dump.write_text(PW)
    eng.run_crack("", "1000", _s(hash_file_path=str(dump)))
    cmd = eng.captured["cmd"]
    assert _hash_arg(cmd) == str(dump) and "--username" not in cmd
    assert eng.last_input == dump


def test_user_list_file_gets_normalised_copy(eng, tmp_path):
    f = tmp_path / "users.txt"
    f.write_bytes(f"alice:{MD5}\r\nbob:{MD5}\r\n".encode())
    eng.run_crack("", "0", _s(hash_file_path=str(f)))
    cmd = eng.captured["cmd"]
    assert _hash_arg(cmd) != str(f) and "--username" in cmd
    assert f.read_bytes() == f"alice:{MD5}\r\nbob:{MD5}\r\n".encode()  # user's file untouched


def test_usernames_override_no(eng):
    eng.run_crack(f"alice:{MD5}", "0", _s(usernames="no"))
    assert "--username" not in eng.captured["cmd"]


def test_show_lines_with_username(eng, tmp_path):
    eng.process.run_quiet = MagicMock(return_value=MagicMock(stdout=f"admin:{NT}:password\n\n"))
    lines = eng.show_lines(tmp_path / "l.txt", "1000", True, None)
    assert lines == [f"admin:{NT}:password"]
    assert "--username" in eng.process.run_quiet.call_args[0][0]


def test_show_lines_drop_hashfile_notices(eng, tmp_path):
    # hashcat prints notices about the hash file on stdout; a Windows path's
    # drive colon made them look like account:hash:plain lines.
    out = (r"Hashfile 'C:\Users\x\dump file.txt': pwdump file format detected" + "\n"
           + f"admin:{NT}:password\n")
    eng.process.run_quiet = MagicMock(return_value=MagicMock(stdout=out))
    assert eng.show_lines(tmp_path / "l.txt", "1000", True, None) == [f"admin:{NT}:password"]


def test_single_hash_show_ignores_hashfile_notice(eng, tmp_path):
    out = r"Hashfile 'C:\Users\x\h.txt' on line 1 (x): Token length exception" + "\n"
    eng.process.run_quiet = MagicMock(return_value=MagicMock(stdout=out))
    assert eng._hashcat_show("22000", tmp_path / "h.txt", "abc") is None


def test_show_input_file_written_for_pasted_list(eng):
    hl = eng.prepare_input(f"{MD5}\n{MD5}", "0", _s())
    p = eng.show_input_file(_s())
    assert p.read_text() == f"{MD5}\n{MD5}\n" and len(hl.entries) == 2


def _restore_bytes(argv):
    head = struct.pack("<i", 700) + b"/tmp".ljust(256, b"\0") + struct.pack("<II", 0, 0)
    head += b"\0" * 4 + struct.pack("<Q", 5) + struct.pack("<I", len(argv)) + b"\0" * 4 + b"\0" * 8
    return head + "".join(a + "\n" for a in argv).encode()


def test_restore_hash_file_is_first_positional(tmp_path):
    argv = ["hashcat", "-m", "0", "-a", "3", "--session", "s", "--outfile", "o.txt",
            "--outfile-format", "1,2", "--status", "--status-timer=2", "list.txt", "?d?d"]
    rf = tmp_path / "s.restore"
    rf.write_bytes(_restore_bytes(argv))
    assert HashcatEngine.restore_hash_file(rf) == Path("list.txt")


@pytest.fixture
def jeng(tmp_path, monkeypatch):
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    e = JtrEngine(jtr_dir=tmp_path)
    exe = tmp_path / ("john.exe" if sys.platform == "win32" else "john")
    exe.write_text("")
    e.set_callbacks(lambda s: None, lambda: None)
    e.captured = {}
    e.process.stream_process = lambda cmd, **kw: e.captured.setdefault("cmd", cmd) and 0
    return e


def test_john_plain_list_is_labelled(jeng, tmp_path):
    jeng.run_crack("aaa\nbbb", None, {})
    target = Path(jeng.captured["cmd"][-1])
    assert target.name == "jtr_list_shatter_jtr.txt"
    assert target.read_text() == "#1:aaa\n#2:bbb\n"


def test_john_show_lines_drop_summary(jeng, tmp_path):
    jeng.process.run_quiet = MagicMock(return_value=MagicMock(
        stdout="#1:secret\n#2:other\n\n2 password hashes cracked, 0 left\n"))
    assert jeng.show_lines(tmp_path / "l.txt", "raw-md5", {}) == ["#1:secret", "#2:other"]
