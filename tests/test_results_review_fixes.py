"""tests/test_results_review_fixes.py — findings of the final review of the results table."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
import core.jtr_engine as je
from core.crack_manager import CrackManager, _john_show_pairs
from core.hashlist import load_hashlist, write_hashcat_input, write_john_input
from core.results import ResultCollector, export_csv

NT = "8846f7eaee8fb117ad06bdd830b7586c"
PW = f"admin:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::"
MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"


# ── I1: John passwords with ':' and spaces ──

def test_john_show_user_list_keeps_colon_password():
    hl = load_hashlist(f"bob:{MD5}\n", None)
    assert _john_show_pairs(["bob:pa:ss"], hl) == [("bob", "pa:ss")]


def test_john_show_pwdump_strips_trailing_fields():
    hl = load_hashlist(PW + "\n", "1000")
    line = f"admin:pa:ss:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::"
    assert _john_show_pairs([line], hl) == [("admin", "pa:ss")]


ZIP = "$pkzip$1*1*2*0*19*d*1578f9cc*0*27*0*19*1578*b059eb*$/pkzip$"


@pytest.mark.parametrize("path", [r"C:\Users\x\secret.zip", "/home/x/secret.zip"])
def test_john_show_2john_line_strips_trailing_fields(path):
    # zip2john writes label:hash:file:archive::path; john --show prints the
    # fields after the hash behind the password (Windows test 2, finding 60).
    hl = load_hashlist(f"secret.zip/notes.txt:{ZIP}:notes.txt:secret.zip::{path}\n", None)
    line = f"secret.zip/notes.txt:pa:ss:notes.txt:secret.zip::{path}"
    assert _john_show_pairs([line], hl) == [("secret.zip/notes.txt", "pa:ss")]


NTLMV2 = ("USER1::Domain:1122334455667788:5E4AB1BF243DCA304A00ADEF78DC38DF:"
          "0101000000000000BB50305495AACA01338BC7B090A62856")


def test_john_show_multi_field_hash_keeps_colon_password():
    # A hash spread over several fields (NetNTLMv2): John drops the empty
    # second field and prints the rest after the plain, so the trailing count
    # still matches and a ':' in the password survives. Output checked
    # against john 1.9.0-jumbo-1 --show.
    hl = load_hashlist(NTLMV2 + "\n", None, "yes")
    line = "USER1:pa:ss:" + NTLMV2.split("::", 1)[1]
    assert _john_show_pairs([line], hl) == [("USER1", "pa:ss")]


def test_john_show_label_keeps_space_password():
    hl = load_hashlist("aaa\nbbb\n", None)
    assert _john_show_pairs(["#2: "], hl) == [("#2", " ")]


def test_authoritative_john_show_corrects_live_row():
    c = ResultCollector(load_hashlist(f"bob:{MD5}\n", None))
    (live,) = c.add_john("bob", "ss", "run")
    (fixed,) = c.add_john("bob", "pa:ss", "potfile", authoritative=True)
    assert fixed.password == "pa:ss" and fixed.source == "run" and fixed.key == live.key
    assert [r.password for r in c.rows] == ["pa:ss"]


def test_live_john_line_keeps_colon(tmp_path, monkeypatch):
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    mgr = CrackManager()
    eng = mgr.jtr_engine
    rows = []
    monkeypatch.setattr(eng, "show_lines", lambda *a: [])

    def run_crack(hash_value, fmt, settings):
        eng.prepare_input(hash_value, fmt, settings)
        eng._on_output("pa:ss            (bob)\n")
        eng._on_output("Loaded 1 password hash (Raw-MD5 [MD5 256/256 AVX2 8x3])\n")
        eng._on_done()
    eng.run_crack = run_crack
    mgr.run_crack(f"bob:{MD5}", "", {"engine": "jtr", "disable_potfile": True},
                  lambda s: None, lambda: None, lambda new, s: rows.extend(new))
    assert [(r.account, r.password) for r in rows] == [("bob", "pa:ss")]


def test_john_post_run_show_runs_with_potfile_disabled(tmp_path, monkeypatch):
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    mgr = CrackManager()
    eng = mgr.jtr_engine
    rows = []
    monkeypatch.setattr(eng, "show_lines", lambda *a: ["#1: "])

    def run_crack(hash_value, fmt, settings):
        eng.prepare_input(hash_value, fmt, settings)
        eng._on_output("                 (#1)\n")
        eng._on_done()
    eng.run_crack = run_crack
    mgr.run_crack("aaa", "", {"engine": "jtr", "disable_potfile": True},
                  lambda s: None, lambda: None, lambda new, s: rows.extend(new))
    assert mgr.last_results[0].password == " " and mgr.last_results[0].source == "run"


# ── I2: no '#n' labels for formats that contain ':' ──

def test_colon_hashes_are_not_labelled(tmp_path):
    line = "user::DOM:1122334455667788:aabbcc:0101000000"
    hl = load_hashlist(line + "\n", None)
    out = write_john_input(hl, None, tmp_path / "j.txt")
    assert out.read_text() == line + "\n"


def test_unlabelled_john_result_uses_johns_login():
    c = ResultCollector(load_hashlist("user::DOM:11:aa:01\n", None))
    (row,) = c.add_john("user", "Summer1", "run")
    assert row.account == "user" and row.hash == ""


# ── I3: pasted pwdump keeps its lines for --show --username ──

def test_pasted_pwdump_written_verbatim(tmp_path):
    hl = load_hashlist(PW + "\n", "1000")
    out = write_hashcat_input(hl, None, tmp_path / "x.txt")
    assert out.read_text() == PW + "\n"


# ── I5 / M8: account index, all lines checked ──

def test_by_account_uses_index():
    hl = load_hashlist("".join(f"u{i}:{MD5}\n" for i in range(5000)), "0")
    assert hl.by_account("u4999")[0].line_no == 5000
    assert hl._accounts is not None


def test_detection_checks_every_line():
    text = "".join(f"u{i}:{MD5}\n" for i in range(300)) + f"{MD5}\n"
    assert load_hashlist(text, "0").kind == "plain"


# ── M3: CSV formula injection ──

@pytest.mark.parametrize("pw", ["=HYPERLINK(\"x\")", "+1", "-2", "@SUM(A1)", "\tx"])
def test_csv_neutralises_formulas(pw):
    c = ResultCollector(load_hashlist(f"{MD5}\n", "0"))
    c.add_outfile_lines([f"{MD5}:{pw}"])
    cell = export_csv(c.rows).splitlines()[1].split(",")[2].strip('"')
    assert cell.startswith("'")


# ── M4: UTF-8 BOM in a list file ──

def test_bom_list_file(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    f = tmp_path / "list.txt"
    f.write_bytes("﻿".encode() + f"alice:{MD5}\n".encode())
    eng = hc.HashcatEngine(hashcat_exe=tmp_path / "hashcat", hashcat_dir=tmp_path)
    hl = eng.prepare_input("", "0", {"hash_file_path": str(f)})
    assert hl.entries[0].account == "alice"


# ── M5: --show output is read as UTF-8 ──

def test_run_quiet_decodes_utf8(monkeypatch):
    from core.process import ManagedProcess
    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
    monkeypatch.setattr("subprocess.run", fake_run)
    ManagedProcess.run_quiet(["x"], cwd=".")
    assert seen.get("encoding") == "utf-8"
