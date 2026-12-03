"""tests/test_crack_manager_results.py — CrackManager collects and streams result rows."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
import core.jtr_engine as je
from core.crack_manager import CrackManager

NT = "8846f7eaee8fb117ad06bdd830b7586c"
EMPTY = "31d6cfe0d16ae931b73c59d7e0c089c0"
DUMP = (f"admin:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"
        f"bob:1001:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"
        f"eve:1002:aad3b435b51404eeaad3b435b51404ee:{EMPTY}:::\n")
MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"


class Recorder:
    def __init__(self):
        self.calls, self.out, self.done = [], [], 0

    def on_results(self, rows, summary):
        self.calls.append(([r.to_dict() for r in rows], summary))

    def on_output(self, line):
        self.out.append(line)

    def on_done(self):
        self.done += 1

    @property
    def rows(self):
        return [r for rows, _ in self.calls for r in rows]


@pytest.fixture
def mgr(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path / "s")
    monkeypatch.setattr(je, "TEMP_DIR", tmp_path)
    m = CrackManager()
    m.hc_engine.hashcat_exe = tmp_path / "hashcat"
    m.hc_engine.hashcat_dir = tmp_path
    return m


def _dump_file(tmp_path):
    f = tmp_path / "dump.txt"
    f.write_text(DUMP)
    return f


def _fake_hashcat(mgr, tmp_path, script):
    """Replace HashcatEngine.run_crack: set the outfile, then run script(outfile, out)."""
    eng = mgr.hc_engine

    def run_crack(hash_value, m_value, settings):
        eng.prepare_input(hash_value, m_value, settings)
        eng.last_outfile = tmp_path / "cracked_-unnamed.txt"
        eng.last_outfile.write_text("")
        eng.last_input = tmp_path / "dump.txt"
        script(eng.last_outfile, eng._on_output)
        eng._on_done()
    eng.run_crack = run_crack


def test_rows_stream_on_recovered_lines(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(mgr.hc_engine, "show_lines", lambda *a: [])

    def script(outfile, out):
        outfile.write_text(f"{NT}:password\n")
        out("Recovered........: 1/2 (50.00%) Digests (total), 1/2 (50.00%) Digests (new)\n")
        assert len(rec.calls) == 1
    _fake_hashcat(mgr, tmp_path, script)
    mgr.run_crack("", "1000", {"hash_file_path": str(_dump_file(tmp_path))},
                  rec.on_output, rec.on_done, rec.on_results)
    assert sorted(r["account"] for r in rec.rows) == ["admin", "bob"]
    assert rec.done == 1


def test_tail_skips_partial_line(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(mgr.hc_engine, "show_lines", lambda *a: [])

    def script(outfile, out):
        outfile.write_text(f"{MD5}:pass")
        out("Recovered........: 0/1 (0.00%) Digests\n")
        assert rec.calls == []
        with outfile.open("a") as f:
            f.write("word\n")
        out("Recovered........: 1/1 (100.00%) Digests\n")
        assert rec.calls[0][0][0]["password"] == "password"
    _fake_hashcat(mgr, tmp_path, script)
    mgr.run_crack(MD5, "0", {}, rec.on_output, rec.on_done, rec.on_results)
    assert len(rec.rows) == 1


def test_mixed_potfile_and_run_rows_once(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    shows = iter([
        [f"eve:{EMPTY}:"],
        [f"admin:{NT}:password", f"bob:{NT}:password", f"eve:{EMPTY}:"],
    ])
    monkeypatch.setattr(mgr.hc_engine, "show_lines", lambda *a: next(shows))

    def script(outfile, out):
        outfile.write_text(f"{NT}:password\n")
    _fake_hashcat(mgr, tmp_path, script)
    mgr.run_crack("", "1000", {"hash_file_path": str(_dump_file(tmp_path))},
                  rec.on_output, rec.on_done, rec.on_results)
    got = sorted((r["account"], r["source"]) for r in rec.rows)
    assert got == [("admin", "run"), ("bob", "run"), ("eve", "potfile")]
    assert rec.calls[-1][1] == (3, 3)


def test_all_cracked_skips_engine(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(mgr.hc_engine, "show_lines", lambda *a: [
        f"admin:{NT}:password", f"bob:{NT}:password", f"eve:{EMPTY}:"])
    monkeypatch.setattr(mgr.hc_engine, "run_crack",
                        lambda *a: pytest.fail("engine must not run"))
    mgr.run_crack("", "1000", {"hash_file_path": str(_dump_file(tmp_path))},
                  rec.on_output, rec.on_done, rec.on_results)
    assert rec.done == 1 and len(rec.rows) == 3
    assert any("All 3 already cracked" in line for line in rec.out)
    assert mgr.is_running is False


def test_potfile_disabled_runs_no_show(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(mgr.hc_engine, "show_lines",
                        lambda *a: pytest.fail("no --show with the potfile disabled"))
    _fake_hashcat(mgr, tmp_path, lambda outfile, out: outfile.write_text(f"{MD5}:password\n"))
    mgr.run_crack(MD5, "0", {"disable_potfile": True}, rec.on_output, rec.on_done, rec.on_results)
    assert [r["source"] for r in rec.rows] == ["run"]


def test_john_live_label_row(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    eng = mgr.jtr_engine
    monkeypatch.setattr(eng, "show_lines", lambda *a: [])

    def run_crack(hash_value, fmt, settings):
        eng.prepare_input(hash_value, fmt, settings)
        eng._on_output("secret           (#2)\n")
        eng._on_done()
    eng.run_crack = run_crack
    mgr.run_crack("aaa\nbbb", "", {"engine": "jtr"}, rec.on_output, rec.on_done, rec.on_results)
    assert [(r["hash"], r["password"]) for r in rec.rows] == [("bbb", "secret")]


def test_john_show_lines_feed_rows(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    eng = mgr.jtr_engine
    monkeypatch.setattr(eng, "show_lines", lambda *a: ["#1:pa:ss"])
    monkeypatch.setattr(eng, "run_crack", lambda *a: pytest.fail("all cracked"))
    mgr.run_crack(MD5, "", {"engine": "jtr"}, rec.on_output, rec.on_done, rec.on_results)
    assert rec.rows[0]["password"] == "pa:ss" and rec.rows[0]["source"] == "potfile"


def test_last_results_kept_until_next_run(mgr, tmp_path, monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(mgr.hc_engine, "show_lines", lambda *a: [])
    _fake_hashcat(mgr, tmp_path, lambda outfile, out: outfile.write_text(f"{MD5}:password\n"))
    mgr.run_crack(MD5, "0", {}, rec.on_output, rec.on_done, rec.on_results)
    assert [r.password for r in mgr.last_results] == ["password"]
    assert mgr.results_have_accounts is False
