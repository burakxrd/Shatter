"""tests/test_prerelease_fixes.py — the pre-release bug and security passes."""

import struct
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import core.hc_engine as hc
from core.hc_engine import HashcatEngine


def _restore_file(path: Path, argv: list[str], words_cur: int = 5) -> Path:
    head = struct.pack("<I256sIIIQIIQ", 810, b"/x", 0, 0, 0, words_cur, len(argv), 0, 0)
    path.write_bytes(head + b"".join(a.encode() + b"\n" for a in argv))
    return path


@pytest.fixture
def temp(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()
    return tmp_path


# ── .restore files are untrusted: only Shatter's own options run again ──

def test_restore_args_keep_shatters_options(temp):
    argv = ["hashcat", "-a", "3", "-m", "0", "--session", "job", "--restore-file-path",
            str(temp / "sessions/job.restore"), "--outfile", str(temp / "cracked_job.txt"),
            "--outfile-format", "1,2", "-O", "--increment", "--increment-min", "4",
            "-1", "-?d", "--status", "--status-timer=2", str(temp / "target.txt"), "?1?1?1?1"]
    assert HashcatEngine.safe_restore_args(argv, "job") == [
        "-a", "3", "-m", "0", "--outfile", str(temp / "cracked_job.txt"),
        "--outfile-format", "1,2", "-O", "--increment", "--increment-min", "4",
        "-1", "-?d", str(temp / "target.txt"), "?1?1?1?1"]


@pytest.mark.parametrize("bad", [
    ["--debug-file", "/home/x/.bashrc"], ["--debug-file=/home/x/.bashrc"],
    ["--remove"], ["--brain-client"], ["-o", "/home/x/.bashrc"], ["-m", "-o"],
])
def test_restore_args_refuse_foreign_options(temp, bad):
    with pytest.raises(ValueError):
        HashcatEngine.safe_restore_args(["hashcat", "-a", "0", *bad, "h.txt", "w.txt"])


def test_restore_args_move_outside_files_into_temp(temp):
    argv = ["hashcat", "--outfile", "C:\\old\\temp\\cracked_q_s2.txt",
            "--potfile-path=/old/temp/sessions/q.pot", "h.txt"]
    assert HashcatEngine.safe_restore_args(argv, "q") == [
        "--outfile", str(temp / "cracked_q_s2.txt"),
        "--potfile-path", str(temp / "sessions" / "q.pot"), "h.txt"]
    assert HashcatEngine.safe_restore_args(["hashcat", "--outfile", "/x/.."], "j") == [
        "--outfile", str(temp / "cracked_j.txt")]


def test_restore_outfile_matches_where_the_resumed_run_writes(temp, tmp_path_factory):
    other = tmp_path_factory.mktemp("home") / "cracked_q_s2.txt"
    f = _restore_file(temp / "q.restore", ["hashcat", "--outfile", str(other), "h.txt"])
    assert HashcatEngine.restore_outfile(f) == temp / "cracked_q_s2.txt"
    argv = HashcatEngine.read_restore_file(f)["argv"]
    assert str(HashcatEngine.restore_outfile(f)) in HashcatEngine.safe_restore_args(argv, "q")


def test_foreign_restore_is_not_run(temp):
    e = HashcatEngine(hashcat_exe=temp / "hashcat", hashcat_dir=temp)
    e.process = MagicMock()
    out = []
    e.set_callbacks(out.append, lambda: None)
    f = _restore_file(temp / "job.restore", ["hashcat", "--debug-file", "/tmp/x", "h.txt", "w.txt"])
    e.run_restore("job", str(f))
    assert not e.process.stream_process.called
    assert "Not resumed" in "".join(out)


# ── bug fixes ──

def test_restore_hash_file_skips_increment_values(temp):
    f = _restore_file(temp / "j.restore", ["hashcat", "-a", "3", "--increment",
                                           "--increment-min", "4", "--username", "list.txt", "?a?a?a?a"])
    assert HashcatEngine.restore_hash_file(f) == Path("list.txt")


def _engine_for_exit(temp, rc, restore_exists):
    e = HashcatEngine(hashcat_exe=temp / "hashcat", hashcat_dir=temp)
    e.process = MagicMock()
    e.process.checkpoint_requested = True
    restore = temp / "sessions" / "j.restore"
    if restore_exists:
        restore.write_bytes(b"x")
    return e, restore


@pytest.mark.parametrize("rc,exists,saved", [(1, False, False), (0, False, False),
                                              (1, True, True), (3, True, True), (-2, False, True)])
def test_save_and_exit_at_the_end_of_a_step(temp, rc, exists, saved):
    e, restore = _engine_for_exit(temp, rc, exists)
    assert e._saved(rc, restore) is saved


def test_hex_salt_lists_match_lowercase_results():
    from core.hashlist import _norm
    assert _norm("5F4DCC3B5AA765D61D8327DEB882CF99:SaLt") == "5f4dcc3b5aa765d61d8327deb882cf99:SaLt"
    assert _norm("$2y$10$AbC") == "$2y$10$AbC"


def test_clear_potfile_refused_while_running(monkeypatch):
    from ui.api import Api
    api = Api.__new__(Api)
    api._crack_manager = MagicMock(is_running=True)
    assert api.clear_potfile()["success"] is False


def test_clear_potfile_reports_failures(tmp_path, monkeypatch):
    from ui.api import Api
    import core.tool_paths as tp
    pot = tmp_path / "hashcat.potfile"
    pot.write_text("x")
    monkeypatch.setattr(tp, "shown_potfiles", lambda: [pot])
    monkeypatch.setattr(Path, "unlink", lambda self, missing_ok=False: (_ for _ in ()).throw(PermissionError(13, "in use")))
    api = Api.__new__(Api)
    api._crack_manager = MagicMock(is_running=False)
    res = api.clear_potfile()
    assert res["success"] and res["data"]["failed"]


def test_save_and_exit_refused_for_john():
    from ui.api_crack import CrackMixin as CrackApiMixin
    api = CrackApiMixin.__new__(CrackApiMixin)
    api._crack_manager = MagicMock(active_process_alive=True, running_engine_name="jtr")
    api._emit_event = lambda e: None
    res = api.checkpoint_crack()
    assert res["data"]["requested"] is False and "hashcat" in res["data"]["reason"]
    assert not api._crack_manager.checkpoint.called


def test_wordlist_done_sent_after_not_busy(tmp_path, monkeypatch):
    import ui.api_download as apid
    import core.wordlists as wl
    monkeypatch.setattr(apid, "APP_ROOT", tmp_path)
    monkeypatch.setattr(wl, "download_wordlist", lambda *a, **k: tmp_path / "w.txt")
    api = apid.DownloadMixin()
    seen = []
    done = threading.Event()

    def notify(js):
        if js.startswith("onWordlistDone"):
            seen.append("wordlist" in api._downloading)
            done.set()
    api._notify = notify
    api.download_wordlist("darkweb-10k")
    assert done.wait(5)
    assert seen == [False]


def test_powershell_doubles_typographic_quotes():
    from core.command_preview import ps_join
    name = "C:\\w\\it\u2019s;calc;\u2018.txt"
    assert ps_join(["hashcat.exe", name]) == "hashcat.exe 'C:\\w\\it\u2019\u2019s;calc;\u2018\u2018.txt'"
    assert ps_join(["x", "a'b"]) == "x 'a''b'"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
def test_temp_is_private():
    import os
    from core import TEMP_DIR
    assert os.stat(TEMP_DIR).st_mode & 0o077 == 0


def test_page_has_a_local_only_csp():
    html = (Path(__file__).resolve().parent.parent / "ui/web/index.html").read_text()
    assert "Content-Security-Policy" in html and "default-src 'self'" in html


def test_window_hooks_not_exposed_to_the_page():
    from ui.api import Api
    assert not hasattr(Api, "set_window") and not hasattr(Api, "on_closing")


def test_relative_restore_paths_are_moved(temp, monkeypatch):
    monkeypatch.chdir(temp.parent)
    rel = f"{temp.name}/cracked_j.txt"            # under temp/ from Shatter's cwd
    assert HashcatEngine.safe_restore_args(["hashcat", "--outfile", rel], "j") == [
        "--outfile", str(temp / "cracked_j.txt")]
    up = str(temp / "sub" / ".." / "cracked_k.txt")
    assert HashcatEngine.safe_restore_args(["hashcat", "--outfile", up], "k") == [
        "--outfile", str((temp / "cracked_k.txt").resolve())]


def test_a_new_run_does_not_report_the_last_runs_outcome():
    from core.crack_manager import CrackManager
    m = CrackManager()
    m.hc_engine.last_outcome = "exhausted"
    m._reset_outcome()
    assert m.last_outcome == "failed"
    m._outcome_override = "finished"
    assert m.last_outcome == "finished"


def test_john_with_no_hashes_loaded_is_a_failure(tmp_path):
    from core.jtr_engine import JtrEngine
    e = JtrEngine(jtr_dir=tmp_path)
    e.process = MagicMock(stop_requested=False)

    def run(cmd, cwd, on_output, **k):
        on_output("No password hashes loaded (see FAQ)\n")
        return 0
    e.process.stream_process.side_effect = run
    e.set_callbacks(lambda s: None, lambda: None)
    e._get_jtr_exe = lambda: tmp_path / "john"
    e.run_crack("5f4dcc3b5aa765d61d8327deb882cf99", "raw-md5", {})
    assert e.last_outcome == "failed"

    def run_ok(cmd, cwd, on_output, **k):
        on_output("Session completed\n")
        return 0
    e.process.stream_process.side_effect = run_ok
    e.run_crack("5f4dcc3b5aa765d61d8327deb882cf99", "raw-md5", {})
    assert e.last_outcome == "exhausted"


def test_potfile_only_run_is_finished(monkeypatch):
    import core.results as results
    from core.crack_manager import CrackManager
    m = CrackManager()
    m.hc_engine.last_outcome = "stopped"          # the previous run
    monkeypatch.setattr(m, "_potfile_check", lambda *a, **k: None)
    monkeypatch.setattr(results.ResultCollector, "all_cracked", property(lambda self: True))
    done = []
    m.run_crack("5f4dcc3b5aa765d61d8327deb882cf99", "0", {"engine": "hashcat"},
                lambda s: None, lambda: done.append(1))
    assert done and m.last_outcome == "finished"
