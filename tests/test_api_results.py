"""tests/test_api_results.py — result_rows events, Copy all and export."""

import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from core.hashlist import load_hashlist
from core.results import ResultCollector
from ui.api_crack import CrackMixin

NT = "8846f7eaee8fb117ad06bdd830b7586c"
DUMP = (f"admin:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"
        f"bob:1001:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n")


class FakeApi(CrackMixin):
    def __init__(self, mgr):
        self._crack_manager = mgr
        self.emitted = []
        self._window = None

    def _emit_event(self, ev):
        self.emitted.append(ev)


def _join_workers():
    for t in threading.enumerate():
        if t is not threading.current_thread() and t.daemon:
            t.join(timeout=5)


def _mgr_with_rows():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    c.add_outfile_lines([f"{NT}:a,b"])
    mgr = MagicMock()
    mgr.is_running = False
    mgr.resolve_engine = lambda s, m: "hashcat"
    mgr.last_results = c.rows
    mgr.results_have_accounts = True
    mgr.queue_for = lambda path: None   # a plain restore, not a queue
    return mgr, c


def test_result_rows_event_shape():
    mgr, c = _mgr_with_rows()
    api = FakeApi(mgr)
    api.run_crack("x", "1000", {})
    _join_workers()
    on_results = mgr.run_crack.call_args.args[5]
    on_results(c.rows, (2, 2))
    ev = [e for e in api.emitted if e["type"] == "result_rows"][0]
    assert ev["data"]["cracked"] == 2 and ev["data"]["total"] == 2
    assert ev["data"]["accounts"] is True
    assert ev["data"]["rows"][0] == {"key": "e1", "step": None, "account": "admin", "hash": NT, "password": "a,b",
                                     "empty": False, "source": "run"}


def test_restore_passes_on_results(tmp_path):
    mgr, _ = _mgr_with_rows()
    api = FakeApi(mgr)
    rf = tmp_path / "s.restore"
    rf.write_text("x")
    api.run_restore(str(rf))
    _join_workers()
    assert callable(mgr.run_restore.call_args.args[4])


def test_export_csv_writes_bom_and_rows(tmp_path):
    mgr, _ = _mgr_with_rows()
    api = FakeApi(mgr)
    dest = tmp_path / "out.csv"
    api._window = MagicMock()
    api._window.create_file_dialog.return_value = str(dest)
    res = api.export_results("csv")
    assert res["success"] and res["data"]["path"] == str(dest)
    raw = dest.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    assert raw.decode("utf-8-sig").splitlines()[1] == f'admin,{NT},"a,b",run'


def test_export_text(tmp_path):
    mgr, _ = _mgr_with_rows()
    api = FakeApi(mgr)
    dest = tmp_path / "out.txt"
    api._window = MagicMock()
    api._window.create_file_dialog.return_value = (str(dest),)
    assert api.export_results("text")["success"]
    assert dest.read_text(encoding="utf-8") == "admin:a,b\nbob:a,b\n"


def test_export_cancelled(tmp_path):
    mgr, _ = _mgr_with_rows()
    api = FakeApi(mgr)
    api._window = MagicMock()
    api._window.create_file_dialog.return_value = None
    assert api.export_results("csv")["data"] == {"cancelled": True}


def test_export_without_rows_errors():
    mgr = MagicMock()
    mgr.last_results = []
    api = FakeApi(mgr)
    api._window = MagicMock()
    assert api.export_results("csv")["success"] is False


def test_export_rejects_unknown_format():
    mgr, _ = _mgr_with_rows()
    api = FakeApi(mgr)
    api._window = MagicMock()
    assert api.export_results("xlsx")["success"] is False


def test_results_text():
    mgr, _ = _mgr_with_rows()
    assert FakeApi(mgr).results_text()["data"]["text"] == "admin:a,b\nbob:a,b\n"
