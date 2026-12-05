"""tests/test_extractor.py — JtR guard in Api.extract_hash and *2john lookup."""

import os
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.tool_paths as tp
from core.extractor import resolve_tool


def _api_with_dialog(path):
    from ui.api import Api
    api = Api()
    win = MagicMock()
    win.create_file_dialog.return_value = [path]
    api._set_window(win)
    return api


def test_cap_does_not_require_jtr(monkeypatch):
    monkeypatch.setattr(tp, "jtr_dir", None)
    with patch("ui.api.extract_hash_from_file") as ex:
        ex.return_value = MagicMock(data="WPA*02*x", engine="hashcat", error=None)
        res = _api_with_dialog("/tmp/handshake.cap").extract_hash()
    assert res["success"] is True


def test_zip_without_jtr_returns_error(monkeypatch):
    monkeypatch.setattr(tp, "jtr_dir", None)
    res = _api_with_dialog("/tmp/secret.zip").extract_hash()
    assert res["success"] is False
    assert "John the Ripper is not configured" in res["error"]


def test_resolve_tool_finds_extensionless_script(tmp_path):
    tool = tmp_path / "office2john"
    tool.write_text("#!/bin/sh\n")
    tool.chmod(0o755)
    assert resolve_tool(tmp_path, "office2john", ".py") == [str(tool)]


def test_resolve_tool_prefers_py_with_interpreter(tmp_path):
    (tmp_path / "office2john.py").write_text("print()\n")
    cmd = resolve_tool(tmp_path, "office2john", ".py")
    assert cmd[-1] == str(tmp_path / "office2john.py")
    assert "python" in Path(cmd[0]).name


def test_resolve_tool_missing_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda name: None)
    monkeypatch.setattr("core.extractor._SYSTEM_JTR_DIRS", ())
    assert resolve_tool(tmp_path, "nothing2john", ".py") is None


def test_jtr_exe_falls_back_to_path(tmp_path, monkeypatch):
    from core.jtr_engine import JtrEngine
    john = tmp_path / "bin" / "john"
    john.parent.mkdir()
    john.write_text("")
    monkeypatch.setattr("shutil.which", lambda name: str(john) if name == "john" else None)
    eng = JtrEngine(jtr_dir=tmp_path)  # script dir without a john binary
    assert eng._get_jtr_exe() == john
