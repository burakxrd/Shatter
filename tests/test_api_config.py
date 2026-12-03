"""tests/test_api_config.py — tool path fallback to auto-discovery."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.tool_paths as tp
from ui.api_config import ConfigMixin


class _Cfg(ConfigMixin):
    def __init__(self):
        self.events = []

    def _emit_event(self, ev):
        self.events.append(ev)


def test_set_tool_paths_falls_back_to_discovery(monkeypatch, tmp_path):
    monkeypatch.setattr(tp, "find_hashcat", lambda: tmp_path / "hashcat")
    monkeypatch.setattr(tp, "find_jtr", lambda: tmp_path)
    res = _Cfg().set_tool_paths("C:\\Users\\x\\hashcat", "C:\\Users\\x\\john")
    assert res["data"]["hc_path"] == str(tmp_path)
    assert res["data"]["jtr_path"] == str(tmp_path)
    assert tp.hashcat_dir == tmp_path


def test_set_tool_paths_keeps_bad_path_when_nothing_found(monkeypatch):
    monkeypatch.setattr(tp, "find_hashcat", lambda: None)
    monkeypatch.setattr(tp, "find_jtr", lambda: None)
    cfg = _Cfg()
    res = cfg.set_tool_paths("/nope/hashcat", "")
    assert res["data"]["hc_path"] == str(Path("/nope/hashcat"))
    assert any(e["type"] == "warning" for e in cfg.events)
