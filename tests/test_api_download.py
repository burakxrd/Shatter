"""tests/test_api_download.py — download state in the API (Windows test, step 2).

Hashcat and John go to separate folders, so one must not block the other.
After the hashcat transfer, validation (`hashcat --version`) took ~40 s on a
fresh install; a John download clicked meanwhile was refused and the button
spun forever.
"""

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.downloader as downloader
import core.tool_paths as tool_paths
from ui.api_download import DownloadMixin


class _Api(DownloadMixin):
    _window = None


def _blocking(release, seen_cancel):
    def fake(dest, on_progress=None, is_cancelled=None):
        while not release.wait(0.01):
            if is_cancelled and is_cancelled():
                seen_cancel.set()
                raise InterruptedError
        return Path(dest)
    return fake


def test_jtr_download_allowed_while_hashcat_busy(monkeypatch):
    release, cancelled = threading.Event(), threading.Event()
    monkeypatch.setattr(downloader, "download_hashcat", _blocking(release, cancelled))
    monkeypatch.setattr(downloader, "download_jtr", lambda d, p=None, c=None: Path(d))
    monkeypatch.setattr(tool_paths, "set_hashcat_dir", lambda p: None)
    monkeypatch.setattr(tool_paths, "set_jtr_dir", lambda p: None)
    api = _Api()
    try:
        assert api.download_hashcat()["success"]
        res = api.download_jtr()
        assert res["success"], res
        # The same tool twice is still refused.
        assert not api.download_hashcat()["success"]
    finally:
        release.set()


def test_cancel_only_stops_the_named_tool(monkeypatch):
    hc_release, hc_cancel = threading.Event(), threading.Event()
    jtr_release, jtr_cancel = threading.Event(), threading.Event()
    monkeypatch.setattr(downloader, "download_hashcat", _blocking(hc_release, hc_cancel))
    monkeypatch.setattr(downloader, "download_jtr", _blocking(jtr_release, jtr_cancel))
    monkeypatch.setattr(tool_paths, "set_hashcat_dir", lambda p: None)
    monkeypatch.setattr(tool_paths, "set_jtr_dir", lambda p: None)
    api = _Api()
    try:
        api.download_hashcat()
        api.download_jtr()
        api.cancel_download("jtr")
        assert jtr_cancel.wait(2), "JtR download was not cancelled"
        assert not hc_cancel.is_set(), "cancelling JtR also cancelled hashcat"
    finally:
        hc_release.set()
        jtr_release.set()
