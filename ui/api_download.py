import json
import logging
import threading

from core import APP_ROOT
import core.tool_paths as tool_paths

log = logging.getLogger(__name__)

from ui.envelope import _ok, _err

# tool id -> (downloader function name, install folder, tool_paths setter, label)
_TOOLS = {
    "hashcat": ("download_hashcat", "hashcat", "set_hashcat_dir", "Hashcat"),
    "jtr": ("download_jtr", "johntheripper", "set_jtr_dir", "JtR"),
}


class DownloadMixin:
    """Downloads hashcat and John the Ripper.

    Each tool has its own busy flag and cancel event: they install into
    separate folders, so one download (or the slow first `hashcat --version`
    that follows it) must not block or cancel the other.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._init_download_state()

    def _init_download_state(self):
        self._dl_lock = threading.Lock()
        self._downloading = set()
        self._cancel_events = {t: threading.Event() for t in _TOOLS}

    def _dl_state(self):
        if not hasattr(self, "_dl_lock"):
            self._init_download_state()
        return self._dl_lock

    def _notify(self, js: str) -> None:
        if getattr(self, "_window", None):
            self._window.evaluate_js(js)

    def _start_download(self, tool: str) -> dict:
        with self._dl_state():
            if tool in self._downloading:
                msg = "This download is already in progress."
                if hasattr(self, "_error_response"):
                    return self._error_response(msg)
                return _err(msg)
            self._downloading.add(tool)
        cancel = self._cancel_events[tool]
        cancel.clear()
        fn_name, folder, setter, label = _TOOLS[tool]

        def on_progress(downloaded, total):
            if total > 0:
                pct = round(downloaded / total * 100, 1)
                self._notify(f"onDownloadProgress('{tool}', {pct}, {downloaded}, {total})")

        def _do():
            try:
                import core.downloader as downloader
                installed = getattr(downloader, fn_name)(
                    APP_ROOT / folder, on_progress, cancel.is_set)
                getattr(tool_paths, setter)(str(installed))
                if hasattr(self, "_sync_engine_paths"):
                    self._sync_engine_paths()
                self._notify(f"onDownloadDone('{tool}', true, {json.dumps(str(installed))})")
            except InterruptedError:
                log.info("%s download cancelled by user.", label)
                self._notify(f"onDownloadDone('{tool}', false, 'Download cancelled.')")
            except Exception as e:
                log.exception("%s download failed", label)
                self._notify(f"onDownloadDone('{tool}', false, {json.dumps(str(e))})")
            finally:
                with self._dl_lock:
                    self._downloading.discard(tool)

        threading.Thread(target=_do, daemon=True).start()
        return _ok({"status": "downloading"})

    def download_hashcat(self) -> dict:
        return self._start_download("hashcat")

    def download_jtr(self) -> dict:
        return self._start_download("jtr")

    def tool_install_dirs(self) -> dict:
        """The folders Shatter's own downloads install into, so Settings can
        tell a reinstall from a copy next to a system install."""
        return _ok({t: str(APP_ROOT / folder) for t, (_, folder, _, _) in _TOOLS.items()})

    # ── Wordlists (SecLists) ──

    def list_wordlists(self) -> dict:
        from core.wordlists import list_wordlists, remove_partial
        # Under the lock: a download starting now marks itself busy first,
        # so its .part file is never taken for a leftover.
        with self._dl_state():
            busy = getattr(self, "_wordlist_id", None) if "wordlist" in self._downloading else None
            if busy is None:
                remove_partial(APP_ROOT / "wordlists")
        return _ok({"lists": list_wordlists(APP_ROOT / "wordlists"), "downloading": busy})

    def download_wordlist(self, list_id: str) -> dict:
        """Download one wordlist in the background; one at a time.
        Progress and the end come as onWordlistProgress / onWordlistDone."""
        from core.wordlists import CATALOG
        if list_id not in CATALOG:
            return _err("Unknown wordlist.")
        with self._dl_state():
            if "wordlist" in self._downloading:
                return _err("A wordlist download is already in progress.")
            self._downloading.add("wordlist")
            self._wordlist_id = list_id
            cancel = self._cancel_events.setdefault("wordlist", threading.Event())
            cancel.clear()
        lid = json.dumps(list_id)

        def on_progress(downloaded, total):
            if total > 0:
                self._notify(f"onWordlistProgress({lid}, {round(downloaded / total * 100, 1)})")

        def _do():
            try:
                import core.wordlists as wl
                path = wl.download_wordlist(
                    list_id, APP_ROOT / "wordlists", on_progress, cancel.is_set,
                    on_extract=lambda: self._notify(f"onWordlistProgress({lid}, -1)"))
                done = f"onWordlistDone({lid}, true, {json.dumps(str(path))})"
            except InterruptedError:
                done = f"onWordlistDone({lid}, false, 'Download cancelled.')"
            except Exception as e:
                log.exception("Wordlist %s download failed", list_id)
                done = f"onWordlistDone({lid}, false, {json.dumps(str(e))})"
            # Not busy before the page hears it: onWordlistDone lists the
            # wordlists again, and must not read this download as running.
            with self._dl_lock:
                self._downloading.discard("wordlist")
            self._notify(done)

        threading.Thread(target=_do, daemon=True).start()
        return _ok({"status": "downloading"})

    def cancel_wordlist_download(self) -> dict:
        with self._dl_state():
            if "wordlist" in self._downloading:
                self._cancel_events["wordlist"].set()
        return _ok()

    def cancel_download(self, tool: str | None = None) -> dict:
        self._dl_state()
        targets = [tool] if tool in _TOOLS else list(_TOOLS)
        for t in targets:
            self._cancel_events[t].set()
        return _ok()
