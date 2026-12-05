"""
api.py — Python-to-JS Bridge for Shatter (pywebview).

All public methods return a standardised response envelope:
    {"success": True,  "data": {...}, "error": None}
    {"success": False, "data": None,  "error": "message"}
This allows the JS frontend to use a single error-handling path.
"""

import json
import logging
import threading
from pathlib import Path
import webview

from core.crack_manager import CrackManager
from core.extractor import extract_hash_from_file
from core import APP_ROOT, TEMP_DIR
import core.tool_paths as tool_paths

from ui.api_config import ConfigMixin
from ui.api_download import DownloadMixin
from ui.api_crack import CrackMixin

from ui.envelope import _ok, _err

log = logging.getLogger(__name__)
CONFIG_FILE = TEMP_DIR / "config.json"


class Api(ConfigMixin, DownloadMixin, CrackMixin):
    def __init__(self):
        super().__init__()
        self._window: webview.Window | None = None
        
        self._crack_manager = CrackManager()
        self._sync_engine_paths()

        self._pending_events: list[dict] = []
        self._flush_timer: threading.Timer | None = None
        self._flush_lock = threading.Lock()
        self._FLUSH_INTERVAL = 0.05

    # Underscored: pywebview does not expose it to the page.
    def _set_window(self, window: webview.Window):
        self._window = window

    def _sync_engine_paths(self):
        self._crack_manager.set_tool_paths(tool_paths.hashcat_dir, tool_paths.jtr_dir)

    def _emit_event(self, event: dict):
        if not self._window:
            return
        with self._flush_lock:
            self._pending_events.append(event)
            if self._flush_timer is None:
                self._flush_timer = threading.Timer(
                    self._FLUSH_INTERVAL, self._flush_events
                )
                self._flush_timer.daemon = True
                self._flush_timer.start()

    def _flush_events(self):
        with self._flush_lock:
            events_to_send = self._pending_events
            self._pending_events = []
            self._flush_timer = None

        if events_to_send and self._window:
            try:
                js_code = f"if (window.onHashcatEvent) {{ {json.dumps(events_to_send)}.forEach(e => window.onHashcatEvent(e)); }}"
                self._window.evaluate_js(js_code)
            except Exception as e:
                log.error("Failed to push events to JS: %s", e)

    def _error_response(self, message: str) -> dict:
        self._emit_event({"type": "error", "data": {"message": message}})
        return _err(message)

    # ── Hash Detection & Extraction ──

    def detect_hash(self, hash_value: str, usernames: str = "auto") -> dict:
        """Candidates for a pasted hash, or for the first lines of a pasted list."""
        if not hash_value or not hash_value.strip():
            return _ok({"algo": None, "m_value": None, "needs_manual_selection": True,
                        "candidates": [], "mixed": False, "source": None})
        from core import detector
        try:
            r = detector.detect_target(str(hash_value), str(usernames or "auto"),
                                       detector.load_choices())
        except Exception as e:
            log.exception("detect_hash failed")
            return _err(f"Detection failed: {e}")
        return _ok(detector.describe(r))

    def detect_hash_file(self, path: str, usernames: str = "auto") -> dict:
        """Detection for a hash list file, from its first lines."""
        from core import detector
        try:
            head = detector.read_list_head(str(path))
            r = detector.detect_target(head, str(usernames or "auto"), detector.load_choices())
        except OSError as e:
            return _err(f"Could not read the hash list: {e}")
        except Exception as e:
            log.exception("detect_hash_file failed")
            return _err(f"Detection failed: {e}")
        r = detector.describe(r)
        if r["source"] == "hash":
            r["source"] = "list"   # a one-line file is still a list
        return _ok(r)

    def remember_mode(self, signature: str, mode: str) -> dict:
        """Remember the mode picked among several candidates for this format."""
        from core import detector
        try:
            detector.remember_choice(str(signature or ""), str(mode or ""))
        except (ValueError, OSError) as e:
            return _err(str(e))
        return _ok({})

    def extract_hash(self) -> dict:
        if not self._window:
            return self._error_response("No window")
        result = self._window.create_file_dialog(webview.OPEN_DIALOG)
        if not result or len(result) == 0:
            return _ok({"cancelled": True})

        path = result[0]
        self._sync_engine_paths()

        # Packet captures are parsed natively (scapy); every other format
        # needs a *2john tool from John the Ripper.
        from core.extractor import CAP_EXTENSIONS
        if Path(path).suffix.lower() not in CAP_EXTENSIONS and not tool_paths.jtr_dir:
            return self._error_response("John the Ripper is not configured. Go to General -> Tool Paths.")

        def _extract_task():
            try:
                res = extract_hash_from_file(path, tool_paths.jtr_dir)
                self._emit_event({
                    "type": "extract_done",
                    "data": {"hash": res.data, "engine": res.engine, "error": res.error}
                })
            except Exception as e:
                self._emit_event({
                    "type": "error",
                    "data": {"message": f"Extraction failed: {e}"}
                })

        threading.Thread(target=_extract_task, daemon=True).start()
        return _ok({"status": "extracting", "cancelled": False})

    def _open_file_dialog(self, file_types: tuple = ()) -> dict:
        """Helper: open a file dialog and return {path} or {cancelled: True}."""
        if not self._window:
            return self._error_response("No window")
        kwargs = {"file_types": file_types} if file_types else {}
        result = self._window.create_file_dialog(webview.OPEN_DIALOG, **kwargs)
        if result and len(result) > 0:
            return _ok({"path": result[0]})
        return _ok({"cancelled": True})

    def load_hash_file(self) -> dict:
        return self._open_file_dialog(("Text Files (*.txt)", "All Files (*.*)"))

    def select_wordlist(self) -> dict:
        return self._open_file_dialog(("Text Files (*.txt)", "All Files (*.*)"))

    def add_rule(self) -> dict:
        return self._open_file_dialog(("Rule Files (*.rule)", "All Files (*.*)"))

    def browse_folder(self) -> dict:
        if not self._window:
            return self._error_response("No window")
        result = self._window.create_file_dialog(webview.FOLDER_DIALOG)
        if result and len(result) > 0:
            return _ok({"path": result[0]})
        return _ok({"cancelled": True})

    def browse_restore_file(self) -> dict:
        """Open a file dialog filtered to .restore files, starting in the sessions folder."""
        if not self._window:
            return self._error_response("No window")

        from core.hc_engine import SESSIONS_DIR
        from core import APP_ROOT
        import os

        # Pick the most useful starting directory: sessions folder → temp → home
        if SESSIONS_DIR.exists():
            start_dir = str(SESSIONS_DIR)
        elif (APP_ROOT / "temp").exists():
            start_dir = str(APP_ROOT / "temp")
        else:
            start_dir = str(os.path.expanduser("~"))

        result = self._window.create_file_dialog(
            webview.OPEN_DIALOG,
            directory=start_dir,
            file_types=("Shatter sessions (*.restore;*.queue.json)", "All Files (*.*)"),
        )
        if result and len(result) > 0:
            return _ok({"path": result[0]})
        return _ok({"cancelled": True})

    # ── Legacy Crack Aliases for JS ──
    # The page (js/run.js) uses start_crack, restore_crack, is_running
    def start_crack(self, settings: dict) -> dict:
        hash_val = settings.get("hash", "")
        m_val = settings.get("m_value", "0")
        if self._window:
            self._window.evaluate_js("clearHashcatOutput()")
        return self.run_crack(hash_val, m_val, settings)

    def start_queue(self, settings: dict, steps: list) -> dict:
        hash_val = settings.get("hash", "")
        m_val = settings.get("m_value", "0")
        if self._window:
            self._window.evaluate_js("clearHashcatOutput()")
        return self.run_queue(hash_val, m_val, settings, steps)

    def restore_crack(self, restore_file_path: str) -> dict:
        if self._window:
            self._window.evaluate_js("clearHashcatOutput()")
        return self.run_restore(restore_file_path)

    def is_running(self) -> dict:
        return _ok(self._crack_manager.is_running)

    def check_files(self, paths: list) -> dict:
        """Which of these files can be read: {path: bool}. The form uses it to
        flag a wordlist or rule file that moved or came from another machine."""
        import os
        out = {}
        for p in (paths or [])[:64]:
            p = str(p)
            out[p] = bool(p) and os.path.isfile(p) and os.access(p, os.R_OK)
        return _ok(out)

    # ── Potfile ──

    def get_potfile(self) -> dict:
        from core.potfile_parser import parse_hashcat_potfile, parse_jtr_potfile
        entries = []
        seen = set()

        sources = (
            (tool_paths.active_hashcat_potfile(), parse_hashcat_potfile),
            (tool_paths.active_jtr_potfile(), parse_jtr_potfile),
        )
        for pot, parser in sources:
            if pot is None or not pot.is_file():
                continue
            for entry in parser(pot):
                key = (entry["hash"], entry["raw"])
                if key not in seen:
                    seen.add(key)
                    entries.append(entry)

        return _ok(entries)

    def delete_potfile_entry(self, hash_value: str, raw_password: str) -> dict:
        """Remove one cracked entry (hash and password field as written) from
        the potfiles the Potfile view shows, so the tools crack it again.
        Every file is tried; failures are listed, not fatal."""
        from core.potfile_parser import remove_potfile_entry
        if self._crack_manager.is_running:
            return _err("Stop the run first: hashcat and John write to the potfile while cracking.")
        removed, failed = 0, []
        for pot in tool_paths.shown_potfiles():
            try:
                removed += remove_potfile_entry(pot, hash_value, raw_password)
            except OSError as e:
                log.warning("Could not update %s: %s", pot, e)
                failed.append(f"{pot.name}: {e.strerror or e}")
        return _ok({"removed": removed, "failed": failed})

    def clear_potfile(self) -> dict:
        """Delete the potfiles the Potfile view shows (other installs keep
        theirs). Every file is tried; failures are listed, not fatal."""
        if self._crack_manager.is_running:
            return _err("Stop the run first: hashcat and John write to the potfile while cracking.")
        failed = []
        for pot in tool_paths.shown_potfiles():
            try:
                pot.unlink(missing_ok=True)
            except OSError as e:
                log.warning("Could not delete %s: %s", pot, e)
                failed.append(f"{pot.name}: {e.strerror or e}")
        return _ok({"failed": failed})

    # ── Window Management ──

    def _on_closing(self) -> None:
        """The window is closing (native close button, Alt+F4): stop any
        running engine now rather than at interpreter exit."""
        try:
            self._crack_manager.stop()
        except Exception:
            log.exception("Could not stop the engine on close")
