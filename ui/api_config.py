import json
import logging
import os
import threading
import shutil
from pathlib import Path

from core import TEMP_DIR
import core.tool_paths as tool_paths

log = logging.getLogger(__name__)

CONFIG_FILE = TEMP_DIR / "config.json"
# Saved attack queues, in a file of their own: the form's autosave rewrites
# config.json from what the page holds and must not race them.
LADDERS_FILE = TEMP_DIR / "ladders.json"
_LADDERS_LOCK = threading.Lock()

from ui.envelope import _ok, _err

class ConfigMixin:
    """Configuration and directory management mixin."""

    def get_config(self) -> dict:
        if CONFIG_FILE.exists():
            try:
                with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                    return _ok(json.load(f))
            except (json.JSONDecodeError, OSError) as e:
                log.error("Corrupted config file: %s", e)
                backup_path = CONFIG_FILE.with_suffix(".json.bak")
                try:
                    shutil.move(str(CONFIG_FILE), str(backup_path))
                    log.info("Backed up corrupted config to %s", backup_path)
                except OSError:
                    pass
                if hasattr(self, "_emit_event"):
                    self._emit_event({
                        "type": "error",
                        "data": {"message": "Settings file was corrupted and has been reset to defaults."}
                    })
        return _ok({})

    def save_config(self, data: dict) -> dict:
        try:
            with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
            return _ok()
        except Exception as e:
            log.warning("Failed to save config: %s", e)
            if hasattr(self, "_error_response"):
                return self._error_response(str(e))
            return _err(str(e))

    # ── Attack queue ladders ──

    @staticmethod
    def _read_ladders() -> dict:
        try:
            with open(LADDERS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def _write_ladders(data: dict) -> None:
        tmp = LADDERS_FILE.with_name(f"{LADDERS_FILE.name}.{os.getpid()}.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        os.replace(tmp, LADDERS_FILE)

    def get_ladders(self, wordlist: str | None = None) -> dict:
        """Built-in ladders (with the given wordlist), then the saved ones."""
        from core.attack_queue import builtin_ladders, rules_dir, step_label, step_problem
        ladders = builtin_ladders(wordlist or None, rules_dir(tool_paths.hashcat_dir))
        with _LADDERS_LOCK:
            saved = self._read_ladders()
        for name in sorted(saved, key=str.lower):
            ladders.append({"name": name, "builtin": False, "steps": saved[name]})
        for l in ladders:
            l["labels"] = [step_label(s) for s in l["steps"]]
            l["problems"] = [step_problem(s) for s in l["steps"]]
        return _ok({"ladders": ladders})

    @staticmethod
    def _builtin_names() -> set[str]:
        from core.attack_queue import builtin_ladders
        return {l["name"] for l in builtin_ladders(None, None)}

    def save_ladder(self, name: str, steps: list, replace: bool = False) -> dict:
        name = (name or "").strip()
        if not name or len(name) > 64:
            return _err("Give the queue a name (up to 64 characters).")
        if name in self._builtin_names():
            return _err(f'"{name}" is a built-in ladder: choose another name.')
        if not steps:
            return _err("The queue is empty.")
        from core.attack_queue import step_from_settings
        with _LADDERS_LOCK:
            ladders = self._read_ladders()
            if name in ladders and not replace:
                return _err("exists")
            ladders[name] = [step_from_settings(s) for s in steps]
            try:
                self._write_ladders(ladders)
            except OSError as e:
                return _err(str(e))
        return _ok()

    def delete_ladder(self, name: str) -> dict:
        if name in self._builtin_names():
            return _err("Built-in ladders cannot be deleted.")
        with _LADDERS_LOCK:
            ladders = self._read_ladders()
            if ladders.pop(name, None) is None:
                return _err(f'No saved queue named "{name}".')
            try:
                self._write_ladders(ladders)
            except OSError as e:
                return _err(str(e))
        return _ok()

    def set_tool_paths(self, hc_path: str, jtr_path: str) -> dict:
        """Apply the tool paths, falling back to auto-discovery when a path is
        empty or invalid. Returns the paths actually in use."""
        import sys

        if not (hc_path and tool_paths.set_hashcat_dir(hc_path)):
            found = tool_paths.find_hashcat()
            if found:
                tool_paths.hashcat_exe = found
                tool_paths.hashcat_dir = found.parent
                if hc_path and Path(hc_path) != found.parent:
                    log.warning("Hashcat path %s invalid; using %s", hc_path, found.parent)
                    self._warn(f"Hashcat at {hc_path} could not be used; using {found.parent} instead.")
            elif hc_path:
                # Keep the user's choice so they can download into it later.
                tool_paths.hashcat_dir = Path(hc_path)
                exe_name = "hashcat.exe" if sys.platform == "win32" else "hashcat"
                tool_paths.hashcat_exe = Path(hc_path) / exe_name
                log.warning("Hashcat path set but validation failed: %s", hc_path)
                self._warn(f"Hashcat not found or not runnable at: {hc_path}")
            else:
                tool_paths.hashcat_dir = None
                tool_paths.hashcat_exe = None

        if not (jtr_path and tool_paths.set_jtr_dir(jtr_path)):
            found = tool_paths.find_jtr()
            if found:
                tool_paths.jtr_dir = found
                if jtr_path and Path(jtr_path) != found:
                    log.warning("JtR path %s invalid; using %s", jtr_path, found)
                    self._warn(f"John the Ripper at {jtr_path} could not be used; using {found} instead.")
            elif jtr_path:
                tool_paths.jtr_dir = Path(jtr_path)
                log.warning("JtR path set but validation failed: %s", jtr_path)
                self._warn(f"John the Ripper not found at: {jtr_path}")
            else:
                tool_paths.jtr_dir = None

        if hasattr(self, "_sync_engine_paths"):
            self._sync_engine_paths()
        manager = getattr(self, "_crack_manager", None)
        return _ok({
            "hc_path": str(tool_paths.hashcat_dir) if tool_paths.hashcat_dir else "",
            "jtr_path": str(tool_paths.jtr_dir) if tool_paths.jtr_dir else "",
            # What the backend can actually run (john may be on PATH only),
            # so the UI's Auto preview uses the same facts as resolve_engine.
            "hashcat_available": bool(manager and manager._hashcat_available()),
            "jtr_available": bool(manager and manager._jtr_available()),
        })

    def _warn(self, message: str) -> None:
        if hasattr(self, "_emit_event"):
            self._emit_event({"type": "warning", "data": {"message": message}})
