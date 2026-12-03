import json
import logging
import shutil
from pathlib import Path

from core import TEMP_DIR
import core.tool_paths as tool_paths

log = logging.getLogger(__name__)

CONFIG_FILE = TEMP_DIR / "config.json"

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

    def set_tool_paths(self, hc_path: str, jtr_path: str) -> dict:
        """Apply the tool paths, falling back to auto-discovery when a path is
        empty or invalid. Returns the paths actually in use."""
        import sys

        if not (hc_path and tool_paths.set_hashcat_dir(hc_path)):
            found = tool_paths.find_hashcat()
            if found:
                tool_paths.hashcat_exe = found
                tool_paths.hashcat_dir = found.parent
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
