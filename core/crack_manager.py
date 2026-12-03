import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from core.hc_engine import HashcatEngine
from core.jtr_engine import JtrEngine

log = logging.getLogger(__name__)

def password_found_line(plain: str) -> str:
    """The output line that reports a cracked plain to the event parsers.

    Parsers strip each line, so a plain with surrounding whitespace (or an
    empty one) is sent $HEX-encoded and decoded again by the parser.
    """
    if plain != plain.strip() or not plain:
        plain = f"$HEX[{plain.encode('utf-8').hex()}]"
    return f"\n    ✅  PASSWORD FOUND:  {plain}\n\n"


class CrackManager:
    """Orchestrates between Hashcat and John the Ripper engines."""

    def __init__(self) -> None:
        self.hc_engine = HashcatEngine()
        self.jtr_engine = JtrEngine()
        self.active_engine_name = "hashcat"
        self._active_engine = self.hc_engine
        self._starting = False
        self._cracked_live = False

    def mark_cracked(self) -> None:
        """Called by the API/Parser when a cracked password is caught live."""
        self._cracked_live = True

    ENGINES = ("hashcat", "jtr")

    def _hashcat_available(self) -> bool:
        exe = self.hc_engine.hashcat_exe
        return bool(exe) and Path(exe).is_file()

    def _jtr_available(self) -> bool:
        try:
            self.jtr_engine._get_jtr_exe()
            return True
        except FileNotFoundError:
            return False

    def resolve_engine(self, settings: dict, m_value: str) -> str:
        """Pick the engine for a run. "auto" (the default) uses John when the
        hash came from a *2john tool, when no hashcat mode is known, or when
        hashcat is missing; otherwise hashcat. An explicit choice is kept."""
        choice = settings.get("engine") or "auto"
        if choice in self.ENGINES:
            return choice
        if choice != "auto":
            raise ValueError(f"Unknown engine: {choice}")
        if not self._jtr_available():
            return "hashcat"
        if (settings.get("engine_hint") == "jtr" or not (m_value or "").strip()
                or not self._hashcat_available()):
            return "jtr"
        return "hashcat"

    def _activate_engine(self, engine_name: str) -> None:
        """Safely switches the active engine."""
        if engine_name not in ("hashcat", "jtr"):
            raise ValueError(f"Unknown engine: {engine_name}")
        self.active_engine_name = engine_name
        self._active_engine = self.hc_engine if engine_name == "hashcat" else self.jtr_engine

    def set_tool_paths(self, hc_dir: Path | None, jtr_dir: Path | None) -> None:
        import sys
        self.hc_engine.hashcat_dir = hc_dir
        if not hc_dir:
            self.hc_engine.hashcat_exe = None
        else:
            exe_name = "hashcat.exe" if sys.platform == "win32" else "hashcat"
            exe_path = hc_dir / exe_name
            if exe_path.is_file():
                self.hc_engine.hashcat_exe = exe_path
            elif not hc_dir.is_dir():
                self.hc_engine.hashcat_exe = None
                log.error("Hashcat directory does not exist: %s", hc_dir)
            else:
                candidates = [
                    f for f in hc_dir.iterdir()
                    if f.is_file() and f.stem.lower() == "hashcat" and self._is_executable(f)
                ]
                if candidates:
                    self.hc_engine.hashcat_exe = candidates[0]
                else:
                    log.error("Hashcat executable not found in %s", hc_dir)

        self.jtr_engine.jtr_dir = jtr_dir
        if jtr_dir:
            exe_name = "john.exe" if sys.platform == "win32" else "john"
            run_dir = jtr_dir / "run"
            exe_path = run_dir / exe_name if run_dir.is_dir() else jtr_dir / exe_name
            if exe_path.is_file():
                self.jtr_engine.jtr_exe = exe_path
            else:
                log.error("John executable not found in %s", jtr_dir)

    def _is_executable(self, path: Path) -> bool:
        """Checks if the file is executable."""
        import os
        import sys
        if sys.platform == "win32":
            return path.suffix.lower() in (".exe", ".bat", ".cmd")
        return os.access(path, os.X_OK)

    def get_devices(self) -> list[tuple[str, str]]:
        # Only hashcat supports -I device listing
        return self.hc_engine.get_devices()

    def run_benchmark(self, device_id: str, on_output: Callable[[str], None], on_done: Callable[[], None]) -> None:
        self._activate_engine("hashcat")
        self.hc_engine.forget_session()
        self.hc_engine.set_callbacks(on_output, lambda: self._on_engine_done(on_done))
        self.hc_engine.run_benchmark(device_id)

    def run_restore(self, session_name: str, restore_file_path: str, on_output: Callable[[str], None], on_done: Callable[[], None]) -> None:
        # Currently only supporting hashcat restore
        self._starting = True
        self._activate_engine("hashcat")
        self.hc_engine.forget_session()
        outfile = self.hc_engine.restore_outfile(Path(restore_file_path))

        def done():
            # A restored run writes plains to the outfile of the original run
            # and prints nothing on stdout, so report them here.
            for plain in self.hc_engine.read_plains(outfile):
                on_output(password_found_line(plain))
            self._on_engine_done(on_done)

        self.hc_engine.set_callbacks(on_output, done)
        self.hc_engine.run_restore(session_name, restore_file_path)

    def stop(self) -> None:
        self._active_engine.stop()

    def pause(self) -> bool:
        return self._active_engine.pause()

    def resume(self) -> bool:
        return self._active_engine.resume()

    def checkpoint(self) -> None:
        self._active_engine.checkpoint()

    def mark_starting(self) -> None:
        """Sets the 'starting' flag to prevent race conditions."""
        self._starting = True
        self.hc_engine.process.arm()
        self.jtr_engine.process.arm()

    def clear_starting(self) -> None:
        """Clears the 'starting' flag after a run failed before the engine finished."""
        self._starting = False

    @property
    def is_running(self) -> bool:
        """Check if any engine is currently running."""
        return self.hc_engine.is_running or self.jtr_engine.is_running or self._starting

    @property
    def last_session_info(self) -> tuple[str | None, str | None]:
        """Returns (session_name, restore_file_path) from the last crack command."""
        rf = self.hc_engine._last_restore_file
        return (self.hc_engine._last_session, str(rf) if rf else None)

    @property
    def running_engine_name(self) -> str | None:
        """Returns the name of the running engine. None if none are running."""
        if self.hc_engine.is_running:
            return "hashcat"
        if self.jtr_engine.is_running:
            return "jtr"
        if self._starting:
            return self.active_engine_name

    @property
    def is_paused(self) -> bool:
        return self._active_engine.is_paused

    def run_crack(
        self,
        hash_value: str,
        m_value: str,
        settings: dict,
        on_output: Callable[[str], None],
        on_done: Callable[[], None],
    ) -> None:
        engine_choice = settings.get("engine", "hashcat")
        self._activate_engine(engine_choice)
        engine = self._active_engine
        self.hc_engine.forget_session()
        self.hc_engine.last_outfile = None
        
        mode = settings.get("jtr_format") if engine_choice == "jtr" else m_value
        
        # 1. Register callbacks (with double-check in on_done)
        self._cracked_live = False
        engine.set_callbacks(
            on_output, 
            lambda: self._on_engine_done(on_done, engine, hash_value, mode, settings, on_output)
        )

        # 2. Pre-run check (Early Exit)
        cracked_pw = engine.check_potfile(hash_value, mode, settings)
        if cracked_pw:
            on_output("─" * 60 + "\n")
            on_output("[+] Password already cracked (from potfile)!\n\n")
            on_output(password_found_line(cracked_pw))
            on_output("─" * 60 + "\n")
            on_output("[*] To crack it again, turn on \"Don't use the potfile\" in Settings.\n")
            # Call on_done directly, we didn't start the engine
            self._starting = False
            on_done()
            return

        # 3. Start engine
        if engine_choice == "jtr":
            self.jtr_engine.run_crack(hash_value, mode, settings)
        else:
            self.hc_engine.run_crack(hash_value, m_value, settings)

    def _on_engine_done(
        self, 
        user_callback: Callable[[], None],
        engine=None,
        hash_value: str | None = None,
        mode: str | None = None,
        settings: dict | None = None,
        on_output: Callable[[str], None] | None = None,
    ) -> None:
        """Clean up state when the engine finishes.
        Optionally double-checks the potfile to ensure cracked passwords aren't missed
        if the event parser drops a log line.
        """
        try:
            # Post-run report (only for run_crack, not benchmark/restore).
            # The app stays "running" until it is done, so a new Start cannot
            # race the --show check of this run.
            if engine is not None and settings is not None and on_output is not None:
                plains: list[str] = []
                if engine is self.hc_engine:
                    plains = self.hc_engine.read_plains(self.hc_engine.last_outfile)
                if not plains and not self._cracked_live and hash_value and mode:
                    cracked_pw = engine.check_potfile(hash_value, mode, settings)
                    if cracked_pw:
                        plains = [cracked_pw]
                for plain in plains:
                    on_output(password_found_line(plain))
        finally:
            self._starting = False
        user_callback()
