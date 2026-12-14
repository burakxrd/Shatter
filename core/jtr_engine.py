import logging
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from core import TEMP_DIR
from core.engine_base import BaseEngine
from core.hashlist import HashList, load_hashlist, write_john_input
from core.process import ManagedProcess
from core.sanitizer import require

log = logging.getLogger(__name__)

_JTR_SUMMARY = re.compile(r"^\d+ password hash(es)? cracked")

class JtrEngine(BaseEngine):
    """Manages John the Ripper command building and execution using ManagedProcess."""

    def __init__(self, jtr_dir: Path | None = None) -> None:
        super().__init__()
        self.jtr_dir = jtr_dir
        self.jtr_exe: Path | None = None
        self.process = ManagedProcess()
        self.last_hashlist: HashList | None = None
        self.last_input: Path | None = None
        self._list_original: Path | None = None
        # How the last run ended: "finished", "stopped" or "failed".
        self.last_outcome: str = "failed"

    @property
    def available(self) -> bool:
        """True when a john binary can be found (configured folder or PATH)."""
        try:
            self._get_jtr_exe()
            return True
        except FileNotFoundError:
            return False

    def _get_jtr_exe(self) -> Path:
        if self.jtr_exe and self.jtr_exe.is_file():
            return self.jtr_exe
        if self.jtr_dir:
            exe_name = "john.exe" if sys.platform == "win32" else "john"
            exe = self.jtr_dir / exe_name
            if exe.is_file():
                return exe
        # Distro packages keep the *2john scripts (jtr_dir) apart from the
        # john binary, which is on PATH.
        import shutil
        which = shutil.which("john") or shutil.which("john.exe")
        if which:
            return Path(which)
        raise FileNotFoundError("John the Ripper not configured. Go to General → Tool Paths.")

    @staticmethod
    def _session_id(settings: dict) -> str:
        """The validated session name used for John's temp file names."""
        return require("session_name", settings.get("session_name") or "shatter_jtr")

    @classmethod
    def _scratch_pot(cls, settings: dict) -> Path:
        """The potfile a run with "Don't use the potfile" uses."""
        return TEMP_DIR / f"jtr_{cls._session_id(settings)}.pot"

    def _get_jtr_cwd(self) -> Path:
        if self.jtr_dir:
            return self.jtr_dir
        # john found only on PATH: run it from its own folder, matching the
        # availability check in CrackManager._jtr_available.
        return self._get_jtr_exe().parent

    def stop(self) -> None:
        self.process.stop()

    def pause(self) -> bool:
        return self.process.pause()

    def resume(self) -> bool:
        return self.process.resume()

    def checkpoint(self) -> bool:
        return self.process.checkpoint()

    @property
    def is_running(self) -> bool:
        return self.process.is_running

    @property
    def is_paused(self) -> bool:
        return self.process.is_paused

    # ------------------------------------------------------------------ #
    # Hash file helpers                                                    #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _target_hash_file(session_id: str) -> Path:
        """Return a session-scoped hash file path."""
        return TEMP_DIR / f"target_{session_id}.txt"

    def _jtr_show(self, format_name: str | None, hash_file: Path) -> str | None:
        """Run john --show and return the cracked password, or None."""
        try:
            cmd = [str(self._get_jtr_exe()), "--show", str(hash_file)]
            if format_name:
                cmd.insert(1, f"--format={format_name}")
                
            result = self.process.run_quiet(cmd, cwd=self._get_jtr_cwd())
            output = result.stdout.strip()
            
            # `john --show` prints "label:password[:extra fields]" lines, then a
            # "N password hash(es) cracked, M left" summary. Unlabelled hashes
            # get the label "?", and then the rest of the line is the password.
            for line in output.splitlines():
                if not line or ":" not in line or _JTR_SUMMARY.match(line):
                    continue
                label, rest = line.split(":", 1)
                return rest if label == "?" else rest.split(":", 1)[0]

        except Exception:
            pass
        return None

    # ------------------------------------------------------------------ #
    # Hash lists                                                           #
    # ------------------------------------------------------------------ #

    def prepare_input(self, hash_value: str, jtr_format: str | None, settings: dict) -> HashList:
        """Load the run's target (pasted text or list file) as a HashList."""
        path = settings.get("hash_file_path")
        if path:
            self._list_original = Path(require("path", path))
            # utf-8-sig: lists saved by Notepad start with a BOM
            text = self._list_original.read_text(encoding="utf-8-sig", errors="replace")
        else:
            self._list_original = None
            text = hash_value
        # John has no hashcat mode; detection only needs to know it is not 22000.
        self.last_hashlist = load_hashlist(text, None, settings.get("usernames") or "auto")
        return self.last_hashlist

    def write_input(self, settings: dict) -> Path:
        """Write (or pick) the file John reads: a '#<line>'-labelled copy for
        lists without usernames, so each crack names its line."""
        dest = TEMP_DIR / f"jtr_list_{self._session_id(settings)}.txt"
        self.last_input = write_john_input(self.last_hashlist, self._list_original, dest)
        return self.last_input

    def show_lines(self, hash_file: Path, jtr_format: str | None, settings: dict) -> list[str]:
        """`label:plain` lines of `john --show` (summary line dropped)."""
        try:
            cmd = [str(self._get_jtr_exe()), "--show"]
            if jtr_format:
                cmd.append(f"--format={require('jtr_format', jtr_format)}")
            if settings.get("disable_potfile"):
                cmd.append(f"--pot={TEMP_DIR / f'jtr_{self._session_id(settings)}.pot'}")
            cmd.append(str(hash_file))
            result = self.process.run_quiet(cmd, cwd=self._get_jtr_cwd(), timeout=120)
        except Exception as e:
            log.warning("john --show failed: %s", e)
            return []
        return [line for line in result.stdout.splitlines()
                if line.strip() and ":" in line and not _JTR_SUMMARY.match(line)]

    def check_potfile(self, hash_value: str, mode: str | None, settings: dict) -> str | None:
        """Implements BaseEngine.check_potfile for JtR."""
        if settings.get("disable_potfile") or settings.get("hash_file_path"):
            return None
        
        hash_file = self._target_hash_file(self._session_id(settings))

        try:
            hash_file.write_text(hash_value, encoding="utf-8")
        except OSError:
            return None
            
        return self._jtr_show(mode, hash_file)

    # ------------------------------------------------------------------ #
    # Command builder                                                      #
    # ------------------------------------------------------------------ #

    def _build_jtr_cmd(self, jtr_format: str | None, settings: dict[str, Any], hash_file: Path) -> list[str]:
        cmd = [str(self._get_jtr_exe())]
        
        if jtr_format:
            cmd.append(f"--format={require('jtr_format', jtr_format)}")

        attack_mode = settings.get("attack_mode") or "0"
        if attack_mode == "3":
            if settings.get("mask"):
                cmd.append(f"--mask={require('mask', settings['mask'])}")
        elif attack_mode == "0":
            if settings.get("wordlist"):
                cmd.append(f"--wordlist={require('path', settings['wordlist'])}")
            # No wordlist: john runs its default single/wordlist/incremental modes.
        else:
            raise ValueError(
                "John the Ripper supports wordlist and mask attacks here; "
                "combinator and hybrid attacks need hashcat."
            )

        if settings.get("disable_potfile"):
            # A scratch pot: john ignores hashes already in its potfile, so
            # this is the only way to crack them again. run_crack empties it.
            cmd.append(f"--pot={self._scratch_pot(settings)}")

        # Progress line every 2 s (john has no --status-timer).
        cmd.append("--progress-every=2")
            
        cmd.append(require("path", str(hash_file)))
        return cmd

    # ------------------------------------------------------------------ #
    # Public API                                                           #
    # ------------------------------------------------------------------ #

    def _ensure_callbacks(self) -> None:
        if not self._on_output or not self._on_done:
            raise RuntimeError("Callbacks not set! Call set_callbacks() before running the engine.")

    def run_crack(
        self,
        hash_value: str,
        jtr_format: str | None,
        settings: dict,
    ) -> None:
        """Run a JtR crack. Callbacks must be set via set_callbacks() first."""
        self._ensure_callbacks()
        self.last_outcome = "failed"

        try:
            self.prepare_input(hash_value, jtr_format, settings)
            input_file = self.write_input(settings)
        except OSError as e:
            self._on_output(f"[!] Failed to prepare the hash list: {e}\n")
            self._on_done()
            return

        cmd = self._build_jtr_cmd(jtr_format, settings, input_file)
        if settings.get("disable_potfile"):
            self._scratch_pot(settings).unlink(missing_ok=True)   # start fresh
        self._on_output("─" * 60 + "\n")
        
        cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if sys.platform == "win32" else 0

        loaded = {"none": False}

        def watch(line: str) -> None:
            if "No password hashes loaded" in line:
                loaded["none"] = True
            self._on_output(line)

        rc = self.process.stream_process(
            cmd, cwd=self._get_jtr_cwd(), on_output=watch, on_done=lambda: None,
            creation_flags=cflags, store_proc=True,
        )

        # John exits 0 when it has gone through its modes; with no hashes
        # loaded (a wrong format) it tried nothing, which is a failure.
        if self.process.stop_requested:
            self.last_outcome = "stopped"
        elif rc == 0 and not loaded["none"]:
            self.last_outcome = "exhausted"
        self._on_output(f"\n{'─' * 60}\n")
        if self.process.stop_requested:
            # Killed: 1 on Windows, negative on POSIX; neither is John's own.
            self._on_output("[*] John the Ripper was stopped.\n")
        elif rc != 0:
            self._on_output(f"[*] John the Ripper exited with code {rc}.\n")
        else:
            self._on_output("[+] John the Ripper finished successfully.\n")

        self._on_done()
