import logging
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from core import TEMP_DIR
from core.hashlist import HashList, load_hashlist, write_hashcat_input
from core.process import ManagedProcess

log = logging.getLogger(__name__)

SESSIONS_DIR = TEMP_DIR / "sessions"
SESSIONS_DIR.mkdir(exist_ok=True)


def _inside_temp(path: str | Path) -> bool:
    """True for a path in Shatter's temp folder (where its runs write)."""
    try:
        return Path(path).resolve().is_relative_to(TEMP_DIR.resolve())
    except (OSError, ValueError):
        return False


def _into(folder: Path, value: str, fallback: str) -> str:
    """A saved file path, kept if it is in temp/; otherwise its file name in
    `folder` (a moved install, or a .restore from elsewhere). The name keeps
    a queue step's _sN suffix."""
    # Only an absolute path counts: hashcat runs in its own folder, so a
    # relative one would land somewhere other than where Shatter reads.
    if Path(value).is_absolute() and _inside_temp(value):
        return str(Path(value).resolve())
    name = re.split(r"[\\/]", value)[-1]
    if name in ("", ".", ".."):
        name = fallback
    return str(folder / name)

from core.engine_base import BaseEngine

class HashcatEngine(BaseEngine):
    """Manages Hashcat command building and execution using ManagedProcess.

    The engine's job is strictly:
      1. Build the command from settings (_build_hashcat_cmd)
      2. Stream the subprocess via ManagedProcess
      3. Emit raw stdout lines via self._on_output
      4. Signal completion via self._on_done

    Password detection, event parsing, and UI updates are NOT this class's
    responsibility — they belong to the parser / manager / UI layers.
    """

    def __init__(self, hashcat_exe: Path | None = None, hashcat_dir: Path | None = None) -> None:
        super().__init__()
        self.hashcat_exe = hashcat_exe
        self.hashcat_dir = hashcat_dir
        self.process = ManagedProcess()
        self._last_session: str | None = None
        self._last_restore_file: Path | None = None
        # True only after a speed test that ran every mode and was not stopped.
        self.last_benchmark_ok = False
        self.last_outfile: Path | None = None
        self.last_hash_file: Path | None = None
        # H/s from the last measure_speed run.
        self.last_speed: float | None = None
        # The list model of the current run and the file hashcat reads.
        self.last_hashlist = None
        self.last_input: Path | None = None
        # How the last run_crack ended: "finished" (exit 0), "exhausted"
        # (exit 1), "stopped", "saved" (Save & exit) or "failed".
        self.last_outcome: str = "failed"

    def forget_session(self) -> None:
        """Drop the last run's session so a later John run or benchmark does
        not report it as just saved."""
        self._last_session = None
        self._last_restore_file = None

    def _get_hashcat_exe(self) -> Path:
        if self.hashcat_exe:
            return self.hashcat_exe
        raise FileNotFoundError("Hashcat not configured. Go to General → Tool Paths.")

    def _get_hashcat_cwd(self) -> Path:
        if self.hashcat_dir:
            return self.hashcat_dir
        raise FileNotFoundError("Hashcat directory not configured.")

    def stop(self) -> None:
        self.process.stop()

    def pause(self) -> bool:
        return self.process.pause()

    def resume(self) -> bool:
        return self.process.resume()

    def checkpoint(self) -> bool:
        return self.process.checkpoint()

    def _checkpointed(self) -> bool:
        return getattr(self.process, "checkpoint_requested", False) is True

    def _saved(self, rc: int, restore_file: Path | None) -> bool:
        """Save & exit kept a position. A run that reached the end of its
        keyspace first exits 0 or 1 and hashcat deletes its .restore: that
        step finished, whatever the button said."""
        if not self._checkpointed():
            return False
        if rc in (0, 1):
            return restore_file is not None and restore_file.exists()
        return True

    @property
    def is_running(self) -> bool:
        return self.process.is_running

    @property
    def last_session(self) -> str | None:
        """The session name of the last run or restore (None if unnamed)."""
        return self._last_session

    @property
    def last_restore_file(self) -> Path | None:
        """Where hashcat keeps the last run's checkpoint."""
        return self._last_restore_file

    @property
    def is_paused(self) -> bool:
        return self.process.is_paused

    # ------------------------------------------------------------------ #
    # Hash file helpers                                                    #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _target_hash_file(session_id: str) -> Path:
        """Return a session-scoped hash file path (avoids race conditions
        when running multiple cracks concurrently)."""
        return TEMP_DIR / f"target_{session_id}.txt"

    @staticmethod
    def _session_id(settings: dict) -> str:
        """The validated session name used for temp file names."""
        from core.sanitizer import require
        return require("session_name", settings.get("session_name") or "shatter")

    @staticmethod
    def outfile_path(session_id: str) -> Path:
        """Return the per-session file hashcat writes cracked plains to."""
        return TEMP_DIR / f"cracked_{session_id}.txt"

    @staticmethod
    def read_outfile(session_id: str) -> list[str]:
        """Return the decoded cracked plains from the session outfile, de-duplicated."""
        return HashcatEngine.read_plains(HashcatEngine.outfile_path(session_id))

    # hashcat's restore_data_t: int version; char cwd[256]; u32 dicts_pos;
    # u32 masks_pos; u64 words_cur; u32 argc; char **argv; then argc lines.
    _RESTORE_HEADER = 296

    @staticmethod
    def read_restore_file(restore_file: Path) -> dict | None:
        """Return {"words_cur", "argv"} from a hashcat .restore file, or None
        if it cannot be read or is not one."""
        import struct
        try:
            data = Path(restore_file).read_bytes()
        except OSError:
            return None
        if len(data) <= HashcatEngine._RESTORE_HEADER:
            return None
        words_cur, = struct.unpack_from("<Q", data, 272)
        argc, = struct.unpack_from("<I", data, 280)
        lines = data[HashcatEngine._RESTORE_HEADER:].split(b"\n")
        if not 0 < argc < len(lines):
            return None
        argv = [a.decode("utf-8", "replace") for a in lines[:argc]]
        return {"words_cur": words_cur, "argv": argv}

    @staticmethod
    def restore_outfile(restore_file: Path) -> Path | None:
        """Return the --outfile recorded in a hashcat .restore file, if any.

        A restore file stores the original argv one argument per line, so a
        resumed run writes its plains to the same outfile as the first run.
        """
        try:
            args = Path(restore_file).read_bytes().split(b"\n")
        except OSError:
            return None
        out = None
        for i, arg in enumerate(args):
            if arg == b"--outfile" and i + 1 < len(args):
                out = args[i + 1].decode("utf-8", "replace")
                break
            if arg.startswith(b"--outfile="):
                out = arg[len(b"--outfile="):].decode("utf-8", "replace")
                break
        if out is None:
            return None
        # The file the resumed run writes (safe_restore_args moves one that
        # is outside temp/ into it): nothing outside temp/ is read back.
        return Path(_into(TEMP_DIR, out, f"cracked_{Path(restore_file).stem}.txt"))

    @staticmethod
    def read_plains(path: Path | None) -> list[str]:
        """Return the decoded plains in a hashcat outfile, de-duplicated."""
        from core.potfile_parser import decode_hex_password
        if path is None:
            return []
        try:
            lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        return list(dict.fromkeys(decode_hex_password(line) for line in lines if line))

    def _hashcat_show(self, m_value: str, hash_file: Path, hash_value: str,
                      potfile_path: str | None = None) -> str | None:
        """Run hashcat --show and return the decoded password for hash_value, or None."""
        from core.potfile_parser import decode_hex_password
        from core.sanitizer import require
        prefix = hash_value.strip().lower() + ":"
        cmd = [str(self._get_hashcat_exe()), "-m", m_value, "--show", str(hash_file)]
        if potfile_path:
            cmd += ["--potfile-path", require("path", potfile_path)]
        try:
            result = self.process.run_quiet(cmd, cwd=self._get_hashcat_cwd())
        except Exception:
            return None
        lines = self._show_output(result.stdout)
        for line in lines:
            if line.lower().startswith(prefix):
                return decode_hex_password(line[len(prefix):]) or None
        # Some modes print the hash re-encoded (22000 shows MIC:MAC:MAC:ESSID).
        # The file holds one hash, so a single line is its result; hashcat
        # writes a plain containing ':' as $HEX[...], so the last field is it.
        if len(lines) == 1 and ":" in lines[0]:
            return decode_hex_password(lines[0].rsplit(":", 1)[1]) or None
        return None

    # ------------------------------------------------------------------ #
    # Command builder                                                      #
    # ------------------------------------------------------------------ #

    DEFAULT_SESSION = "shatter"

    @classmethod
    def _pick_restore_file(cls, session: str, queue_step: bool = False) -> tuple[str, Path]:
        """Choose the session name and restore file for a new run.

        Existing checkpoints are never deleted. The default name takes the first
        free slot (shatter, shatter1, shatter2, ...); a custom name that already
        has a checkpoint is refused. A name with a saved queue belongs to that
        queue: only the queue's own steps (queue_step) may use it, or its
        Restore would pick up this run's checkpoint.
        """
        def queue_owned(name: str) -> bool:
            return not queue_step and (SESSIONS_DIR / f"{name}.queue.json").exists()

        if session == cls.DEFAULT_SESSION:
            name, counter = session, 1
            while (SESSIONS_DIR / f"{name}.restore").exists() or queue_owned(name):
                name = f"{session}{counter}"
                counter += 1
            return name, SESSIONS_DIR / f"{name}.restore"

        restore_file = SESSIONS_DIR / f"{session}.restore"
        if restore_file.exists():
            raise ValueError(
                f'Session "{session}" already has a saved checkpoint. '
                "Restore it or choose another session name."
            )
        if queue_owned(session):
            raise ValueError(
                f'"{session}" already has a saved queue. Restore it, '
                "or choose another session name."
            )
        return session, restore_file

    # File id for runs without --session. A leading '-' is never a valid
    # session name, so this cannot collide with a user's session files.
    UNNAMED_ID = "-unnamed"

    def _build_hashcat_cmd(self, m_value: str, settings: dict[str, Any],
                           hash_file: Path | None) -> list[str]:
        """Build the argv. hash_file None means the session's own target file,
        which the caller writes only after the session has been accepted."""
        from core.sanitizer import validate_cli_arg, require
        cmd = [str(self._get_hashcat_exe())]
        a_mode = require("attack_mode", settings.get("attack_mode") or "0")
        cmd += ["-a", a_mode, "-m", require("m_value", m_value)]
        cmd += ["-d", require("device", settings.get("device") or "1")]

        workload = settings.get("workload_profile", "2")
        if workload:
            cmd += ["-w", require("workload_profile", workload)]

        cmd += ["--status", "--status-timer=2"]

        if settings.get("optimized_kernel"):
            cmd.append("-O")
        
        # Reset so an unnamed run never reports a previous run's checkpoint.
        self._last_session = None
        self._last_restore_file = None
        self.last_outfile = None
        session = settings.get("session_name")
        if session:
            session, restore_file = self._pick_restore_file(
                require("session_name", session), queue_step=bool(settings.get("outfile_suffix")))
            cmd += ["--session", session]
            cmd += ["--restore-file-path", str(restore_file)]
            # Track for checkpoint/UI feedback
            self._last_session = session
            self._last_restore_file = restore_file
        else:
            # Nothing can resume an unnamed run, and a stopped one would leave
            # hashcat.restore(.<date>) files in the hashcat folder.
            cmd.append("--restore-disable")

        if settings.get("hwmon_temp_abort"):
            cmd += ["--hwmon-temp-abort", require("hwmon_temp_abort", settings["hwmon_temp_abort"])]

        for i in range(1, 5):
            cs = settings.get(f"custom_charset_{i}")
            if cs:
                cmd += [f"-{i}", require("custom_charset", cs)]

        if settings.get("disable_potfile"):
            cmd.append("--potfile-disable")
        elif settings.get("potfile_path"):
            cmd += ["--potfile-path", require("path", settings["potfile_path"])]
        if settings.get("disable_self_test"):
            cmd.append("--self-test-disable")
        if settings.get("increment") and a_mode in ("3", "6", "7"):
            # hashcat tries the mask's prefixes from min to max length.
            cmd.append("--increment")
            if settings.get("increment_min"):
                cmd += ["--increment-min", require("increment_len", str(settings["increment_min"]))]
            if settings.get("increment_max"):
                cmd += ["--increment-max", require("increment_len", str(settings["increment_max"]))]
        if settings.get("skip"):
            cmd += ["-s", require("skip", settings["skip"])]
        if settings.get("limit"):
            cmd += ["--limit", require("limit", settings["limit"])]

        # Cracked plains go to a per-session outfile (format 2 = plain only), so
        # they can be reported even when the potfile is disabled. Temp files are
        # named after the session actually picked, so a kept checkpoint's files
        # (referenced by its .restore argv) are never shared or overwritten.
        file_id = self._last_session or self.UNNAMED_ID
        # A queue gives each step its own outfile, so a step never deletes
        # what an earlier step found.
        suffix = settings.get("outfile_suffix") or ""
        if suffix and not re.fullmatch(r"_s\d{1,3}", suffix):
            raise ValueError(f"Invalid outfile suffix: {suffix}")
        self.last_outfile = self.outfile_path(file_id + suffix)
        cmd += ["--outfile", str(self.last_outfile), "--outfile-format", "1,2"]

        # The user's list file goes to hashcat as is when hashcat can read it
        # (plain hashes, pwdump); otherwise Shatter writes a normalised copy.
        hl = self.last_hashlist
        if hash_file is not None and (hl is None or hl.kind in ("plain", "pwdump")):
            self.last_input = Path(hash_file)
        else:
            self.last_input = self._target_hash_file(file_id)
        self.last_hash_file = self.last_input
        if hl is not None and hl.needs_username:
            cmd.append("--username")
        cmd.append(require("path", str(self.last_input)))

        def wl(key: str) -> str | None:
            value = settings.get(key)
            return require("path", value) if value else None

        mask = settings.get("mask")
        if mask:
            mask = require("mask", mask)

        if a_mode == "3":
            # Brute-force: mask only
            if mask:
                cmd.append(mask)
        elif a_mode == "1":
            # Combinator: left wordlist + right wordlist, no rules, no mask
            if wl("wordlist"):
                cmd.append(wl("wordlist"))
            if wl("wordlist2"):
                cmd.append(wl("wordlist2"))
        elif a_mode in ("6", "7"):
            if a_mode == "6":
                if wl("wordlist"):
                    cmd.append(wl("wordlist"))
                if mask:
                    cmd.append(mask)
            else:
                if mask:
                    cmd.append(mask)
                if wl("wordlist"):
                    cmd.append(wl("wordlist"))
        else:
            # Straight (0), Association (9), or any other mode
            if wl("wordlist"):
                cmd.append(wl("wordlist"))
            # Rules are only valid for attack modes 0 (Dictionary) and 9
            # (Association).  Combination (1) does NOT support -r and hashcat
            # will exit with code -1 (unsigned 4294967295) if rules are passed.
            if a_mode in ("0", "9"):
                rules = settings.get("rules", [])
                if rules:
                    for r in rules:
                        cmd += ["-r", require("path", r)]
                elif settings.get("rule"):
                    cmd += ["-r", require("path", settings["rule"])]

        return cmd

    # ------------------------------------------------------------------ #
    # Internal runner                                                      #
    # ------------------------------------------------------------------ #

    def _ensure_callbacks(self) -> None:
        """Guard: crash early if set_callbacks() was not called."""
        if not self._on_output or not self._on_done:
            raise RuntimeError(
                "Callbacks not set! Call set_callbacks() before running the engine."
            )

    def _run_hashcat(
        self,
        cmd: list[str],
        session_name: str | None = None,
        restore_file: "Path | None" = None,
    ) -> int:
        """Stream a hashcat command, track session info, and return the exit code.

        Uses self._on_output for stdout streaming (set via set_callbacks).
        """
        if session_name:
            self._last_session = session_name
        if restore_file:
            self._last_restore_file = restore_file

        cflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if sys.platform == "win32" else 0
        return self.process.stream_process(
            cmd,
            cwd=self._get_hashcat_cwd(),
            on_output=self._on_output,
            on_done=lambda: None,
            creation_flags=cflags,
            store_proc=True,
            # Save & exit presses [c]heckpoint (POSIX). Not for a run with
            # --restore-disable (no session name): hashcat ignores the key there.
            key_input=self._last_restore_file is not None,
        )

    def checkpoint_age(self) -> float | None:
        """Seconds since hashcat last saved a position for this run, or None
        if no position is saved yet (the .restore says words_cur 0)."""
        import time
        rf = self._last_restore_file
        if not rf:
            return None
        info = self.read_restore_file(rf)
        if not info or not info["words_cur"]:
            return None
        try:
            return max(0.0, time.time() - Path(rf).stat().st_mtime)
        except OSError:
            return None

    @staticmethod
    def _hashcat_exit_message(rc: int, stopped: bool = False,
                              checkpointed: bool = False) -> str | None:
        """Return a human-readable summary for a hashcat exit code, or None for rc==0.

        stopped says the user pressed Stop: a killed process exits with a
        negative code on POSIX but with 1 on Windows, which would read as
        "exhausted". checkpointed says the same for Save & exit.
        """
        if stopped:
            return "[*] Hashcat was stopped.\n"
        if checkpointed and rc == 3:
            # The [c]heckpoint key: hashcat saved its position and quit.
            return "[*] Hashcat saved its position and stopped (Save & exit).\n"
        if checkpointed and rc != 0:
            # A signal (Windows, or the key's fallback): hashcat ends, and the
            # position it last wrote (about once a minute) is kept.
            return "[*] Hashcat was interrupted for Save & exit.\n"
        if rc == 1:
            return "\n    ❌  EXHAUSTED — Password not found in wordlist/mask.\n\n"
        if rc == 2:
            # Not Stop or Save & exit (checked above): --hwmon-temp-abort, or a
            # key pressed in a terminal. The line before it says which.
            return "[*] Hashcat aborted: the GPU temperature limit (Settings) or a quit key.\n"
        if rc == 3:
            return "[*] Hashcat stopped at checkpoint.\n"
        if rc == 4:
            return "[*] Hashcat reached its runtime limit.\n"
        if rc == 0:
            return None  # handled by the caller (cracked / finished)
        if rc in (0xC000013A, -1073741510):
            # Windows STATUS_CONTROL_C_EXIT: Save & exit's CTRL_BREAK ends hashcat.
            return "[*] Hashcat was interrupted.\n"
        if rc < 0:
            return "[!] Hashcat could not run (see the message above).\n"
        return f"[*] Hashcat exited with code {rc}.\n"

    # ------------------------------------------------------------------ #
    # Hash lists                                                           #
    # ------------------------------------------------------------------ #

    def prepare_input(self, hash_value: str, m_value: str | None, settings: dict) -> HashList:
        """Load the run's target (pasted text or list file) as a HashList."""
        from core.sanitizer import require
        path = settings.get("hash_file_path")
        if path:
            self._list_original = Path(require("path", path))
            # utf-8-sig: lists saved by Notepad start with a BOM
            text = self._list_original.read_text(encoding="utf-8-sig", errors="replace")
        else:
            self._list_original = None
            text = hash_value
        self.last_hashlist = load_hashlist(text, m_value, settings.get("usernames") or "auto")
        return self.last_hashlist

    def show_input_file(self, settings: dict) -> Path:
        """Write the prepared list for a --show check (its own scratch file:
        the run's target file may belong to a checkpoint)."""
        dest = TEMP_DIR / f"show_{self._session_id(settings)}.txt"
        return write_hashcat_input(self.last_hashlist, getattr(self, "_list_original", None), dest)

    def show_lines(self, hash_file: Path, mode: str, with_username: bool,
                   potfile_path: str | None) -> list[str]:
        """Raw non-empty lines of `hashcat --show` for a list file."""
        from core.sanitizer import require
        cmd = [str(self._get_hashcat_exe()), "-m", require("m_value", mode), "--show"]
        if with_username:
            cmd.append("--username")
        if potfile_path:
            cmd += ["--potfile-path", require("path", potfile_path)]
        cmd.append(str(hash_file))
        try:
            result = self.process.run_quiet(cmd, cwd=self._get_hashcat_cwd(), timeout=120)
        except Exception as e:
            log.warning("hashcat --show failed: %s", e)
            return []
        return self._show_output(result.stdout)

    @staticmethod
    def _show_output(stdout: str) -> list[str]:
        """Result lines of `hashcat --show`: non-empty, without hashcat's
        notices about the hash file ("Hashfile '<path>': ..."). A Windows
        path's drive colon would make those parse as hash:plain lines."""
        return [line for line in stdout.splitlines()
                if line.strip() and not line.startswith("Hashfile '")]

    # Options in Shatter's hashcat argv that take a separate value; the one
    # list core/sessions.py reads a saved argv with too.
    _VALUE_OPTS = frozenset({
        "-m", "-a", "-d", "-w", "-r", "-s", "-l", "-1", "-2", "-3", "-4",
        "--session", "--outfile", "--outfile-format", "--potfile-path",
        "--restore-file-path", "--hwmon-temp-abort", "--limit", "--skip",
        "--custom-charset1", "--custom-charset2", "--custom-charset3",
        "--custom-charset4", "--status-timer", "--increment-min", "--increment-max",
    })

    # What a resumed .restore may pass on to hashcat: the options Shatter
    # writes. A .restore can come from anyone (Browse), and hashcat would
    # honour e.g. --debug-file or an --outfile into the home folder.
    _RESTORE_VALUE_OK = frozenset({
        "-m", "-a", "-d", "-w", "-r", "-s", "-l", "-1", "-2", "-3", "-4",
        "--skip", "--limit", "--custom-charset1", "--custom-charset2",
        "--custom-charset3", "--custom-charset4", "--increment-min", "--increment-max",
        "--hwmon-temp-abort", "--outfile-format", "--outfile", "--potfile-path",
    })
    _RESTORE_FLAG_OK = frozenset({
        "-O", "--optimized-kernel-enable", "--increment", "--potfile-disable",
        "--self-test-disable", "--username",
    })
    _RESTORE_DROP_VALUE = frozenset({"--session", "--restore-file-path", "--status-timer"})
    _RESTORE_DROP_FLAG = frozenset({"--restore", "--restore-position", "--status", "--restore-disable"})
    _CHARSET_OPTS = frozenset({"-1", "-2", "-3", "-4", "--custom-charset1", "--custom-charset2",
                               "--custom-charset3", "--custom-charset4"})

    @classmethod
    def safe_restore_args(cls, argv: list[str], session: str = "restored") -> list[str]:
        """The arguments of a saved argv (program first) to run again, minus
        the session ones Shatter sets itself. Raises ValueError for an option
        Shatter does not write or a value that looks like an option. An
        outfile or potfile outside Shatter's temp folder (a moved install, or
        a file from elsewhere) is written in temp/ instead."""
        out: list[str] = []
        i = 1
        while i < len(argv):
            tok = argv[i]
            i += 1
            if tok.startswith("--") and "=" in tok:
                key, value = tok.split("=", 1)
            elif tok in cls._RESTORE_VALUE_OK or tok in cls._RESTORE_DROP_VALUE:
                if i >= len(argv):
                    raise ValueError(f"{tok} has no value.")
                key, value = tok, argv[i]
                i += 1
            elif tok.startswith("-") and len(tok) > 1:
                if tok in cls._RESTORE_DROP_FLAG:
                    continue
                if tok in cls._RESTORE_FLAG_OK:
                    out.append(tok)
                    continue
                raise ValueError(f"the file asks hashcat for {tok}, which Shatter never writes.")
            else:
                out.append(tok)   # hash list, wordlist or mask
                continue
            if key in cls._RESTORE_DROP_VALUE:
                continue
            if key not in cls._RESTORE_VALUE_OK:
                raise ValueError(f"the file asks hashcat for {key}, which Shatter never writes.")
            if value.startswith("-") and key not in cls._CHARSET_OPTS:
                raise ValueError(f"the value of {key} starts with '-'.")
            if key == "--outfile":
                value = _into(TEMP_DIR, value, f"cracked_{session}.txt")
            elif key == "--potfile-path":
                value = _into(SESSIONS_DIR, value, f"{session}.pot")
            out += [key, value]
        return out

    @staticmethod
    def restore_hash_file(restore_file: Path) -> Path | None:
        """The hash list a saved session cracks: the first positional argument
        of its argv (the ones after it are wordlists or masks)."""
        info = HashcatEngine.read_restore_file(restore_file)
        if info is None:
            return None
        args = iter(info["argv"][1:])
        for arg in args:
            if arg in HashcatEngine._VALUE_OPTS:
                next(args, None)
            elif not arg.startswith("-"):
                return Path(arg)
        return None

    def check_potfile(self, hash_value: str, mode: str, settings: dict) -> str | None:
        """Implements BaseEngine.check_potfile."""
        if settings.get("disable_potfile") or settings.get("hash_file_path"):
            return None
        
        # Its own scratch file: the run's target file may belong to a checkpoint.
        hash_file = TEMP_DIR / f"show_{self._session_id(settings)}.txt"

        try:
            hash_file.write_text(hash_value, encoding="utf-8")
        except OSError:
            return None

        return self._hashcat_show(mode, hash_file, hash_value, settings.get("potfile_path"))

    # ------------------------------------------------------------------ #
    # Public API                                                           #
    # ------------------------------------------------------------------ #

    def run_crack(
        self,
        hash_value: str,
        m_value: str,
        settings: dict,
    ) -> None:
        """Run a hashcat crack.  Callbacks must be set via set_callbacks() first."""
        from core.sanitizer import require
        self._ensure_callbacks()
        self.last_outcome = "failed"

        hash_file_path = settings.get("hash_file_path")
        original = Path(require("path", hash_file_path)) if hash_file_path else None
        try:
            hl = self.prepare_input(hash_value, m_value, settings)
        except OSError as e:
            self._on_output(f"[!] Failed to read the hash list: {e}\n")
            self._on_done()
            return
        # Building the argv picks (or refuses) the session first, so a refused
        # run leaves a saved checkpoint's temp files untouched.
        cmd = self._build_hashcat_cmd(m_value, settings, original)
        if self.last_input != original:
            try:
                write_hashcat_input(hl, None, self.last_input)
            except OSError as e:
                self._on_output(f"[!] Failed to write hash file: {e}\n")
                self._on_done()
                return
        self.last_outfile.unlink(missing_ok=True)
        self._on_output("─" * 60 + "\n")

        session_name = self._last_session
        restore_file = self._last_restore_file
        rc = self._run_hashcat(cmd, session_name, restore_file)
        stopped = self.process.stop_requested

        # Stop discards the checkpoint this run created (the name was free when
        # it started); "Save & exit" leaves stop_requested unset and keeps it.
        if stopped and restore_file is not None:
            restore_file.unlink(missing_ok=True)
            self._last_session = None
            self._last_restore_file = None

        saved = not stopped and self._saved(rc, restore_file)
        if stopped:
            self.last_outcome = "stopped"
        elif saved:
            self.last_outcome = "saved"
        elif rc in (0, 1):
            self.last_outcome = "finished" if rc == 0 else "exhausted"
        self._on_output(f"\n{'─' * 60}\n")
        if msg := self._hashcat_exit_message(rc, stopped, saved):
            self._on_output(msg)
        else:
            self._on_output("[+] Hashcat finished successfully.\n")

        self._on_done()

    def get_devices(self) -> list[tuple[str, str]]:
        import re
        devices = []
        try:
            result = self.process.run_quiet([str(self._get_hashcat_exe()), "-I"], cwd=self._get_hashcat_cwd(), timeout=30)
            current_id = None
            for line in result.stdout.splitlines():
                id_match = re.search(r'Backend Device ID #(\d+)', line)
                if id_match:
                    current_id = str(int(id_match.group(1)))
                    continue

                if current_id and "Name" in line:
                    name_match = re.search(r'Name\.*:\s*(.+)', line)
                    if name_match:
                        name = name_match.group(1).strip()
                        devices.append((current_id, name))
                        current_id = None
        except Exception as e:
            log.warning("Failed to get devices: %s", e)

        if not devices:
            devices.append(("1", "Default (No devices found)"))
        return devices

    # Speed test modes: MD5, SHA1, NTLM, SHA2-256. A bare `-b` benchmarks
    # hashcat's whole default set (65 modes in 8.x, over 8 minutes on a GPU).
    BENCHMARK_MODES = ("0", "100", "1000", "1400")

    def run_benchmark(self, device_id: str) -> None:
        """Run a quick hashcat speed test.  Callbacks must be set via set_callbacks() first."""
        from core.sanitizer import require
        self._ensure_callbacks()

        self.last_benchmark_ok = False
        self._on_output(f"[*] Benchmarking Device ID: {device_id}\n")
        self._on_output("─" * 60 + "\n")

        rc = 0
        for mode in self.BENCHMARK_MODES:
            if self.process.stop_requested:
                break
            cmd = [str(self._get_hashcat_exe()), "-b", "-m", mode, "-d", require("device", device_id)]
            rc = self._run_hashcat(cmd)
            if rc != 0:
                break

        self._on_output(f"\n{'─' * 60}\n")
        if self.process.stop_requested:
            self._on_output("[*] Benchmark stopped.\n")
        elif rc == 0:
            self.last_benchmark_ok = True
            self._on_output("[+] Benchmark finished successfully.\n")
        else:
            self._on_output(f"[*] Benchmark exited with code {rc}.\n")
        self._on_done()

    def measure_speed(self, mode: str, device_id: str, pure: bool = False) -> float | None:
        """Benchmark one hash mode on one device; H/s, or None if hashcat gave none.

        pure measures pure kernels (-B, hashcat 8+), the ones a run without
        -O uses; otherwise optimized kernels (-b turns -O on by itself). The
        result is also kept in last_speed. Callbacks must be set first: lines
        other than the machine-readable result go to the output. The caller
        ends the run (on_done is not called here).
        """
        from core.estimate import parse_benchmark_lines
        from core.sanitizer import require
        self._ensure_callbacks()
        cmd = [str(self._get_hashcat_exe()), "-B" if pure else "-b", "-m", require("m_value", mode),
               "-d", require("device", device_id), "--machine-readable"]
        lines: list[str] = []
        show = self._on_output

        def capture(line: str) -> None:
            if parse_benchmark_lines([line]) is not None:
                lines.append(line)
            elif line.strip() and not line.startswith("#"):
                show(line)
        self.last_speed = None
        self._on_output = capture
        try:
            self._run_hashcat(cmd)
        finally:
            self._on_output = show
        self.last_speed = parse_benchmark_lines(lines)
        return self.last_speed

    def run_restore(
        self,
        session_name: str,
        restore_file_path: str,
    ) -> None:
        """Restore a hashcat session.  Callbacks must be set via set_callbacks() first."""
        self._ensure_callbacks()

        from core.sanitizer import validate_cli_arg, require
        valid, err = validate_cli_arg("session_name", session_name)
        if not valid:
            self._on_output(f"[!] Invalid session_name: {err}\n")
            self._on_done()
            return

        info = self.read_restore_file(Path(restore_file_path))
        if info is None:
            self._on_output(f"[!] Not a hashcat restore file: {restore_file_path}\n")
            self._on_done()
            return

        # hashcat 8's --restore only prints how to resume, then exits. Re-run
        # the saved argv instead and take just the position from the file.
        try:
            kept = self.safe_restore_args(info["argv"], session_name)
        except ValueError as e:
            self._on_output(f"[!] Not resumed: {e}\n")
            self._on_done()
            return
        cmd = [str(self._get_hashcat_exe()), *kept]
        cmd += [
            "--session", session_name,
            "--restore-position",
            "--restore-file-path", require("path", restore_file_path),
            "--status", "--status-timer=2",
        ]

        self._on_output(f"[*] Restoring session: {session_name}\n")
        self._on_output(f"[*] Restore file: {restore_file_path}\n")
        self._on_output("─" * 60 + "\n")

        self.last_outcome = "failed"
        rc = self._run_hashcat(cmd, session_name, Path(restore_file_path))
        saved = not self.process.stop_requested and self._saved(rc, Path(restore_file_path))
        if self.process.stop_requested:
            self.last_outcome = "stopped"
        elif saved:
            self.last_outcome = "saved"
        elif rc in (0, 1):
            self.last_outcome = "finished" if rc == 0 else "exhausted"

        self._on_output(f"\n{'─' * 60}\n")
        if rc == 0 and not saved:
            self._on_output("[+] Restored session finished successfully.\n")
        elif msg := self._hashcat_exit_message(rc, self.process.stop_requested, saved):
            self._on_output(msg)

        self._on_done()
