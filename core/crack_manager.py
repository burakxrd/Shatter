import logging
import re
from datetime import datetime
from collections.abc import Callable
from pathlib import Path
from typing import Any

import core.hc_engine as hc_module
from core.attack_queue import (STEP_KEYS, QueueFile, default_session_name,
                               queue_file_path, step_label, step_problem)
from core.hc_engine import HashcatEngine
from core.hashlist import JOHN_LABEL, HashList, load_hashlist
from core.jtr_engine import JtrEngine
from core.john_formats import john_format_for
from core.jtr_event_parser import parse_jtr_line
from core.results import ResultCollector, ResultRow

log = logging.getLogger(__name__)

_RECOVERED = re.compile(r"^Recovered\.*:\s*(\d+)/")


# A live John crack line: the plain, padding spaces, then "(label)".
_JOHN_CRACK = re.compile(r"^(.*?) +\(([^)]{1,64})\)$")


def _john_show_pairs(lines: list[str], hl: HashList | None = None) -> list[tuple[str, str]]:
    """(label, plain) from `john --show` lines.

    John prints ``label:plain`` followed by the fields that came after the
    hash on the input line. '#<n>' and '?' labels and two-field user:hash
    lines have none, so the whole rest is the plain (it may contain ':').
    For pwdump and shadow the known number of trailing fields is cut from
    the end. A login the list does not know falls back to the first field.
    """
    pairs = []
    for line in lines:
        label, rest = line.split(":", 1)
        if label != "?" and not JOHN_LABEL.match(label):
            entries = hl.by_account(label) if hl is not None else []
            if entries:
                if entries[0].trailing:
                    rest = rest.rsplit(":", entries[0].trailing)[0]
            else:
                rest = rest.split(":", 1)[0]
        pairs.append((label, rest))
    return pairs


class CrackManager:
    """Orchestrates between Hashcat and John the Ripper engines."""

    def __init__(self) -> None:
        self.hc_engine = HashcatEngine()
        self.jtr_engine = JtrEngine()
        self.active_engine_name = "hashcat"
        self._active_engine = self.hc_engine
        self._starting = False
        # Results of the current (or last) run
        self._collector: ResultCollector | None = None
        self._on_results: Callable[[list[ResultRow], tuple[int, int]], None] | None = None
        self._outfile_override: Path | None = None
        # Attack queue: running, and Save & exit asked for between steps.
        self._queue_active = False
        self._queue_checkpoint = False
        self._tail_path: Path | None = None
        self._tail_pos = 0

    # ── results ──

    @property
    def last_results(self) -> list[ResultRow]:
        return self._collector.rows if self._collector else []

    @property
    def results_have_accounts(self) -> bool:
        return bool(self._collector and self._collector.has_accounts)

    def _start_results(self, hl, on_results, outfile: Path | None = None) -> None:
        self._collector = ResultCollector(hl)
        self._on_results = on_results
        self._outfile_override = outfile
        self._tail_path = None
        self._tail_pos = 0

    def _emit_rows(self, rows: list[ResultRow]) -> None:
        if rows and self._on_results and self._collector:
            try:
                self._on_results(rows, self._collector.summary())
            except Exception as e:
                log.error("on_results callback raised: %s", e)

    def tail_outfile(self) -> None:
        """Feed new complete lines of the hashcat outfile to the collector.

        A line hashcat is still writing (no newline yet) waits for the next call.
        """
        path = self._outfile_override or self.hc_engine.last_outfile
        if self._collector is None or path is None:
            return
        if path != self._tail_path:
            self._tail_path, self._tail_pos = path, 0
        try:
            with open(path, "rb") as f:
                f.seek(self._tail_pos)
                data = f.read()
        except OSError:
            return  # not written yet, or briefly locked; next tick retries
        end = data.rfind(b"\n")
        if end < 0:
            return
        self._tail_pos += end + 1
        lines = data[:end].decode("utf-8", errors="replace").split("\n")
        self._emit_rows(self._collector.add_outfile_lines(lines))

    def _potfile_check(self, engine, mode: str | None, settings: dict,
                       post_run: bool = False) -> None:
        """Rows for list entries the potfile already has (skipped when disabled).

        After a John run it also runs with the potfile disabled (John then
        reads this run's scratch pot): `john --show` is the exact source of
        each password, the live lines lose ':' prefixes and edge spaces.
        """
        if self._collector is None:
            return
        john_post = post_run and engine is self.jtr_engine
        if settings.get("disable_potfile") and not john_post:
            return
        try:
            if engine is self.hc_engine:
                hl = self.hc_engine.last_hashlist
                with_user = hl.kind in ("user", "shadow", "pwdump")
                lines = self.hc_engine.show_lines(
                    self.hc_engine.show_input_file(settings), mode or "",
                    with_user, settings.get("potfile_path"))
                rows = self._collector.add_show_lines(lines, with_user)
            else:
                lines = self.jtr_engine.show_lines(
                    self.jtr_engine.write_input(settings), mode, settings)
                source = "run" if settings.get("disable_potfile") else "potfile"
                rows = []
                for label, plain in _john_show_pairs(lines, self.jtr_engine.last_hashlist):
                    rows += self._collector.add_john(label, plain, source, authoritative=john_post)
        except Exception as e:
            log.warning("Potfile check failed: %s", e)
            return
        self._emit_rows(rows)

    def _wrap_output(self, on_output: Callable[[str], None], engine_choice: str):
        """Watch the engine's lines for results, then pass them on."""
        def _out(line: str) -> None:
            try:
                if engine_choice == "jtr":
                    # The event parser decides what is a crack line (it knows
                    # John's status lines); the plain is read here without
                    # its strip, so ':' and leading spaces survive.
                    ev = parse_jtr_line(line)
                    m = _JOHN_CRACK.match(line.rstrip("\r\n"))
                    if ev and ev.get("type") == "hash_cracked" and m and self._collector:
                        self._emit_rows(self._collector.add_john(m.group(2), m.group(1), "run"))
                elif m := _RECOVERED.match(line.strip()):
                    if self._collector:
                        self._collector.set_recovered(int(m.group(1)))
                    self.tail_outfile()
            except Exception as e:
                log.warning("Result tracking failed: %s", e)
            on_output(line)
        return _out

    ENGINES = ("hashcat", "jtr")

    def _hashcat_available(self) -> bool:
        exe = self.hc_engine.hashcat_exe
        return bool(exe) and Path(exe).is_file()

    def _jtr_available(self) -> bool:
        return self.jtr_engine.available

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
                    self.hc_engine.hashcat_exe = None   # never keep an earlier folder's binary
                    log.error("Hashcat executable not found in %s", hc_dir)

        self.jtr_engine.jtr_dir = jtr_dir
        self.jtr_engine.jtr_exe = None   # never keep an earlier folder's binary
        if jtr_dir:
            exe_name = "john.exe" if sys.platform == "win32" else "john"
            run_dir = jtr_dir / "run"
            exe_path = run_dir / exe_name if run_dir.is_dir() else jtr_dir / exe_name
            if exe_path.is_file():
                self.jtr_engine.jtr_exe = exe_path
            elif self.jtr_engine.available:
                # Distro packages: *2john tools in jtr_dir, john on PATH.
                log.info("John from PATH; tools folder %s", jtr_dir)
            else:
                log.error("John executable not found in %s or on PATH", jtr_dir)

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

    def run_speed_probe(self, mode: str, device_id: str, pure: bool,
                        on_output: Callable[[str], None],
                        on_done: Callable[[float | None, str], None]) -> None:
        """Benchmark one hash mode for time estimates.

        on_done gets (H/s or None, kernel type). A pure-kernel probe that
        finds nothing is retried with optimized kernels: hashcat 7 has no -B.
        """
        self._activate_engine("hashcat")
        eng = self.hc_engine
        eng.forget_session()
        eng.set_callbacks(on_output, lambda: None)
        kernel = "pure" if pure else "optimized"
        hps = None
        try:
            hps = eng.measure_speed(mode, device_id, pure=pure)
            if hps is None and pure and not eng.process.stop_requested:
                on_output("[*] No pure-kernel speed from this hashcat; "
                          "measuring with optimized kernels.\n")
                kernel = "optimized"
                hps = eng.measure_speed(mode, device_id)
        except Exception as e:
            on_output(f"[!] {e}\n")
            hps = None
        finally:
            self._on_engine_done(lambda: on_done(hps, kernel))

    def run_restore(self, session_name: str, restore_file_path: str,
                    on_output: Callable[[str], None], on_done: Callable[[], None],
                    on_results: Callable[[list[ResultRow], tuple[int, int]], None] | None = None) -> None:
        # Currently only supporting hashcat restore
        self._reset_outcome()
        self._starting = True
        self._activate_engine("hashcat")
        self.hc_engine.forget_session()
        restore = Path(restore_file_path)
        outfile = self.hc_engine.restore_outfile(restore)
        info = self.hc_engine.read_restore_file(restore) or {"argv": []}
        argv = info["argv"]
        mode = argv[argv.index("-m") + 1] if "-m" in argv[:-1] else None
        list_file = self.hc_engine.restore_hash_file(restore)
        try:
            text = list_file.read_text(encoding="utf-8", errors="replace") if list_file else ""
        except OSError:
            text = ""  # list gone: rows show hashes without accounts
        hl = load_hashlist(text, mode, "yes" if "--username" in argv else "auto")
        self._start_results(hl, on_results, outfile)
        if outfile is not None:
            # Rows found before the checkpoint are already in the outfile.
            self.tail_outfile()

        def done():
            # A restored run writes to the original run's outfile.
            self.tail_outfile()
            self._on_engine_done(on_done)

        self.hc_engine.set_callbacks(self._wrap_output(on_output, "hashcat"), done)
        self.hc_engine.run_restore(session_name, restore_file_path)

    def stop(self) -> None:
        """Stop the active engine, and the other one too if it still runs
        (a John step can follow a hashcat step, and a stale one would be
        left behind)."""
        self._active_engine.stop()
        for engine in (self.hc_engine, self.jtr_engine):
            if engine is not self._active_engine and engine.is_running:
                engine.stop()

    def pause(self) -> bool:
        return self._active_engine.pause()

    def resume(self) -> bool:
        return self._active_engine.resume()

    def checkpoint(self) -> bool:
        """Ask the running engine to save and stop. True when the request was
        made: a process received it, or a queue will save before its next step."""
        queued = False
        if getattr(self, "_queue_active", False):
            # Between two steps no hashcat runs to receive the signal: the
            # queue loop saves before starting the next step.
            self._queue_checkpoint = True
            queued = True
        return bool(self._active_engine.checkpoint()) or queued

    def mark_starting(self) -> None:
        """Sets the 'starting' flag to prevent race conditions."""
        self._starting = True
        self.hc_engine.process.arm()
        self.jtr_engine.process.arm()

    def clear_starting(self) -> None:
        """Clears the 'starting' flag after a run failed before the engine finished."""
        self._starting = False

    def checkpoint_age(self) -> float | str | None:
        """Seconds since the running hashcat last saved its position; None if
        not yet (or John is running); "off" for a run without a session name,
        which hashcat runs with --restore-disable."""
        if self._active_engine is not self.hc_engine:
            return None
        if self.hc_engine.last_restore_file is None:
            return "off"
        return self.hc_engine.checkpoint_age()

    @property
    def benchmark_ok(self) -> bool:
        """True when the last speed test ran every mode and was not stopped."""
        return self.hc_engine.last_benchmark_ok

    @property
    def starting(self) -> bool:
        """True between mark_starting() and the engine's start (or failure)."""
        return self._starting

    @property
    def checkpoint_by_signal(self) -> bool:
        """True when Save & exit on the running hashcat can only send the
        signal: hashcat then keeps only a position it has already written."""
        return (self._active_engine is self.hc_engine
                and not self.hc_engine.process.checkpoint_by_key)

    @property
    def queue_active(self) -> bool:
        """True while an attack queue runs (it saves its step on Save & exit)."""
        return bool(getattr(self, "_queue_active", False))

    @property
    def active_process_alive(self) -> bool:
        """True while the active engine's process exists and has not exited."""
        return self._active_engine.is_running

    @property
    def is_running(self) -> bool:
        """Check if any engine is currently running."""
        return self.hc_engine.is_running or self.jtr_engine.is_running or self._starting

    @property
    def last_session_info(self) -> tuple[str | None, str | None]:
        """Returns (session_name, restore_file_path) from the last crack command."""
        rf = self.hc_engine.last_restore_file
        return (self.hc_engine.last_session, str(rf) if rf else None)

    def _reset_outcome(self) -> None:
        """A new run starts as "failed" until an engine says otherwise, so an
        early error never reports the previous run's ending."""
        self.hc_engine.last_outcome = "failed"
        self.jtr_engine.last_outcome = "failed"
        self._outcome_override = None

    @property
    def last_outcome(self) -> str:
        """How the last run ended: "finished", "exhausted", "stopped",
        "saved" or "failed" (a queue: its last step, or "finished" when the
        potfile already had everything)."""
        if getattr(self, "_outcome_override", None):
            return self._outcome_override
        return getattr(self._active_engine, "last_outcome", "failed")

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
        on_results: Callable[[list[ResultRow], tuple[int, int]], None] | None = None,
    ) -> None:
        self._reset_outcome()
        engine_choice = settings.get("engine", "hashcat")
        self._activate_engine(engine_choice)
        engine = self._active_engine
        self.hc_engine.forget_session()
        self.hc_engine.last_outfile = None

        if engine_choice == "jtr":
            mode, note = john_format_for(settings, m_value)
            if note:
                on_output(f"[*] {note}\n")
        else:
            mode = m_value

        # 1. The list and its collector; callbacks watch the output for rows.
        try:
            hl = engine.prepare_input(hash_value, mode, settings)
        except (OSError, ValueError) as e:
            on_output(f"[!] Could not read the hash list: {e}\n")
            self._starting = False
            on_done()
            return
        self._start_results(hl, on_results)
        engine.set_callbacks(
            self._wrap_output(on_output, engine_choice),
            lambda: self._on_engine_done(on_done, engine, mode, settings),
        )

        # 2. Pre-run potfile check: skip the run when every entry is cracked.
        self._potfile_check(engine, mode, settings)
        if self._collector.all_cracked:
            total = self._collector.total
            on_output("─" * 60 + "\n")
            if total == 1:
                on_output("[+] Already cracked (from the potfile).\n")
            else:
                on_output(f"[+] All {total} already cracked (from the potfile).\n")
            on_output("─" * 60 + "\n")
            on_output("[*] To crack again, turn on \"Don't use the potfile\" in Settings.\n")
            self._outcome_override = "finished"   # no engine ran, nothing failed
            self._starting = False
            on_done()
            return

        # 3. Start engine
        if engine_choice == "jtr":
            self.jtr_engine.run_crack(hash_value, mode, settings)
        else:
            self.hc_engine.run_crack(hash_value, m_value, settings)

    # ------------------------------------------------------------------ #
    # Attack queue                                                         #
    # ------------------------------------------------------------------ #

    QUEUE_NEEDS_HASHCAT = ("[!] The attack queue needs hashcat. John runs its own order "
                           "(single, wordlist, incremental) in one run.\n")

    def run_queue(
        self,
        hash_value: str,
        m_value: str,
        settings: dict,
        steps: list[dict],
        on_output: Callable[[str], None],
        on_done: Callable[[], None],
        on_results: Callable[[list[ResultRow], tuple[int, int]], None] | None = None,
        on_step: Callable[[int, str, int], None] | None = None,
    ) -> None:
        """Run the steps one after another on the same target, with hashcat.

        Blocking: called on the API's worker thread, like run_crack.
        """
        self._reset_outcome()
        try:
            queue = self._new_queue(hash_value, m_value, settings, steps, on_output)
        except ValueError as e:
            on_output(f"[!] {e}\n")
            self._starting = False
            on_done()
            return
        if queue is None:
            self._starting = False
            on_done()
            return
        self._activate_engine("hashcat")
        self.hc_engine.forget_session()
        try:
            hl = self.hc_engine.prepare_input(hash_value, m_value, queue.settings)
        except (OSError, ValueError) as e:
            on_output(f"[!] Could not read the hash list: {e}\n")
            self._starting = False
            on_done()
            return
        self._start_results(hl, on_results)
        self._queue_loop(queue, 0, on_output, on_done, on_step, pre_check=True)

    def queue_for(self, path: str) -> QueueFile | None:
        """The saved queue a Restore file belongs to: a .queue.json itself, or
        a .restore with <session>.queue.json next to it. None for a plain
        restore; ValueError for a damaged queue file."""
        p = Path(path)
        if p.name.endswith(".queue.json"):
            return QueueFile.load(p)
        if p.suffix == ".restore":
            q = p.with_name(p.stem + ".queue.json")
            if q.is_file():
                return QueueFile.load(q)
        return None

    def run_queue_restore(
        self,
        path: str,
        on_output: Callable[[str], None],
        on_done: Callable[[], None],
        on_results: Callable[[list[ResultRow], tuple[int, int]], None] | None = None,
        on_step: Callable[[int, str, int], None] | None = None,
    ) -> None:
        """Continue a queue saved by Save & exit: the running step resumes from
        hashcat's .restore when there is one, then the remaining steps run."""
        self._reset_outcome()
        try:
            queue = self.queue_for(path)
        except ValueError as e:
            queue, err = None, str(e)
        else:
            err = f"No saved queue for {path}"
        if queue is not None:
            # Restore works on the files the user picked: a renamed or moved
            # queue would otherwise resume and delete another session's files.
            p = Path(path)
            picked = p.name[:-len(".queue.json")] if p.name.endswith(".queue.json") else p.stem
            if p.parent.resolve() != hc_module.SESSIONS_DIR.resolve():
                queue, err = None, ("Restore a queue from the sessions folder "
                                    f"({hc_module.SESSIONS_DIR}), where Save & exit wrote it.")
            elif picked != queue.session:
                queue, err = None, (f'This queue was saved as "{queue.session}". Rename its files '
                                    f'back to {queue.session}.* to restore it.')
        if queue is None:
            on_output(f"[!] {err}\n")
            self._starting = False
            on_done()
            return
        self._activate_engine("hashcat")
        self.hc_engine.forget_session()
        try:
            hl = self.hc_engine.prepare_input(queue.hash_value, queue.m_value, queue.settings)
        except (OSError, ValueError) as e:
            on_output(f"[!] Could not read the hash list: {e}\n")
            self._starting = False
            on_done()
            return
        self._start_results(hl, on_results)
        self._emit_rows(self._collector.restore_rows(queue.rows))

        i = queue.current
        restore = hc_module.SESSIONS_DIR / f"{queue.session}.restore"
        first_run = None
        if restore.is_file():
            def first_run():
                self._outfile_override = self.hc_engine.restore_outfile(restore)
                self.hc_engine.run_restore(queue.session, str(restore))
        else:
            on_output(f"[*] Step {i + 1} had not saved a position yet: "
                      "it starts from the beginning.\n")
        self._queue_loop(queue, i, on_output, on_done, on_step, first_run=first_run,
                         restored=True)

    def _save_queue(self, queue: QueueFile, on_output, where: str) -> bool:
        """Write the queue file. True also when writing failed: the step's
        .restore and the queue potfile are kept so nothing more is lost."""
        try:
            queue.save(queue_file_path(queue.session))
        except OSError as e:
            on_output(f"[!] Could not save the queue: {e}. Hashcat's checkpoint "
                      f"{queue.session}.restore is kept.\n")
            return True
        on_output(f"[*] Queue saved: {where}. Restore it with {queue.session}.queue.json.\n")
        return True

    def _keep_restored_queue(self, queue: QueueFile, i: int, on_output,
                             outcome: str) -> bool:
        """A restored queue's step failed or was stopped: save the queue at
        that step and keep its .restore and potfile. The saved queue existed
        before this run, so only Delete in Saved sessions removes it."""
        queue.current = i
        try:
            queue.save(queue_file_path(queue.session))
        except OSError as e:
            on_output(f"[!] Could not update the queue: {e}. Its files are kept.\n")
            return True
        hint = ("fix the cause, then restore it again" if outcome == "failed"
                else "restore it to go on, or delete it in Saved sessions")
        on_output(f"[*] Queue kept at step {i + 1}: {hint} "
                  f"({queue.session}.queue.json).\n")
        return True

    def _new_queue(self, hash_value: str, m_value: str, settings: dict,
                   steps: list[dict], on_output: Callable[[str], None]) -> QueueFile | None:
        """The queue record for a new run, or None (refused, message printed)."""
        from core.sanitizer import require
        if settings.get("engine") == "jtr":
            on_output(self.QUEUE_NEEDS_HASHCAT)
            return None
        if not steps:
            on_output("[!] The queue is empty.\n")
            return None
        for i, step in enumerate(steps, 1):
            if problem := step_problem(step):
                on_output(f"[!] Step {i} {problem}.\n")
                return None
        session = settings.get("session_name") or default_session_name(datetime.now())
        if session == HashcatEngine.DEFAULT_SESSION:
            session = default_session_name(datetime.now())
        require("session_name", session)
        if (hc_module.SESSIONS_DIR / f"{session}.restore").exists():
            on_output(f'[!] Session "{session}" already has a saved checkpoint. '
                      "Restore it or choose another session name.\n")
            return None
        if queue_file_path(session).exists():
            on_output(f'[!] "{session}" already has a saved queue. Restore it, '
                      "or choose another session name.\n")
            return None
        run_settings = {k: v for k, v in settings.items() if k not in STEP_KEYS}
        run_settings["session_name"] = session
        potfile = None
        if run_settings.pop("disable_potfile", False):
            # Later steps must skip what earlier steps cracked, without
            # touching the user's potfile: the queue keeps a potfile of its own.
            potfile = str(hc_module.SESSIONS_DIR / f"{session}.pot")
            run_settings["potfile_path"] = potfile
        return QueueFile(session=session, steps=[dict(s) for s in steps],
                         states=["waiting"] * len(steps), cracked=[0] * len(steps),
                         current=0, hash_value=hash_value, m_value=m_value,
                         settings=run_settings, rows=[], potfile=potfile)

    def _queue_loop(self, queue: QueueFile, start: int, on_output, on_done, on_step,
                    pre_check: bool = False, first_run: Callable[[], None] | None = None,
                    restored: bool = False) -> None:
        """Run queue.steps from start; the collector is already set up.

        first_run, when given, runs the first step instead of a fresh
        run_crack (Restore resumes it from hashcat's .restore). restored marks
        a queue brought back by Restore: a failed or stopped step then keeps
        its files, so the user can restore it again.
        """
        eng = self.hc_engine
        saved = False
        self._queue_active = True
        self._queue_checkpoint = False

        def step_state(i: int, state: str) -> None:
            queue.states[i] = state
            if on_step:
                try:
                    on_step(i, state, queue.cracked[i])
                except Exception as e:
                    log.error("on_step callback raised: %s", e)

        def skip_rest(i: int) -> None:
            for j in range(i, len(queue.steps)):
                step_state(j, "skipped")

        try:
            eng.set_callbacks(self._wrap_output(on_output, "hashcat"), lambda: None)
            if pre_check:
                self._potfile_check(eng, queue.m_value, queue.settings)
                if self._collector.all_cracked:
                    on_output("[+] Everything is already cracked (from the potfile).\n")
                    self._outcome_override = "finished"
                    skip_rest(start)
                    return
            for i in range(start, len(queue.steps)):
                if self._queue_checkpoint:
                    # Save & exit came between two steps: this step starts
                    # from the beginning on Restore.
                    queue.current = i
                    saved = self._save_queue(queue, on_output,
                                             f"before step {i + 1} of {len(queue.steps)}")
                    return
                queue.current = i
                self._collector.step = i + 1
                step_state(i, "running")
                on_output("─" * 60 + "\n")
                on_output(f"[*] Queue step {i + 1} of {len(queue.steps)}: "
                          f"{step_label(queue.steps[i])}\n")
                restore = hc_module.SESSIONS_DIR / f"{queue.session}.restore"
                settings = {**queue.settings, **queue.steps[i], "outfile_suffix": f"_s{i + 1}"}
                try:
                    if first_run is not None and i == start:
                        first_run()
                    else:
                        # A finished step's .restore is this queue's own; hashcat
                        # would refuse the next step's run for it.
                        if i > start:
                            restore.unlink(missing_ok=True)
                        eng.run_crack(queue.hash_value, queue.m_value, settings)
                    outcome = eng.last_outcome
                except Exception as e:
                    on_output(f"[!] {e}\n")
                    outcome = "failed"
                self.tail_outfile()
                self._outfile_override = None   # a resumed step's outfile came from its argv
                self._potfile_check(eng, queue.m_value, settings, post_run=True)
                queue.rows = [r.to_dict() for r in self._collector.rows]
                queue.cracked[i] = sum(1 for r in self._collector.rows if r.step == i + 1)
                if outcome == "saved":
                    saved = self._save_queue(queue, on_output,
                                             f"step {i + 1} of {len(queue.steps)}")
                    return
                if outcome in ("stopped", "failed"):
                    step_state(i, outcome if outcome == "failed" else "waiting")
                    if outcome == "failed":
                        on_output(f"[!] Step {i + 1} failed: the queue stops here.\n")
                    if restored:
                        saved = self._keep_restored_queue(queue, i, on_output, outcome)
                    return
                step_state(i, "done")
                if self._collector.all_cracked:
                    on_output("[+] Everything is cracked: the queue ends here.\n")
                    skip_rest(i + 1)
                    return
        finally:
            self._queue_active = False
            self._queue_checkpoint = False
            if not saved:
                queue_file_path(queue.session).unlink(missing_ok=True)
                if queue.potfile:
                    Path(queue.potfile).unlink(missing_ok=True)
                (hc_module.SESSIONS_DIR / f"{queue.session}.restore").unlink(missing_ok=True)
            self._collector.step = None
            self._starting = False
            try:
                on_done()
            except Exception as e:
                log.error("on_done callback raised: %s", e)

    def _on_engine_done(
        self,
        user_callback: Callable[[], None],
        engine=None,
        mode: str | None = None,
        settings: dict | None = None,
    ) -> None:
        """Clean up state when the engine finishes, after the final result rows.

        The app stays "running" until the rows are in, so a new Start cannot
        race this run's --show check.
        """
        try:
            if engine is not None and settings is not None:
                if engine is self.hc_engine:
                    self.tail_outfile()
                self._potfile_check(engine, mode, settings, post_run=True)
        finally:
            self._starting = False
        user_callback()
