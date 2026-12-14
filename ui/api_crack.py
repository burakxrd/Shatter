import logging
import os
from pathlib import Path
import threading

log = logging.getLogger(__name__)

from ui.envelope import _ok, _err


class CrackMixin:
    """Cracking operations mixin."""

    # ------------------------------------------------------------------ #
    # Shared helpers                                                       #
    # ------------------------------------------------------------------ #

    def _make_output_callback(self, engine_name: str):
        """Return the line-by-line output callback used by both crack and restore.

        engine_name is the engine this run will use ("hashcat" or "jtr"). It is
        passed in because the manager only switches engines inside the worker.
        """
        # Select the parser ONCE
        if engine_name == "jtr":
            from core.jtr_event_parser import parse_jtr_line
            parser_func = parse_jtr_line
        else:
            from core.hc_event_parser import parse_hc_line
            parser_func = parse_hc_line

        # 3. Fast inner loop
        def _out(line):
            ev = parser_func(line)
            if ev:
                if ev["type"] == "progress" and engine_name != "jtr":
                    # How much Save & exit would keep: hashcat's last save.
                    ev["data"]["saved_ago"] = self._crack_manager.checkpoint_age()
                self._emit_event(ev)
                
        return _out

    def _make_results_callback(self):
        """Return the callback that turns new result rows into one event."""
        def _results(rows, summary):
            cracked, total = summary
            self._emit_event({"type": "result_rows", "data": {
                "rows": [row.to_dict() for row in rows],
                "cracked": cracked,
                "total": total,
                "accounts": bool(self._crack_manager.results_have_accounts),
            }})
        return _results

    def results_text(self) -> dict:
        """The last run's results as account:password (or hash:password) lines."""
        from core.results import export_text
        return _ok({"text": export_text(self._crack_manager.last_results)})

    def export_results(self, fmt: str) -> dict:
        """Save the last run's results as text or CSV through a save dialog."""
        import webview
        from core.results import export_csv, export_text
        if fmt not in ("text", "csv"):
            return _err(f"Unknown export format: {fmt}")
        rows = self._crack_manager.last_results
        if not rows:
            return _err("There are no results to export.")
        if not getattr(self, "_window", None):
            return _err("No window")
        name = "shatter-results.csv" if fmt == "csv" else "shatter-results.txt"
        chosen = self._window.create_file_dialog(webview.SAVE_DIALOG, save_filename=name)
        if not chosen:
            return _ok({"cancelled": True})
        path = chosen if isinstance(chosen, str) else chosen[0]
        try:
            if fmt == "csv":
                # BOM so spreadsheet apps read non-ASCII passwords as UTF-8.
                Path(path).write_text(export_csv(rows), encoding="utf-8-sig", newline="")
            else:
                Path(path).write_text(export_text(rows), encoding="utf-8", newline="")
        except OSError as e:
            return _err(f"Could not save the results: {e}")
        return _ok({"path": path})

    def _make_done_callback(self):
        """Return the on-done callback used by both crack and restore.

        After the engine exits it checks whether a restore file was actually
        written to disk (= checkpoint was honoured) and emits the appropriate
        events before signalling 'Stopped'.
        """
        def _done():
            session_name, restore_path = self._crack_manager.last_session_info
            if restore_path and os.path.isfile(restore_path):
                from core.hc_engine import HashcatEngine
                info = HashcatEngine.read_restore_file(restore_path)
                if info is not None and info["words_cur"] == 0:
                    # hashcat writes its position about once a minute; on
                    # Windows Save & exit ends it before it can write again.
                    self._emit_event({"type": "warning", "data": {
                        "message": f"Session \"{session_name}\" kept, but hashcat had not "
                                   f"saved any progress yet: Restore will start from the "
                                   f"beginning. ({restore_path})"
                    }})
                else:
                    pos = f" at position {info['words_cur']}" if info else ""
                    self._emit_event({"type": "success", "data": {
                        "message": f"Session saved{pos}: \"{session_name}\"  \u2192  {restore_path}"
                    }})
            # How it ended, so the page can tell "nothing found" from a Stop.
            self._emit_event({"type": "status", "data": {
                "status": "Stopped", "outcome": self._crack_manager.last_outcome}})
        return _done

    def _spawn_worker(self, target, args: tuple, on_done) -> None:
        """Run an engine call in a daemon thread.

        If the call raises (engine not configured, invalid settings, ...), the
        error is reported, the manager's 'starting' flag is cleared and on_done
        runs, so the app never stays stuck in a "running" state.
        """
        def _run():
            try:
                target(*args)
            except Exception as e:
                log.exception("Engine worker failed")
                self._emit_event({"type": "error", "data": {"message": f"Engine failed to start: {e}"}})
                self._crack_manager.clear_starting()
                on_done()

        threading.Thread(target=_run, daemon=True).start()

    def _engine_running_error(self):
        """Return a standardised 'already running' error response."""
        m = self._crack_manager
        log.info("Start refused: hc=%s jtr=%s starting=%s",
                 m.hc_engine.is_running, m.jtr_engine.is_running, m.starting)
        msg = "Another run is still running. Stop it first."
        if hasattr(self, "_error_response"):
            return self._error_response(msg)
        return _err(msg)

    # ------------------------------------------------------------------ #
    # Public API                                                           #
    # ------------------------------------------------------------------ #

    def get_devices(self) -> dict:
        try:
            if not hasattr(self, "_crack_manager"):
                return _ok([])
            devs = self._crack_manager.get_devices()
            return _ok([{"id": d[0], "name": d[1]} for d in devs])
        except Exception as e:
            log.warning("get_devices failed: %s", e)
            return _ok([])

    def run_benchmark(self, device_id: str) -> dict:
        if self._crack_manager.is_running:
            return self._engine_running_error()

        from core.hc_event_parser import parse_hc_line
        from core.estimate import parse_speed_text, store_speed

        # Track the current hash mode so we can pair it with its speed line.
        _current_mode: dict = {}  # {"mode": "0", "name": "MD5"}

        def _out(line):
            nonlocal _current_mode
            ev = parse_hc_line(line)
            if ev is None:
                return  # noise — filtered out

            t = ev["type"]

            if t == "hash_mode":
                # Remember current hash mode; don't emit yet — wait for speed
                _current_mode = ev["data"]
                return

            if t == "speed":
                # Pair with current hash mode and emit a combined result
                mode_name = _current_mode.get("name", "Unknown")
                mode_code = _current_mode.get("mode", "?")
                speed_val = ev["data"].get("speed", "?")
                hps = parse_speed_text(speed_val)
                if hps and mode_code != "?":
                    store_speed(mode_code, device_id, hps, "optimized")   # -b runs with -O
                self._emit_event({
                    "type": "benchmark_result",
                    "data": {
                        "mode": mode_code,
                        "name": mode_name,
                        "speed": speed_val,
                    }
                })
                return

            if t in ("session_start", "device_info"):
                self._emit_event(ev)
                return

            if t == "error":
                failed.append(True)
                self._emit_event(ev)
                return

            # Ignore everything else (separators, log noise, status lines, etc.)

        failed = []

        def _done():
            # Only a speed test that ran to the end with no error is
            # "complete" (not one that failed, exited non-zero or was stopped).
            if not failed and self._crack_manager.benchmark_ok:
                self._emit_event({"type": "success", "data": {"message": "Benchmark complete."}})
            self._emit_event({"type": "status", "data": {"status": "Stopped"}})

        def _run(*args):
            try:
                self._crack_manager.run_benchmark(*args)
            except Exception:
                failed.append(True)   # _spawn_worker reports it, then calls _done
                raise

        self._emit_event({"type": "separator"})
        self._emit_event({"type": "info", "data": {"message": f"Speed Test — Device #{device_id}"}})
        self._crack_manager.mark_starting()

        self._spawn_worker(_run, (device_id, _out, _done), _done)
        return _ok({"status": "running"})

    def list_sessions(self) -> dict:
        """Saved checkpoints in the sessions folder, newest first."""
        from core import sessions
        try:
            return _ok({"sessions": sessions.list_sessions()})
        except Exception as e:
            log.exception("list_sessions failed")
            return _err(f"Could not read the saved sessions: {e}")

    def delete_session(self, name: str) -> dict:
        """Delete a saved checkpoint's files (never its results)."""
        from core import sessions
        name = str(name or "")
        # A run (hashcat or John, or one still starting) may use this name's
        # files, and John's session is not tracked here: no deletes meanwhile.
        if self._crack_manager.is_running:
            return _err("Stop the run first: it may be using this session's files.")
        try:
            removed = sessions.delete_session(name)
        except (OSError, ValueError) as e:
            return _err(str(e))
        return _ok({"removed": removed})

    def preview_command(self, settings: dict, steps: list | None = None) -> dict:
        """The command(s) Start would run for these settings (and queue steps).

        A problem Start would report comes back as data["error"], not as an
        error envelope: the page shows it in the command panel, without a toast.
        """
        from core.command_preview import preview
        if not isinstance(settings, dict):
            return _err("Settings must be an object.")
        if steps is not None and (not isinstance(steps, list)
                                  or not all(isinstance(s, dict) for s in steps)):
            return _err("Steps must be a list of attack steps.")
        return _ok(preview(self._crack_manager, settings.get("hash", ""),
                           settings.get("m_value", "0"), settings, steps or None))

    def estimate_steps(self, steps: list, mode: str, device_id: str,
                       opts: dict | None = None) -> dict:
        """Candidates and estimated time per step for the given hash mode and
        device, from the cached speed (hps None when it was never measured).

        opts: optimized (the run uses -O), skip and limit. With skip or limit
        set no times are given (limited): each step stops early.
        approx: only the optimized speed is known for a run without -O.
        """
        from core import estimate as est
        if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
            return _err("Steps must be a list of attack steps.")
        opts = opts if isinstance(opts, dict) else {}
        hps, approx = est.speed_for(str(mode), str(device_id), bool(opts.get("optimized")))
        limited = bool(str(opts.get("skip") or "").strip() or str(opts.get("limit") or "").strip())
        r = est.estimate(steps, None if limited else hps)
        r["approx"] = approx
        r["limited"] = limited
        for s in r["steps"]:
            s["phrase"] = est.phrase(s["seconds"]) if s["seconds"] is not None else None
        r["hps"] = hps
        r["total_phrase"] = est.phrase(r["total"]) if r["total"] is not None else None
        return _ok(r)

    def measure_speed(self, mode: str, device_id: str, optimized: bool = False) -> dict:
        """Benchmark one hash mode on one device for time estimates, with the
        kernels the run would use (optimized: -O). Stop cancels it.

        The result comes as a speed_measured event (hps None on failure)."""
        if self._crack_manager.is_running:
            return self._engine_running_error()
        from core.estimate import store_speed
        from core.sanitizer import validate_cli_arg
        for name, value in (("m_value", mode), ("device", device_id)):
            ok, msg = validate_cli_arg(name, str(value))
            if not ok:
                return _err(msg)
        mode, device_id = str(mode), str(device_id)

        # hashcat's startup chatter is only worth showing when no speed came.
        tail: list[str] = []

        def _out(line):
            line = line.strip()
            if line:
                tail.append(line)
                del tail[:-12]

        def _done(hps=None, kernel="optimized"):
            if hps:
                store_speed(mode, device_id, hps, kernel)
            else:
                for line in tail:
                    self._emit_event({"type": "info", "data": {"message": line}})
            self._emit_event({"type": "speed_measured",
                              "data": {"mode": mode, "device": device_id, "hps": hps,
                                       "kernel": kernel}})
            self._emit_event({"type": "status", "data": {"status": "Stopped"}})

        self._emit_event({"type": "info", "data": {
            "message": f"Measuring the speed of mode {mode} on device #{device_id}…"}})
        self._crack_manager.mark_starting()
        self._spawn_worker(self._crack_manager.run_speed_probe,
                           (mode, device_id, not optimized, _out, _done), _done)
        return _ok({"status": "running"})

    def run_restore(self, restore_file_path: str) -> dict:
        if self._crack_manager.is_running:
            return self._engine_running_error()

        if not restore_file_path or not os.path.isfile(restore_file_path):
            msg = f"Restore file not found: {restore_file_path}"
            if hasattr(self, "_error_response"):
                return self._error_response(msg)
            return _err(msg)

        try:
            queue = self._crack_manager.queue_for(restore_file_path)
        except ValueError as e:
            return _err(str(e))
        if queue is not None:
            return self._restore_queue(restore_file_path, queue)

        session_name = os.path.splitext(os.path.basename(restore_file_path))[0]

        self._emit_event({"type": "separator"})
        self._emit_event({"type": "session_start", "data": {"version": "Restore Mode"}})
        self._emit_event({"type": "status", "data": {"status": "Starting..."}})
        self._crack_manager.mark_starting()

        done = self._make_done_callback()
        self._spawn_worker(
            self._crack_manager.run_restore,
            (session_name, restore_file_path, self._make_output_callback("hashcat"), done,
             self._make_results_callback()),
            done,
        )
        return _ok({"status": "running"})

    def _make_step_callback(self):
        def _step(index: int, state: str, cracked: int) -> None:
            self._emit_event({"type": "queue_step",
                              "data": {"index": index, "state": state, "cracked": cracked}})
        return _step

    def _restore_queue(self, path: str, queue) -> dict:
        from core.attack_queue import step_label
        self._emit_event({"type": "queue_loaded", "data": {
            "steps": queue.steps, "labels": [step_label(s) for s in queue.steps],
            "states": queue.states, "cracked": queue.cracked}})
        self._emit_event({"type": "separator"})
        self._emit_event({"type": "session_start", "data": {"version": "Restore queue"}})
        self._emit_event({"type": "status", "data": {"status": "Starting..."}})
        self._crack_manager.mark_starting()
        done = self._make_done_callback()
        self._spawn_worker(
            self._crack_manager.run_queue_restore,
            (path, self._make_output_callback("hashcat"), done,
             self._make_results_callback(), self._make_step_callback()),
            done,
        )
        return _ok({"status": "running"})

    def run_queue(self, hash_val: str, m_val: str, settings: dict, steps: list) -> dict:
        """Start an attack queue (hashcat only; CrackManager refuses John)."""
        if self._crack_manager.is_running:
            return self._engine_running_error()
        try:
            engine_choice = self._crack_manager.resolve_engine(settings, m_val)
        except ValueError as e:
            return _err(str(e))
        settings = {**settings, "engine": engine_choice}
        self._emit_event({"type": "separator"})
        self._emit_event({"type": "session_start", "data": {"version": "Hashcat queue"}})
        self._emit_event({"type": "status", "data": {"status": "Starting..."}})
        self._crack_manager.mark_starting()
        done = self._make_done_callback()
        self._spawn_worker(
            self._crack_manager.run_queue,
            (hash_val, m_val, settings, list(steps or []),
             self._make_output_callback("hashcat"), done,
             self._make_results_callback(), self._make_step_callback()),
            done,
        )
        return _ok({"status": "running"})

    def run_crack(self, hash_val: str, m_val: str, settings: dict) -> dict:
        if self._crack_manager.is_running:
            return self._engine_running_error()

        try:
            engine_choice = self._crack_manager.resolve_engine(settings, m_val)
        except ValueError as e:
            return _err(str(e))
        settings = {**settings, "engine": engine_choice}
        label = "John the Ripper" if engine_choice == "jtr" else "Hashcat"
        self._emit_event({"type": "separator"})
        self._emit_event({"type": "session_start", "data": {"version": label}})
        self._emit_event({"type": "status", "data": {"status": "Starting..."}})
        self._crack_manager.mark_starting()

        done = self._make_done_callback()
        self._spawn_worker(
            self._crack_manager.run_crack,
            (hash_val, m_val, settings, self._make_output_callback(engine_choice), done,
             self._make_results_callback()),
            done,
        )
        return _ok({"status": "running"})

    def stop_crack(self) -> dict:
        self._crack_manager.stop()
        return _ok()

    def pause_crack(self) -> dict:
        ok = self._crack_manager.pause()
        if ok:
            self._emit_event({"type": "status", "data": {"status": "Paused"}})
        return _ok({"paused": ok})

    def resume_crack(self) -> dict:
        ok = self._crack_manager.resume()
        if ok:
            self._emit_event({"type": "status", "data": {"status": "Running"}})
        return _ok({"resumed": ok})

    def _checkpoint_refused(self, reason: str) -> dict:
        """Save & exit did nothing: say why in the event log, and return the
        reason so the page can show it with the log closed."""
        self._emit_event({"type": "warning", "data": {"message": reason}})
        return _ok({"requested": False, "reason": reason})

    def checkpoint_crack(self) -> dict:
        import time

        # If the engine is still starting (process not yet spawned), wait briefly
        # so the CTRL_BREAK signal has a target. Retry up to 3 times (1.5s total).
        for attempt in range(3):
            if self._crack_manager.active_process_alive:
                break  # process is alive, proceed
            if not self._crack_manager.starting and not self._crack_manager.is_running:
                break  # nothing to checkpoint
            time.sleep(0.5)

        # John keeps no position Shatter can resume (Sessions lists hashcat
        # checkpoints only): ending the run would lose its progress.
        if self._crack_manager.running_engine_name == "jtr":
            return self._checkpoint_refused(
                "Save & exit works with hashcat runs only; John's progress cannot be "
                "resumed from Sessions. Use Pause to hold this run, or Stop to end it.")

        # A hashcat run without a session name runs with --restore-disable:
        # Save & exit would end it and keep nothing, so leave it running.
        # Only asked of a live process: before that the age may still describe
        # the previous run, and "nothing to save yet" is the answer.
        if self._crack_manager.active_process_alive and self._crack_manager.checkpoint_age() == "off":
            return self._checkpoint_refused(
                "This run has no session name, so there is nothing to save. "
                "Use Stop to end it, or set a session name in Settings before the next Start.")

        session_name, restore_path = self._crack_manager.last_session_info
        # The signal (Windows) ends hashcat and keeps only the position it has
        # already saved. Before that (no .restore yet, or one at words_cur 0)
        # Save & exit would end the run and keep nothing: leave it running.
        # A queue is the exception: it saves its step, which starts over.
        if (self._crack_manager.active_process_alive
                and self._crack_manager.checkpoint_by_signal is True
                and self._crack_manager.queue_active is not True
                and restore_path and self._crack_manager.checkpoint_age() is None):
            return self._checkpoint_refused(
                "Nothing to save yet: hashcat has not saved its position yet "
                "(it does about once a minute). "
                "Try Save & exit again in a moment, or Stop to end the run.")
        if not self._crack_manager.checkpoint():
            return self._checkpoint_refused(
                "Nothing to save yet: hashcat has not started. Try Save & exit again in a moment.")
        if restore_path:
            self._emit_event({"type": "info", "data": {
                "message": f"Checkpoint requested \u2014 saving to: {restore_path}"
            }})
        else:
            self._emit_event({"type": "info", "data": {"message": "Checkpoint requested."}})
        return _ok({"requested": True})
