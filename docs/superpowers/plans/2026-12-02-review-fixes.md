# Shatter Review Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the P0–P2 findings of the 2026-12-02 review so cracking, checkpoints, potfile handling and tool setup work correctly on Linux and Windows, with tests proving each fix.

**Architecture:** Keep the existing layering (`core/` engines and parsers, `ui/` pywebview bridge, `ui/web/` vanilla JS). Fixes go where the bug lives; two small new seams are added: an argv validator per setting in `core/sanitizer.py`, and potfile/tool location helpers in `core/tool_paths.py`. No UI redesign here — that is a later, separate impeccable phase; frontend changes in this plan are behavioural only.

**Tech Stack:** Python 3.11+ (dev venv 3.14), pywebview 6 (GTK on Linux), psutil, pytest; hashcat 8.1 and john (distro) for integration tests; vanilla JS frontend.

**Spec:** `docs/review/2026-12-02-code-review.md` (finding numbers below refer to it).

## Global Constraints

- Work on branch `review/overhaul`; never push to `main`. One commit per task, message prefix `fix:` / `test:` / `chore:` (CONTRIBUTING.md), ending with the `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` line.
- `core/` must not import from `ui/` (CONTRIBUTING.md layer rule).
- Public API methods keep the `{success, data, error}` envelope (`ui/envelope.py`).
- `ui/web/app.js` uses CRLF line endings; keep them.
- Python floor stays `>=3.11` (no 3.12+ only syntax).
- Unit tests must not need hashcat/john installed; `tests/test_integration_api.py` may, and must never touch the user's real potfiles or sessions.
- Run the whole suite with `.venv/bin/python -m pytest -q` at the end of every task; integration tests take ~5 min on first GPU kernel build.

## Review Focus

- Engine not configured / binary deleted between runs → user sees an error and can start again (Task 1 test `test_start_after_engine_exception_is_allowed`).
- Password with `:` or non-ASCII bytes → shown decoded, not `$HEX[...]` (Task 4 test `test_show_decodes_hex_plain`).
- User presses Stop within the first second of a run → no hashcat process survives (Task 5 test `test_stop_before_spawn_kills_process`).
- Hash file with several hashes and potfile disabled → every cracked plain is reported (Task 2 test `test_outfile_reports_all_plains`).
- Wordlist path that begins with `-` (e.g. a file named `-r.txt` picked in a dialog) → rejected with a clear message, never turned into a hashcat option (Task 7 test `test_wordlist_leading_dash_rejected`).

---

### Task 1: A failed start never leaves the app stuck (P0 #1)

**Files:**
- Modify: `ui/api_crack.py` (`run_crack`, `run_restore`, `run_benchmark`)
- Modify: `core/crack_manager.py` (add `clear_starting`)
- Test: `tests/test_api_crack.py`

**Interfaces:**
- Produces: `CrackManager.clear_starting() -> None` (sets `_starting = False`); `CrackMixin._spawn_worker(target: Callable, args: tuple, on_done: Callable[[], None]) -> None` — runs `target(*args)` in a daemon thread; on any exception logs it, emits `{"type": "error", "data": {"message": f"Engine failed to start: {e}"}}`, calls `self._crack_manager.clear_starting()`, then `on_done()`.

- [ ] **Step 1: Write the failing tests** in `tests/test_api_crack.py`, class `TestWorkerExceptions`, using a real `CrackManager` whose `run_crack` is patched to raise `FileNotFoundError("Hashcat not configured")`:
  - `test_exception_emits_error_and_stopped`: after joining the worker, `emitted` contains an `error` event whose message contains `"Hashcat not configured"` and a `status` event `{"status": "Stopped"}`.
  - `test_start_after_engine_exception_is_allowed`: after the failure, `mgr.is_running is False` and a second `run_crack` returns `success: True`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_api_crack.py -k WorkerExceptions -v` — expect FAIL (`is_running` stays True).
- [ ] **Step 3: Implement** `clear_starting` and `_spawn_worker`; route the three `threading.Thread(...)` starts in `CrackMixin` through `_spawn_worker`, passing the same done callback the run would have used.
- [ ] **Step 4: Run** the same command — expect PASS; then full suite.
- [ ] **Step 5: Commit** `fix: recover from engine exceptions instead of staying "running"`.

### Task 2: Cracked passwords always reach the UI (P0 #2, P1 #14)

**Files:**
- Modify: `core/hc_engine.py` (`_build_hashcat_cmd`, `run_crack`, new `read_outfile`)
- Modify: `core/crack_manager.py` (`_on_engine_done`)
- Modify: `ui/web/app.js` (`renderEvent`: add `case 'log'` and `case 'warning'`)
- Test: `tests/test_engine.py`, `tests/test_integration_api.py`

**Interfaces:**
- Produces: `HashcatEngine.outfile_path(session_id: str) -> Path` = `TEMP_DIR / f"cracked_{session_id}.txt"`; `HashcatEngine.read_outfile(session_id: str) -> list[str]` — decoded plains (`$HEX[...]` decoded via `core.potfile_parser._decode_hex_password`, renamed public `decode_hex_password`), in file order, de-duplicated.
- Command gains `--outfile <outfile_path> --outfile-format 2` for crack runs (not benchmark/restore-less runs); the outfile is deleted before the run starts.
- `_on_engine_done` (hashcat only): emits one `"    ✅  PASSWORD FOUND:  {plain}\n"` line per plain from `read_outfile` that was not already seen live; the potfile `--show` check stays as fallback only when the outfile is empty and potfile is enabled.

- [ ] **Step 1: Write failing tests** in `tests/test_engine.py`:
  - `test_cmd_has_outfile_format_2`: `--outfile` followed by `str(outfile_path("shatter"))`, and `--outfile-format` followed by `"2"`.
  - `test_outfile_reports_all_plains`: write `password\n$HEX[70613a7373]\npassword\n` to the outfile; `read_outfile("shatter") == ["password", "pa:ss"]`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_engine.py -k outfile -v` — expect FAIL.
- [ ] **Step 3: Implement** the interfaces above.
- [ ] **Step 4: Frontend** — in `renderEvent`, `case 'warning'` renders `_addEventCard('⚠️', d.message, 'warning')` (add `.log-event-warning` style next to `.log-event-error` in the stylesheet in `index.html`), `case 'log'` renders `_addEventCard('·', d.message, 'info')`.
- [ ] **Step 5: Run** unit tests, then `.venv/bin/python -m pytest tests/test_integration_api.py -k emits_hash_cracked -v` — expect PASS (it failed before this task).
- [ ] **Step 6: Commit** `fix: report cracked passwords from hashcat outfile, show log/warning events`.

### Task 3: Starting a run never deletes saved checkpoints (P0 #3)

**Files:**
- Modify: `core/hc_engine.py` (`_build_hashcat_cmd` session block)
- Test: `tests/test_engine.py` (update the numbering tests that assume deletion)

**Interfaces:**
- Produces: `HashcatEngine._pick_restore_file(session: str) -> tuple[str, Path]` — returns `(session_name_to_use, restore_path)`. Default name `shatter`: first of `shatter`, `shatter1`, `shatter2`, … whose `SESSIONS_DIR/<name>.restore` does not exist (session name and file name stay equal). Custom name with an existing restore file: raise `ValueError(f'Session "{name}" already has a saved checkpoint. Restore it or choose another session name.')` (surfaced by Task 1).
- Nothing under `SESSIONS_DIR` or the hashcat cwd is unlinked.

- [ ] **Step 1: Write failing tests:** `test_existing_checkpoint_survives_new_run` (create `shatter.restore`, build cmd, file still exists and cmd uses `--session shatter1` with `shatter1.restore`); `test_custom_session_with_checkpoint_raises`.
- [ ] **Step 2: Run** `-k "checkpoint_survives or custom_session_with_checkpoint"` — expect FAIL.
- [ ] **Step 3: Implement** `_pick_restore_file`, remove both unlink loops.
- [ ] **Step 4: Run** full `tests/test_engine.py`; fix the old numbering tests to the new contract (they asserted the delete-then-reuse behaviour).
- [ ] **Step 5: Commit** `fix: never delete existing hashcat checkpoints when starting a run`.

### Task 4: Correct potfile lookups and reveal (P0 #5, P1 #6, #7, P2 #22)

**Files:**
- Modify: `core/hc_engine.py` (`_hashcat_show`), `core/jtr_engine.py` (`_jtr_show`)
- Modify: `core/tool_paths.py` (new location helpers), `ui/api.py` (`get_potfile`, `clear_potfile`)
- Modify: `core/potfile_parser.py` (strip only `\r\n`)
- Modify: `ui/web/app.js` (`onCrackDone` exact match)
- Test: `tests/test_engine.py`, `tests/test_potfile.py`, new `tests/test_tool_paths.py`

**Interfaces:**
- Produces: `tool_paths.hashcat_potfile_candidates() -> list[Path]` = `[hashcat_dir/"hashcat.potfile", ~/.local/share/hashcat/hashcat.potfile, ~/.hashcat/hashcat.potfile]` (first existing wins for reading; `clear_potfile` removes all existing); `tool_paths.jtr_potfile_candidates() -> list[Path]` = `[jtr_dir/"john.pot", jtr_dir/"run"/"john.pot", ~/.john/john.pot]`. `hashcat_dir`/`jtr_dir` entries are skipped when `None`.
- `_hashcat_show` returns the decoded plain of the line whose prefix is exactly `hash_value + ":"`; `_jtr_show` parses `john --show` lines `label:password` (everything after the first `:`), ignoring the trailing `N password hash(es) cracked` summary.
- `onCrackDone` matches `e.hash.toLowerCase() === targetHash.toLowerCase()` only.

- [ ] **Step 1: Failing tests:** `test_show_decodes_hex_plain` (mock `run_quiet` stdout `"77fd…ac8:$HEX[70613a7373]\n"` → `"pa:ss"`); `test_jtr_show_parses_user_colon_password` (stdout `"?:password\n\n1 password hash cracked, 0 left\n"` → `"password"`); `test_potfile_keeps_trailing_space` (`"h:pw \n"` → `"pw "`); `test_hashcat_potfile_candidates_include_xdg` (monkeypatch `Path.home`).
- [ ] **Step 2: Run** them — expect FAIL.
- [ ] **Step 3: Implement**; `get_potfile`/`clear_potfile` use the candidate helpers.
- [ ] **Step 4: Run** full suite.
- [ ] **Step 5: Commit** `fix: decode --show results, find Linux potfiles, exact-match reveal`.

### Task 5: Process lifecycle: own processes only, stop-before-spawn, single on_done (P1 #9, #10, #11, P3 #28, #29)

**Files:**
- Modify: `core/process.py`, `core/crack_manager.py`
- Test: new `tests/test_process.py`

**Interfaces:**
- `ManagedProcess.is_running` = own `_active_proc` alive only (system-wide psutil scan and its cache removed).
- Produces: `ManagedProcess.arm() -> None` (clears `_stop_requested`); `stop()` sets `_stop_requested = True` under `_proc_lock` before killing; `stream_process` kills the new process right after storing it if `_stop_requested` is set. `CrackManager.mark_starting()` calls `arm()` on both engines' `process`. `on_done` is called exactly once per `stream_process` call. `stop/pause/resume/checkpoint` read `_active_proc` under `_proc_lock`.
- `CrackManager.set_tool_paths(None, …)` sets `hc_engine.hashcat_exe = None`.

- [ ] **Step 1: Failing tests** (use `[sys.executable, "-c", "import time; time.sleep(30)"]` as the child): `test_stop_before_spawn_kills_process`; `test_on_done_called_once_when_rejected`; `test_external_hashcat_does_not_block` (patch `psutil.process_iter` to yield a `hashcat` → `is_running is False`).
- [ ] **Step 2: Run** `tests/test_process.py -v` — expect FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** full suite including integration `-k "concurrent or double_crack or close_kills"`.
- [ ] **Step 5: Commit** `fix: track only own engine processes; honour stop during startup`.

### Task 6: Right parser per engine; benchmark and exit codes (P1 #8, #15, #17, P2 #33)

**Files:**
- Modify: `ui/api_crack.py` (`_make_output_callback(engine_name: str)`), `core/hc_engine.py` (`_hashcat_exit_message`), `ui/web/app.js` (`session_start` text)
- Test: `tests/test_api_crack.py`, `tests/test_engine_restore.py`, `tests/test_integration_api.py`

**Interfaces:**
- `_make_output_callback(engine_name)` takes `settings.get("engine", "hashcat")` from `run_crack` and `"hashcat"` from `run_restore`.
- `_hashcat_exit_message`: `3` → `"[*] Hashcat stopped at checkpoint.\n"`, `4` → `"[*] Hashcat reached its runtime limit.\n"`, negative → `"[*] Hashcat was stopped.\n"`.
- Frontend `session_start` shows `Session started — ${d.version}` (backend already sends "Hashcat Engine" / "Jtr Engine" / "Restore Mode" / `v8.1.0`; make backend send `"Hashcat v" + version` from `_h_version`).

- [ ] **Step 1: Failing tests:** `test_jtr_run_after_hashcat_uses_jtr_parser`; `test_rc3_checkpoint_message`; `test_rc4_runtime_limit_message`; `test_negative_rc_stopped_message`.
- [ ] **Step 2: Run** — expect FAIL. **Step 3: Implement.**
- [ ] **Step 4: Benchmark failures** — use superpowers:systematic-debugging on `test_benchmark_emits_clean_results`: capture the raw lines `run_benchmark` receives (hashcat 8.1 output was seen as `* Hash-Mode 0 (MD5) [Kernel: optimized]` and `Speed.#01........: 34486.5 MH/s (57.73ms) @ …`), find why no `benchmark_result` is emitted, fix in `core/hc_event_parser.py` or `ui/api_crack.py`, add a parser unit test with those two exact lines.
- [ ] **Step 5: Run** full suite incl. integration — expect 0 failures.
- [ ] **Step 6: Commit** `fix: pick parser per run, clearer exit codes, benchmark parsing for hashcat 8`.

### Task 7: Validate every value that goes into argv or a path (P2 #18, #19)

**Files:**
- Modify: `core/sanitizer.py`, `core/hc_engine.py`, `core/jtr_engine.py`
- Test: `tests/test_sanitizer.py` (new), `tests/test_engine.py`

**Interfaces:**
- New `_VALIDATORS` keys: `attack_mode` `^(0|1|3|6|7|9)$`; `m_value` `^\d{1,6}$`; `device` `^\d{1,2}(,\d{1,2})*$`; `skip`/`limit` `^\d{1,20}$`; `hwmon_temp_abort` `^\d{2,3}$`; `custom_charset` `^[^\x00-\x1f]{1,256}$`; `path` (wordlist, wordlist2, each rule, hash_file_path, restore_file_path, jtr wordlist): non-empty, ≤4096, no NUL, must not start with `-`.
- Produces: `sanitizer.require(arg_name: str, value: str) -> str` — returns value or raises `ValueError(err)`. Engines call `require` for every one of these settings before building argv (invalid → exception → Task 1 error path). `session_name` is validated before it is used in `_target_hash_file`/`outfile_path`; invalid → `ValueError`.

- [ ] **Step 1: Failing tests:** `test_wordlist_leading_dash_rejected`, `test_device_list_accepts_1_2`, `test_skip_non_numeric_rejected`, `test_session_name_path_traversal_rejected` (`"../x"`), `test_build_cmd_raises_on_bad_attack_mode`.
- [ ] **Step 2: Run** — expect FAIL. **Step 3: Implement.** **Step 4: Run** full suite.
- [ ] **Step 5: Commit** `fix: validate all user values before they reach hashcat/john argv`.

### Task 8: Hash extraction and tool discovery (P1 #12, #13, #16, P2 #23)

**Files:**
- Modify: `ui/api.py` (`extract_hash`), `core/extractor.py`, `ui/api_config.py` (`set_tool_paths`), `ui/web/app.js` (`startCrack`, apply discovered paths)
- Test: new `tests/test_extractor.py`, `tests/test_api_config.py`

**Interfaces:**
- `extract_hash`: `.cap/.pcap/.pcapng` never require JtR; any other extension requires `tool_paths.jtr_dir` and returns the existing "John the Ripper is not configured" error when it is `None`.
- Produces: `extractor.resolve_tool(jtr_dir: Path, base: str, ext: str) -> list[str] | None` — the command prefix for the first existing candidate of: `jtr_dir/<base><ext>`, `jtr_dir/<base>`, `/usr/lib/john/<base><ext>`, `/usr/share/john/<base><ext>`, `shutil.which(base)`; `.py` candidates get the interpreter prefix, `.pl` get `perl`.
- `set_tool_paths`: when a given path fails validation (or is empty), fall back to `find_hashcat()` / `find_jtr()`; response `data` = `{"hc_path": str|"" , "jtr_path": str|""}` with the paths actually in use; `app.js` writes them back into the settings fields and `store`.
- `startCrack` requires `store.hcPath` only when engine is hashcat, `store.jtrPath` when JtR.

- [ ] **Step 1: Failing tests:** `test_cap_does_not_require_jtr`, `test_zip_without_jtr_returns_error`, `test_resolve_tool_finds_extensionless_script`, `test_set_tool_paths_falls_back_to_discovery` (stale `C:\\...` path on Linux → discovered path returned).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** full suite; manually start the app (`.venv/bin/python shatter.pyw`) with `hc_path` set to a bogus path and confirm the field is replaced by `/usr/bin`.
- [ ] **Step 5: Commit** `fix: correct extractor JtR guard, find distro *2john tools, auto-discover tools`.

### Task 9: Download hardening (P2 #20, #21)

**Files:**
- Modify: `core/downloader.py`
- Test: new `tests/test_downloader.py`

**Interfaces:**
- `_safe_extract_zip` uses `target.is_relative_to(dest_resolved)` (3.9+).
- `_extract_7z` extracts into `dest/".extract_tmp"`, verifies every extracted path resolves inside it, then moves contents into `dest`; on violation deletes the temp dir and raises `ValueError("Blocked path traversal in archive")`.
- Checksums: hashcat releases publish no checksum asset; log the downloaded file's SHA-256 at INFO and note it in the UI success message. (No signature verification — documented limitation in README "Auto Tool Setup".)

- [ ] **Step 1: Failing tests:** `test_zip_sibling_prefix_blocked` (member `../hashcat_evil/x` with dest `…/hashcat`), `test_7z_traversal_blocked` (mock the extractor to drop a file outside).
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement.** **Step 4: Run** full suite.
- [ ] **Step 5: Commit** `fix: harden archive extraction against path traversal`.

### Task 10: Test isolation, repo config, small frontend safety (P0 #4, P2 #25, #26, #27)

**Files:**
- Modify: `tests/test_integration_api.py`, `core/hc_engine.py` (`potfile_path` setting → `--potfile-path`), `.gitignore`, `requirements.txt`, `pyproject.toml`, `.github/workflows/tests.yml`, `ui/web/app.js` (`loadDevices`)

**Interfaces:**
- Setting `potfile_path` (validated as `path`) adds `--potfile-path <value>` to crack and `--show` commands.
- Integration tests: a module fixture sets `potfile_path` to `tmp_path/"test.potfile"` and points `SESSIONS_DIR`/`TEMP_DIR` usage at `tmp_path` via monkeypatch; every `api.clear_potfile()` call is removed.
- `.gitignore`: remove `.github/` and `docs/` lines.
- `requirements.txt` / `pyproject.toml`: lower bounds from the working venv (`pywebview>=6.2`, `psutil>=7.2`, `name-that-hash>=1.11`, `scapy>=2.8`, `py7zr>=0.22` — confirm installed py7zr version with `pip show py7zr`); classifiers add `Operating System :: POSIX :: Linux`.
- CI matrix: `['3.11', '3.12', '3.13']`.
- `loadDevices` builds `<option>` elements with `textContent`.

- [ ] **Step 1: Failing test:** `test_cmd_potfile_path` in `tests/test_engine.py`.
- [ ] **Step 2: Run** — FAIL. **Step 3: Implement** all items.
- [ ] **Step 4: Verify** `grep -n clear_potfile tests/` prints nothing; full suite passes; `git check-ignore docs/review/2026-12-02-code-review.md` prints nothing.
- [ ] **Step 5: Commit** `chore: isolate integration tests from real potfiles; fix repo config`.

### Task 11: Whole-branch verification

- [ ] **Step 1:** `.venv/bin/python -m pytest -q` — expect `0 failed`.
- [ ] **Step 2:** Launch `.venv/bin/python shatter.pyw`; crack MD5 `5f4dcc3b5aa765d61d8327deb882cf99` with a one-line wordlist `password`, once with potfile enabled and once with "Disable Potfile" — the reveal shows `password` both times; Stop during "Starting…" leaves no `hashcat` process (`pgrep -x hashcat` empty).
- [ ] **Step 3:** Use superpowers:requesting-code-review for a whole-branch review, apply accepted findings, commit.
</content>
</invoke>
