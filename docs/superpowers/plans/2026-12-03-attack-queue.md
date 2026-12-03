# Attack Queue Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run a queue of hashcat attack steps on one target, with built-in and saved ladders, one results table, and Save & exit / Restore across steps.

**Architecture:** A pure model module (`core/attack_queue.py`: steps, labels, ladders, queue file) and a runner in `CrackManager.run_queue` that calls the existing blocking `HashcatEngine.run_crack` once per step inside the API's worker thread, keeping one `ResultCollector`. The API adds queue and ladder calls; the UI adds a queue panel under the attack form.

**Tech Stack:** Python 3.11+, pywebview, vanilla JS (CRLF `app.js`), pytest, Node fake-DOM harness (`tests/js/run_app.mjs`).

**Spec:** `docs/superpowers/specs/2026-12-03-attack-queue-design.md`

## Global Constraints

- With an empty queue, Start does exactly what it does today.
- Queue only with hashcat; a run that would use John is refused: "The attack queue needs hashcat. John runs its own order (single, wordlist, incremental) in one run."
- The user's potfile, wordlists, rules and hash files are never written.
- Every new hashcat argument goes through `core.sanitizer.require`.
- Tests use temp sessions/temp/potfile paths only (fixture `_isolate_user_files` style).
- `ui/web/app.js` keeps CRLF line endings; check with `node --check`.
- Commit trailer: `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. Save & exit between two steps, or before hashcat wrote a `.restore` → the `.queue.json` restores and starts that step from the beginning.
2. Restore of a queue whose target was pasted (no list file) → target comes from the queue file; rows from earlier steps come back with their step numbers.
3. Stop during step N → steps after N stay "waiting", the queue file and queue potfile are removed, no `.restore` is left.
4. A step whose wordlist was deleted after it was queued → that step fails with hashcat's message and the queue ends; it does not skip silently to the next step.
5. "Don't use the potfile" queue → later steps skip earlier cracks, the queue potfile is deleted at the end, the user's potfile is unchanged.

Each line has a test in the task named in brackets: 1 [Task 4], 2 [Task 4], 3 [Task 3], 4 [Task 3], 5 [Task 3 unit, Task 7 real hashcat].

---

### Task 1: Increment for mask and hybrid attacks

**Files:**
- Modify: `core/sanitizer.py` (new validator `increment_len`: `^\d{1,2}$`)
- Modify: `core/hc_engine.py` `_build_hashcat_cmd`
- Modify: `ui/web/index.html`, `ui/web/app.js` (`getSettingsObject`, restore of config, payload visibility)
- Test: `tests/test_engine_increment.py`, frontend scenario `increment_in_settings`

**Interfaces:**
- Produces: settings keys `increment: bool`, `increment_min: str`, `increment_max: str` (empty = hashcat default).

- [ ] **Step 1: Failing tests**
  - `test_increment_flags_for_mask`: attack 3, mask `?a?a?a?a?a?a`, increment True, min "1", max "6" → argv contains `--increment`, `--increment-min`, `1`, `--increment-max`, `6`, and the mask after the hash file.
  - `test_increment_ignored_for_wordlist`: attack 0 with increment True → no `--increment` in argv.
  - `test_increment_empty_bounds_omitted`: increment True, min/max "" → `--increment` only.
  - `test_increment_bad_bound_rejected`: max "x" → `ValueError` from `require`.
  - Frontend `increment_in_settings`: checking `#set-increment` and filling `#increment-min`/`#increment-max` puts `increment: true, increment_min: '1', increment_max: '6'` in `store.getSettingsObject()`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_engine_increment.py tests/test_frontend.py -q -p no:cacheprovider` → Expected: the new ones FAIL.
- [ ] **Step 3: Implement.** Flags only for attack modes 3, 6, 7. UI: a checkbox "Increment" with two small number inputs (min, max) in the mask row, shown for modes 3/6/7 (same visibility rule as the mask input); saved and restored with the other form fields.
- [ ] **Step 4: Run** the same command → PASS; full unit suite green.
- [ ] **Step 5: Commit** `feat: increment for mask and hybrid attacks`.

### Task 2: Queue model, ladders and queue file

**Files:**
- Create: `core/attack_queue.py`
- Test: `tests/test_attack_queue.py`

**Interfaces:**
- Produces:
  - `STEP_KEYS = ("attack_mode", "wordlist", "wordlist2", "rules", "mask", "custom_charset_1", "custom_charset_2", "custom_charset_3", "custom_charset_4", "increment", "increment_min", "increment_max")`
  - `step_from_settings(settings: dict) -> dict` — only `STEP_KEYS`, empty values dropped (`rules` kept as list).
  - `step_label(step: dict) -> str` — "Wordlist rockyou.txt", "Wordlist rockyou.txt + best66.rule" (several rules joined with " + "), "Combinator a.txt + b.txt", "Mask ?a?a?a?a?a?a", "Mask ?a?a?a?a?a?a, lengths 1–6", "Hybrid rockyou.txt + ?d?d" (mode 6), "Hybrid ?d?d + rockyou.txt" (mode 7). File names only, never full paths.
  - `step_problem(step: dict) -> str | None` — "needs a wordlist" (modes 0, 1, 6, 7, 9 without `wordlist`; mode 1 also needs `wordlist2`), "needs a mask" (modes 3, 6, 7 without mask), else None.
  - `rules_dir(hashcat_dir: Path | None) -> Path | None` — first existing of `hashcat_dir / "rules"`, `/usr/share/hashcat/rules`.
  - `builtin_ladders(wordlist: str | None, rules: Path | None) -> list[dict]` — each `{"name", "builtin": True, "steps": [...]}`, in this order and content:
    - "Quick check": wordlist.
    - "Common passwords with variations": wordlist; wordlist + best rule.
    - "Short brute force": mask `?a?a?a?a?a?a`, increment 1–6.
    - "Thorough": wordlist; wordlist + best rule; wordlist + `rockyou-30000.rule`; hybrid (6) wordlist + `?d?d?d?d` with increment 1–4; mask `?a?a?a?a?a?a?a` increment 1–7.
    - best rule = `best66.rule` if it exists in `rules`, else `best64.rule`; a rule file that does not exist is left out of its step (the step keeps the wordlist). With `wordlist` None, wordlist steps carry no `wordlist` (so `step_problem` reports them).
  - `QueueFile` dataclass: `session: str`, `steps: list[dict]`, `states: list[str]` ("waiting" | "running" | "done" | "skipped" | "failed"), `cracked: list[int]`, `current: int`, `hash_value: str`, `m_value: str`, `settings: dict`, `rows: list[dict]` (ResultRow dicts with `step`), `potfile: str | None`; `save(path: Path)` (JSON, utf-8, atomic via temp file + replace) and `QueueFile.load(path: Path) -> QueueFile` (raises `ValueError` on a file that is not a queue file).
  - `queue_file_path(session: str) -> Path` = `SESSIONS_DIR / f"{session}.queue.json"` (import `SESSIONS_DIR` from `core.hc_engine` at call time so tests can monkeypatch it).
  - `default_session_name(now: datetime) -> str` = `queue-YYYYmmdd-HHMMSS` (valid for the `session_name` validator).

- [ ] **Step 1: Failing tests** — one per bullet above, with the exact labels and ladder contents; `test_best64_fallback` (rules dir with only `best64.rule`); `test_missing_rule_dropped`; `test_queue_file_roundtrip` (tmp path); `test_queue_file_rejects_other_json`; `test_step_keeps_only_attack_keys` (session_name, device, hash dropped).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_attack_queue.py -q -p no:cacheprovider` → FAIL (module missing).
- [ ] **Step 3: Implement** `core/attack_queue.py`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `feat(core): attack queue model, ladders and queue file`.

### Task 3: Queue runner

**Files:**
- Modify: `core/results.py` (`ResultRow.step: int | None = None`, in `to_dict`; `ResultCollector.step: int | None` attribute stamped on new rows; `ResultCollector.restore_rows(rows: list[dict])` re-adds saved rows, marking their entries done)
- Modify: `core/hc_engine.py`: `run_crack` reads `settings.get("outfile_suffix")` → outfile `cracked_<id><suffix>.txt`; records `self.last_outcome: str` = "finished" (rc 0), "exhausted" (rc 1), "stopped", "saved" (checkpointed), "failed" (anything else, and the early-return error paths).
- Modify: `core/crack_manager.py`: `run_queue(...)`
- Test: `tests/test_queue_runner.py`

**Interfaces:**
- Consumes: Task 2 (`QueueFile`, `queue_file_path`, `step_problem`, `default_session_name`).
- Produces: `CrackManager.run_queue(hash_value: str, m_value: str, settings: dict, steps: list[dict], on_output, on_done, on_results=None, on_step: Callable[[int, str, int], None] | None = None, start_index: int = 0, queue: QueueFile | None = None) -> None` — `on_step(index, state, cracked_in_step)`.

Behaviour (spec "Running a queue", "Potfile during a queue"):
- Refuse (message + `on_done`) when the resolved engine is John, when a step has a `step_problem` (message names the step number and problem), or when `queue_file_path(session)` already exists for a custom session name.
- Session: settings' `session_name` or `default_session_name(datetime.now())`.
- Potfile off: `settings["potfile_path"] = SESSIONS_DIR / f"{session}.pot"`, `disable_potfile` removed for the hashcat runs (kept for the pre-check: none); deleted when the queue ends unless saved.
- One collector; pre-check as in `run_crack`; all cracked → every step "skipped".
- Per step i: `collector.step = i + 1`; `on_step(i, "running", 0)`; settings merged with the step, `outfile_suffix = f"_s{i+1}"`; `hc_engine.run_crack` (blocking); tail outfile; post-run potfile check; cracked in step = rows with that step; then by `last_outcome`: finished/exhausted → "done", next (or remaining "skipped" when `all_cracked`); stopped → stop, rest "waiting"; failed → "failed", stop; saved → write `QueueFile` (rows, states, current = i, potfile) and stop.
- When the queue ends other than saved: remove the queue file and queue potfile. `_starting` cleared and `on_done` called once, at the very end.

- [ ] **Step 1: Failing tests** (fake `hc_engine.run_crack` that writes lines to the outfile and sets `last_outcome`; `SESSIONS_DIR`/`TEMP_DIR` monkeypatched to tmp):
  - `test_runs_steps_in_order_and_stamps_step` — 3 steps, step 2 cracks one entry → row `step == 2`, on_step sequence running/done ×3.
  - `test_stops_when_all_cracked` — step 1 cracks everything → steps 2, 3 "skipped", engine called once.
  - `test_stop_leaves_rest_waiting_and_cleans_up` — outcome "stopped" in step 2 → step 3 never runs, no queue file, no queue potfile, no `.restore` in tmp. [Focus 3]
  - `test_failed_step_ends_queue` — outcome "failed" → state "failed", next step not run. [Focus 4]
  - `test_save_writes_queue_file` — outcome "saved" in step 2 → `QueueFile.load` has current 1, states ["done", "running", "waiting"], rows with steps.
  - `test_potfile_off_uses_queue_potfile` — settings `disable_potfile` True → each run's settings have `potfile_path` under sessions dir and no `disable_potfile`; file removed at the end. [Focus 5]
  - `test_john_refused`, `test_step_problem_refused`, `test_existing_queue_name_refused`.
  - `test_each_step_own_outfile` — outfile suffixes `_s1`, `_s2`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_queue_runner.py -q -p no:cacheprovider` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; full unit suite green.
- [ ] **Step 5: Commit** `feat(core): run attack queues`.

### Task 4: Restore a queue

**Files:**
- Modify: `core/crack_manager.py`: `run_queue_restore(path: str, on_output, on_done, on_results=None, on_step=None) -> None`
- Test: `tests/test_queue_restore.py`

**Interfaces:**
- Consumes: Task 3 `run_queue(..., start_index, queue)`.
- Produces: `run_queue_restore` accepting a `.queue.json`, or a `.restore` whose `<session>.queue.json` sits next to it; `CrackManager.queue_for(path: str) -> QueueFile | None` for the API to tell queue restores from plain ones.

Behaviour: load the queue file; rebuild the collector from `hash_value`/settings and `restore_rows(rows)` (emitted at once with their steps); if the current step's `.restore` exists, resume it with `hc_engine.run_restore` (outfile from its argv), else run that step from the beginning and say "[*] Step N had not saved a position yet: it starts from the beginning."; then continue with the remaining steps exactly as `run_queue` does (same outcomes, same cleanup, same queue potfile).

- [ ] **Step 1: Failing tests:**
  - `test_restore_from_queue_file_without_restore` — saved queue, no `.restore` → current step runs from the start, then the rest. [Focus 1]
  - `test_restore_from_restore_file_resumes_step` — `.restore` + queue file → `run_restore` called for the step, then `run_crack` for the rest.
  - `test_restore_pasted_target_and_rows` — queue with `hash_value` text and two saved rows (steps 1, 2) → first `on_results` call has both rows with their steps; total from the pasted text. [Focus 2]
  - `test_restore_removes_queue_file_when_done`.
  - `test_queue_for_plain_restore_is_none`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_queue_restore.py -q -p no:cacheprovider` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; full unit suite green.
- [ ] **Step 5: Commit** `feat(core): restore attack queues`.

### Task 5: API for queues and ladders

**Files:**
- Modify: `ui/api_crack.py` (`start_queue(settings: dict, steps: list) -> dict`, `run_restore` routes queue restores, `queue_step` events), `ui/api.py` (`browse_restore_file` filter `("Shatter sessions (*.restore;*.queue.json)", "All Files (*.*)")`), `ui/api_config.py` (`get_ladders(wordlist: str | None) -> dict`, `save_ladder(name: str, steps: list, replace: bool) -> dict`, `delete_ladder(name: str) -> dict`; saved ladders under config key `ladders`), `ui/web/app.js` bridge methods.
- Test: `tests/test_api_queue.py`

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces:
  - Event `{"type": "queue_step", "data": {"index": int, "state": str, "cracked": int}}`; restore of a queue first emits `{"type": "queue_loaded", "data": {"steps": [...], "labels": [...], "states": [...], "cracked": [...]}}`.
  - Result row dicts gain `step`.
  - `get_ladders` → `{"ladders": [{"name", "builtin", "steps", "labels", "problems"}]}`, built-ins first, then saved in name order.
  - `save_ladder` with an existing name and `replace` False → error "exists" (the UI then asks); a built-in name is refused.
  - Bridge: `startQueue(settings, steps)`, `getLadders(wordlist)`, `saveLadder(name, steps, replace)`, `deleteLadder(name)`.

- [ ] **Step 1: Failing tests** for each produced item, with a mocked `CrackManager` like `tests/test_api_results.py`, plus `test_save_ladder_does_not_touch_other_config` (tmp config file keeps its other keys).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_api_queue.py -q -p no:cacheprovider` → FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** → PASS; full unit suite green.
- [ ] **Step 5: Commit** `feat(api): attack queue and ladders`.

### Task 6: Queue panel

**Files:**
- Modify: `ui/web/index.html`, `ui/web/shatter.css`, `ui/web/app.js`
- Test: `tests/js/run_app.mjs` + `tests/test_frontend.py` scenarios

**Interfaces:**
- Consumes: Task 5 bridge methods and events.
- Produces: `queue` state `{steps: [], states: [], cracked: []}`, persisted in `store` (localStorage backup + config key `queue`), functions `addToQueue()`, `removeStep(i)`, `moveStep(i, delta)`, `clearQueue()`, `loadLadder(name)`, `saveLadderAs()`, `renderQueue()`.

UI (spec sketch): panel "Queue" below the attack panel, hidden while empty except for the "Add to queue" button in the attack panel's footer; rows: number, label, state text ("waiting", "running", "done · N cracked", "skipped", "failed", "needs a wordlist"); up/down/remove buttons (hidden while running); header "Load ladder" menu (built-ins, a divider, saved ones each with a delete button) and "Save as…" (name prompt in an inline input, not `window.prompt`); Clear. Start button text "Start queue" when the queue has steps. Loading replaces the queue and toasts "Loaded <name> (replaced N steps)" when it replaced any. Results table source column shows "step N" for rows with a step. Restore of a queue fills the panel from `queue_loaded`.

- [ ] **Step 1: Failing scenarios:** `add_to_queue_appends_step`, `start_button_says_start_queue`, `empty_queue_starts_single_run` (startCrack calls `start_crack`, not `start_queue`), `queue_step_events_update_states`, `load_ladder_replaces_and_toasts`, `step_problem_shown`, `queue_locked_while_running`, `result_row_shows_step`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_frontend.py -q -p no:cacheprovider` → new ones FAIL.
- [ ] **Step 3: Implement.** `node --check ui/web/app.js`; CRLF kept.
- [ ] **Step 4: Run** → PASS. Visual check in headless Chrome (harness in the job tmp dir) at 1100×760: empty queue, 3 steps idle, running with states, ladder menu open. Fix what the screenshots show.
- [ ] **Step 5: Commit** `feat(ui): attack queue panel and ladders`.

### Task 7: Real-hashcat tests and docs

**Files:**
- Modify: `tests/test_integration_api.py`
- Modify: `README.md`, `docs/ROADMAP.md` (§4 done), `CHANGELOG.md`

- [ ] **Step 1: Integration tests** (real hashcat, temp potfile, temp sessions):
  - `test_queue_two_steps_real` — MD5 list of two: step 1 wordlist cracks one, step 2 mask `?d?d?d?d` cracks the other → rows with steps 1 and 2, final count 2 of 2, queue file gone.
  - `test_queue_potfile_off_real` — same with "Don't use the potfile": user potfile md5 unchanged, queue potfile gone. [Focus 5]
  - `test_queue_missing_wordlist_real` — step 1's wordlist deleted after queuing → state "failed", step 2 not run. [Focus 4]
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_integration_api.py -q -p no:cacheprovider -k queue` → PASS (record the potfile md5 before and after).
- [ ] **Step 3: Real window check** with the pywebview e2e script pattern: load "Common passwords with variations", start, see states change, Save & exit during a long mask step, Restore from the `.queue.json`.
- [ ] **Step 4: Docs** — README feature paragraph "Attack Queue"; ROADMAP §4 marked done with a pointer to the spec; CHANGELOG Unreleased "Added".
- [ ] **Step 5: Full suite and commit** `docs: attack queue`.
