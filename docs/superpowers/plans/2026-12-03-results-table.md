# Results Table for Hash Lists Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every crack run fills a live results table (account, hash, password, source) for single hashes and hash lists, with usernames recognised automatically, potfile hits included, and copy/export.

**Architecture:** A list model (`core/hashlist.py`) reads the target once and prepares the engine's input file. A result collector (`core/results.py`) turns outfile lines, `--show` lines and John's live lines into de-duplicated rows. `CrackManager` owns one collector per run, tails the hashcat outfile on every status block, and hands new rows to the API, which emits one `result_rows` event. The UI renders a table (or the big reveal for one account).

**Tech Stack:** Python 3.11+, pywebview 6, hashcat 8.x, john 1.9.0-jumbo, pytest, vanilla JS (`app.js`, CRLF).

**Spec:** `docs/superpowers/specs/2026-12-03-results-table-design.md`

## Global Constraints

- hashcat outfile: `--outfile-format 1,2` (`hash[:salt]:plain`; empty password is `hash:`). Format 3 is `hex_plain` in hashcat 8 — never use it.
- Plains with `:` or non-printables arrive as `$HEX[..]`; decode with `core.potfile_parser.decode_hex_password`. Split outfile lines on the **last** `:`.
- The user's list file is never modified; prepared copies go to `TEMP_DIR`.
- A password is never shown next to a guessed account: unmatched hashes get rows without an account.
- Rows never vanish; export contains every row the table shows.
- "N of M": M = entries in the list; N never exceeds M.
- With "Don't use the potfile" (`disable_potfile`) on, no `--show` / `john --show` checks run.
- Linux and Windows; paths with spaces and non-ASCII; list files may have CRLF endings.
- `app.js` keeps CRLF line endings (edit with an LF↔CRLF round trip). New styles go in `ui/web/shatter.css` with existing tokens.
- Tests never touch the user's real potfiles (temp potfile paths, `tmp_path`).
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A list where some entries are already in the potfile and others crack in this run: each entry appears once, sources right, count right. → Task 4 `test_mixed_potfile_and_run_rows_once`.
2. Two accounts with the same NT hash (common in AD): both get a row with the same password. → Task 2 `test_shared_hash_gives_one_row_per_account`.
3. Password with `:`, spaces at the ends, or non-ASCII: decoded exactly; CSV quotes it. → Task 2 `test_hex_and_colon_passwords`, `test_csv_quotes`.
4. The outfile is read while hashcat is writing a line: a partial last line is not emitted until it is complete. → Task 4 `test_tail_skips_partial_line`.
5. A CRLF list file and a list with blank lines: detection and join still work, M counts only non-empty lines. → Task 1 `test_crlf_and_blank_lines`.

---

### Task 1: List model

**Files:**
- Create: `core/hashlist.py`
- Test: `tests/test_hashlist.py`

**Interfaces:**
- Produces:
  - `@dataclass Entry: line_no: int; account: str | None; hash: str` (`line_no` 1-based among non-empty lines).
  - `@dataclass HashList: kind: str  # "plain" | "user" | "pwdump" | "shadow"; entries: list[Entry]; needs_username: bool`
    - `HashList.find(hash_text: str) -> list[Entry]` — normalised lookup (hex-only hashes lowercased, others exact).
    - `HashList.by_account(account: str) -> list[Entry]`
    - `HashList.by_line(line_no: int) -> Entry | None`
    - `HashList.has_accounts -> bool` (property)
  - `load_hashlist(text: str, mode: str | None, usernames: str = "auto") -> HashList` — `usernames` is `"auto" | "yes" | "no"`.
  - `write_hashcat_input(hl: HashList, original: Path | None, dest: Path) -> Path` — returns the file hashcat should read: `original` unchanged for `plain` and `pwdump`; otherwise writes `account:hash` lines to `dest` and returns `dest`.
  - `write_john_input(hl: HashList, original: Path | None, dest: Path) -> Path` — for `plain`, writes `#<line_no>:<hash>` lines to `dest`; for `shadow`/`pwdump`/`user` returns `original` (or writes `account:hash` to `dest` when `original` is None).
  - `JOHN_LABEL = re.compile(r"^#(\d+)$")`

Detection rules (first 200 non-empty lines, all must agree, else `plain`):
- pwdump: `^[^:]+:\d+:[0-9A-Fa-f]{32}:[0-9A-Fa-f]{32}:::` — hash is the NT field for mode `1000`, the LM field for `3000`; `needs_username=False`.
- shadow: `^[^:]+:\$[^:]+:\d*:` — hash is field 2; `needs_username=True`.
- user: every line has a `:`, the part before the first `:` is **not** a
  hex string (so salted `hash:salt` lines stay `plain`), and the part after
  it looks like a hash on its own: hex of length 16/32/40/56/64/96/128, or
  starts with `$`. Modes whose hashes contain `:` (`_COLON_MODES = {"22000",
  "22001", "2500", "5500", "5600", "13100", "18200"}`) are never `user` in
  Auto. `needs_username=True`.
- `usernames="yes"` forces `user` (split on first `:`); `"no"` forces `plain`.

- [ ] **Step 1: Write the failing tests**

```python
from core.hashlist import load_hashlist, write_hashcat_input, write_john_input

PW = "admin:500:aad3b435b51404eeaad3b435b51404ee:8846F7EAEE8FB117AD06BDD830B7586C:::\n"

def test_plain_list():
    hl = load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99\n098f6bcd4621d373cade4e832627b4f6\n", "0")
    assert hl.kind == "plain" and len(hl.entries) == 2 and not hl.has_accounts

def test_pwdump_uses_nt_hash_lowercase_lookup():
    hl = load_hashlist(PW, "1000")
    assert hl.kind == "pwdump" and not hl.needs_username
    assert hl.find("8846f7eaee8fb117ad06bdd830b7586c")[0].account == "admin"

def test_user_hash_list():
    hl = load_hashlist("alice:5f4dcc3b5aa765d61d8327deb882cf99\n", "0")
    assert hl.kind == "user" and hl.needs_username and hl.entries[0].account == "alice"

def test_shadow():
    hl = load_hashlist("root:$6$salt$abc:19000:0:99999:7:::\n", "1800")
    assert hl.kind == "shadow" and hl.entries[0].hash == "$6$salt$abc"

def test_wpa_lines_are_never_user():
    hl = load_hashlist("WPA*02*aa*bb*cc*dd*ee*ff*01\n", "22000")
    assert hl.kind == "plain"

def test_salted_hash_is_not_user():
    assert load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99:somesalt\n", "10").kind == "plain"

def test_override_no():
    assert load_hashlist("alice:5f4d\n", "0", usernames="no").kind == "plain"

def test_crlf_and_blank_lines():
    hl = load_hashlist("alice:5f4dcc3b5aa765d61d8327deb882cf99\r\n\r\nbob:098f6bcd4621d373cade4e832627b4f6\r\n", "0")
    assert [e.account for e in hl.entries] == ["alice", "bob"] and hl.entries[1].line_no == 2

def test_hashcat_input_keeps_pwdump_file(tmp_path):
    orig = tmp_path / "dump.txt"; orig.write_text(PW)
    assert write_hashcat_input(load_hashlist(PW, "1000"), orig, tmp_path / "x.txt") == orig

def test_hashcat_input_normalises_shadow(tmp_path):
    hl = load_hashlist("root:$6$salt$abc:19000:0:99999:7:::\n", "1800")
    out = write_hashcat_input(hl, tmp_path / "shadow", tmp_path / "x.txt")
    assert out.read_text() == "root:$6$salt$abc\n"

def test_john_input_labels_plain_lists(tmp_path):
    hl = load_hashlist("aaa\nbbb\n", "0")
    out = write_john_input(hl, None, tmp_path / "j.txt")
    assert out.read_text() == "#1:aaa\n#2:bbb\n"
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_hashlist.py -q` — Expected: FAIL, `ModuleNotFoundError: core.hashlist`.
- [ ] **Step 3: Implement** `core/hashlist.py` per the Interfaces block. Use `text.splitlines()` (handles CRLF) and skip blank lines.
- [ ] **Step 4: Run** the same command — Expected: all pass.
- [ ] **Step 5: Commit** `feat(core): hash list model with username detection`.

---

### Task 2: Result collector and export

**Files:**
- Create: `core/results.py`
- Test: `tests/test_results.py`

**Interfaces:**
- Consumes: `HashList`, `Entry`, `JOHN_LABEL` (Task 1).
- Produces:
  - `@dataclass(frozen=True) ResultRow: account: str | None; hash: str; password: str; source: str  # "run" | "potfile"`; `ResultRow.to_dict() -> dict` with keys `account, hash, password, empty, source`.
  - `class ResultCollector(hl: HashList)`:
    - `add_outfile_lines(lines: list[str], source: str = "run") -> list[ResultRow]` — `hash:plain` lines.
    - `add_show_lines(lines: list[str], with_username: bool) -> list[ResultRow]` — `user:hash:plain` or `hash:plain`; source `potfile`; entries already cracked are skipped.
    - `add_john(label: str, plain: str, source: str) -> list[ResultRow]` — label `#N` → `by_line(N)`; `?` → row without account and with hash `""`; otherwise `by_account`.
    - `set_recovered(n: int) -> None` — hashcat's own count.
    - `rows -> list[ResultRow]` (property, in arrival order).
    - `summary() -> tuple[int, int]` — `(min(max(matched_entries, recovered), total), total)`.
    - `all_cracked -> bool` — every entry matched (never true from `recovered` alone).
  - `export_text(rows: list[ResultRow]) -> str` — `account:password` lines, or `hash:password` for rows without an account; trailing newline.
  - `export_csv(rows: list[ResultRow]) -> str` — header `account,hash,password,source`, `csv` module with `lineterminator="\n"`.

De-duplication: an entry yields at most one row; a hash with no matching entry yields at most one row per `(hash_as_written, password)`.

- [ ] **Step 1: Write the failing tests**

```python
from core.hashlist import load_hashlist
from core.results import ResultCollector, export_text, export_csv

NT = "8846f7eaee8fb117ad06bdd830b7586c"
DUMP = (f"admin:500:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"
        f"bob:1001:aad3b435b51404eeaad3b435b51404ee:{NT}:::\n"
        "eve:1002:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n")

def test_shared_hash_gives_one_row_per_account():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    rows = c.add_outfile_lines([f"{NT}:password"])
    assert sorted(r.account for r in rows) == ["admin", "bob"]

def test_repeated_lines_are_ignored():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    c.add_outfile_lines([f"{NT}:password"])
    assert c.add_outfile_lines([f"{NT}:password"]) == []

def test_empty_password_reported():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    (row,) = c.add_outfile_lines(["31d6cfe0d16ae931b73c59d7e0c089c0:"])
    assert row.password == "" and row.to_dict()["empty"] is True

def test_hex_and_colon_passwords():
    c = ResultCollector(load_hashlist("5f4dcc3b5aa765d61d8327deb882cf99\n", "0"))
    (row,) = c.add_outfile_lines(["5f4dcc3b5aa765d61d8327deb882cf99:$HEX[70613a737320]"])
    assert row.password == "pa:ss "

def test_show_rows_marked_potfile_and_not_doubled():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    c.add_outfile_lines([f"{NT}:password"])
    new = c.add_show_lines([f"admin:{NT}:password", "eve:31d6cfe0d16ae931b73c59d7e0c089c0:"], with_username=True)
    assert [(r.account, r.source) for r in new] == [("eve", "potfile")]
    assert c.summary() == (3, 3) and c.all_cracked

def test_unmatched_hash_row_has_no_account_and_count_capped():
    c = ResultCollector(load_hashlist("WPA*02*aa*bb*cc*dd*ee*ff*01\n", "22000"))
    (row,) = c.add_outfile_lines(["d2f0a1:001122:665544:MyWifi:hunter22"])
    assert row.account is None and row.hash == "d2f0a1:001122:665544:MyWifi"
    c.set_recovered(5)
    assert c.summary() == (1, 1) and not c.all_cracked

def test_john_label_maps_to_line():
    c = ResultCollector(load_hashlist("aaa\nbbb\n", "0"))
    (row,) = c.add_john("#2", "secret", "run")
    assert row.hash == "bbb"

def test_export_text_and_csv_quotes():
    c = ResultCollector(load_hashlist(DUMP, "1000"))
    c.add_outfile_lines([f"{NT}:$HEX[612c62]"])
    assert export_text(c.rows) == "admin:a,b\nbob:a,b\n"
    assert export_csv(c.rows).splitlines()[1] == f'admin,{NT},"a,b",run'
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_results.py -q` — Expected: FAIL, `ModuleNotFoundError: core.results`.
- [ ] **Step 3: Implement** `core/results.py` per the Interfaces block.
- [ ] **Step 4: Run** — Expected: all pass.
- [ ] **Step 5: Commit** `feat(core): result collector with text and CSV export`.

---

### Task 3: Engines read and write lists

**Files:**
- Modify: `core/hc_engine.py` (`_build_hashcat_cmd`, `run_crack`, `check_potfile`, `_hashcat_show`, `run_restore`)
- Modify: `core/jtr_engine.py` (`run_crack`, `check_potfile`, `_jtr_show`)
- Test: `tests/test_engine_lists.py`; update `tests/test_engine.py`, `tests/test_potfile.py` where they assert format `2` or single-password `--show`.

**Interfaces:**
- Consumes: `load_hashlist`, `write_hashcat_input`, `write_john_input` (Task 1).
- Produces:
  - `HashcatEngine.prepare_input(hash_value: str, m_value: str, settings: dict) -> HashList` — loads the list from `settings["hash_file_path"]` or `hash_value` (`settings.get("usernames", "auto")`), stores `self.last_hashlist`. Called by `run_crack` after the session is accepted; writes the hashcat input via `write_hashcat_input(hl, original, TEMP_DIR / f"list_{file_id}.txt")` (pasted text goes first to `last_hash_file` as today).
  - `_build_hashcat_cmd` adds `--outfile-format 1,2` (was `2`) and `--username` when `settings.get("_needs_username")` is true (set by `prepare_input`).
  - `HashcatEngine.show_lines(hash_file: Path, mode: str, with_username: bool, potfile_path: str | None) -> list[str]` — raw non-empty stdout lines of `hashcat --show [--username] -m mode file`.
  - `HashcatEngine.restore_hash_file(restore_file: Path) -> Path | None` — the first positional argument after the options in the restore argv (`read_restore_file`), skipping option values.
  - `JtrEngine.prepare_input(hash_value, jtr_format, settings) -> HashList` (same role; John input via `write_john_input`, file `TEMP_DIR / f"jtr_list_{session}.txt"`), stores `self.last_hashlist` and `self.last_input`.
  - `JtrEngine.show_lines(hash_file: Path, jtr_format: str | None, settings: dict) -> list[str]` — `label:plain` lines, summary line dropped; uses the scratch `--pot` when `disable_potfile`.
  - `check_potfile` on both engines keeps its signature for single values but is no longer used by `CrackManager` (Task 4 uses `show_lines`); remove it from `BaseEngine` if nothing else calls it.

- [ ] **Step 1: Write the failing tests** (mock `process.run_quiet` / `_run_hashcat` as the existing `tests/test_engine.py` does):

```python
def test_cmd_uses_outfile_format_1_2(engine): ...
    # cmd[cmd.index("--outfile-format") + 1] == "1,2"
def test_username_flag_for_user_lists(engine, tmp_path): ...
    # run_crack("alice:5f4d...", "0", settings) -> "--username" in cmd, list file holds "alice:5f4d..."
def test_pwdump_file_passed_unchanged(engine, tmp_path): ...
    # settings["hash_file_path"] = dump.txt -> dump.txt is the hash argument, no "--username"
def test_show_lines_with_username(engine): ...
    # run_quiet stdout "admin:8846...:password\n\n" -> ["admin:8846...:password"], "--username" in cmd
def test_restore_hash_file_is_first_positional(tmp_path): ...
    # argv [hashcat, -m, 0, -a, 3, --session, s, --outfile, o, list.txt, ?d?d] -> list.txt
def test_john_plain_list_is_labelled(jtr_engine, tmp_path): ...
    # run_crack("aaa\nbbb", None, {}) -> john argv ends with jtr_list_shatter_jtr.txt containing "#1:aaa\n#2:bbb\n"
```

Write each with real assertions as commented.

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_engine_lists.py -q` — Expected: FAIL (format `2`, missing methods).
- [ ] **Step 3: Implement** the Interfaces block. `run_restore` stores `self.last_hashlist` from `restore_hash_file` when the file exists, else `None`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q --ignore=tests/test_integration_api.py` — Expected: all pass (update old assertions on format `2` and single-password `--show` to the new behaviour).
- [ ] **Step 5: Commit** `feat(engines): pass hash lists with usernames and read results per hash`.

---

### Task 4: CrackManager collects and streams rows

**Files:**
- Modify: `core/crack_manager.py` (`run_crack`, `run_restore`, `_on_engine_done`; remove `password_found_line`, `mark_cracked`, `_cracked_live`)
- Test: `tests/test_crack_manager_results.py`; update tests that use `password_found_line` / "✅  PASSWORD".

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `CrackManager.run_crack(hash_value, m_value, settings, on_output, on_done, on_results: Callable[[list[ResultRow], tuple[int, int]], None] = lambda r, s: None) -> None`
  - `CrackManager.run_restore(session_name, restore_file_path, on_output, on_done, on_results=...)`
  - `CrackManager.last_results -> list[ResultRow]` (rows of the last run; kept until the next run starts).
  - `CrackManager.tail_outfile() -> None` — reads new complete lines from `hc_engine.last_outfile` from the stored byte offset; feeds `add_outfile_lines`; calls `on_results` when there are new rows.

Behaviour:
- Pre-run (potfile not disabled): `show_lines` on the prepared input → `add_show_lines` → `on_results`. If `collector.all_cracked`, print `"[+] All {M} already cracked (from the potfile).\n"` plus the existing hint line, call `on_done`, skip the engine.
- Live, hashcat: `on_output` is wrapped; a line matching `^Recovered\.*:\s*(\d+)/` calls `set_recovered` and `tail_outfile()` (status blocks every 2 s).
- Live, John: the wrapper matches John's crack line with the regex used by `_h_cracked` in `core/jtr_event_parser.py` (import it, do not copy it) and calls `add_john(label, plain, "run")`.
- Post-run, inside the existing `try/finally` (busy until done): final `tail_outfile()`; then, unless the potfile is disabled, `show_lines` → `add_show_lines`; emit remaining rows.
- Restore: collector from `hc_engine.last_hashlist` (a `plain` list of nothing when `None`, rows then have no accounts); outfile from `restore_outfile`.

- [ ] **Step 1: Write the failing tests** (engines mocked; outfile is a real temp file):

```python
def test_rows_stream_on_recovered_lines(mgr, tmp_path): ...
    # outfile gets "<nt>:password\n"; wrapped on_output("Recovered........: 1/3 (33.33%) Digests") -> on_results called once with 2 rows
def test_tail_skips_partial_line(mgr, tmp_path): ...
    # outfile "<md5>:pass" (no newline) -> tail emits nothing; append "\n" -> one row
def test_mixed_potfile_and_run_rows_once(mgr, tmp_path): ...
    # pre-run show: eve; run outfile: admin's hash; post-run show: admin+bob+eve -> rows admin(run), bob(run), eve(potfile) exactly once, summary (3, 3)
def test_all_cracked_skips_engine(mgr): ...
    # show_lines covers every entry -> engine.run_crack not called, on_done called, "All 3 already cracked" printed
def test_potfile_disabled_runs_no_show(mgr): ...
    # disable_potfile -> show_lines never called
def test_john_live_label_row(mgr): ...
    # wrapped on_output("secret           (#2)") -> row hash "bbb"
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_crack_manager_results.py -q` — Expected: FAIL.
- [ ] **Step 3: Implement** per Interfaces and Behaviour.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q --ignore=tests/test_integration_api.py` — Expected: all pass.
- [ ] **Step 5: Commit** `feat(core): stream result rows from hashcat and John runs`.

---

### Task 5: API events and export

**Files:**
- Modify: `ui/api_crack.py` (`run_crack`, `run_restore`, `_make_output_callback`), `ui/api.py` (new `export_results`)
- Modify: `core/hc_event_parser.py`, `core/jtr_event_parser.py` (drop the `✅  PASSWORD` rules and `hash_cracked` "Session Result"; John's live crack line becomes a plain `log` event, since rows now come from the collector)
- Test: `tests/test_api_results.py`; update `tests/test_api_crack.py`, parser tests.

**Interfaces:**
- Consumes: Task 4 `on_results`, `last_results`; Task 2 `export_text`, `export_csv`.
- Produces:
  - Event `{"type": "result_rows", "data": {"rows": [row.to_dict()...], "cracked": N, "total": M, "accounts": bool}}` — `accounts` true when the list has accounts.
  - `Api.export_results(fmt: str) -> dict` — `fmt` in `{"text", "csv"}`; opens `create_file_dialog(webview.SAVE_DIALOG, save_filename="shatter-results.txt"|".csv")`, writes UTF-8 (CSV with BOM `utf-8-sig` so Excel shows non-ASCII), returns `_ok({"path": p})`, `_ok({"cancelled": True})`, or `_err(...)` when there are no rows.
  - `Api.results_text() -> dict` — `_ok({"text": export_text(last_results)})` for Copy all.

- [ ] **Step 1: Write the failing tests**: `test_result_rows_event_shape`, `test_export_csv_writes_bom_and_rows` (mock `_window.create_file_dialog` to return a tmp path), `test_export_without_rows_errors`, `test_results_text`.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_api_results.py -q` — Expected: FAIL.
- [ ] **Step 3: Implement** per Interfaces; update `ui/web/app.js` bridge: `exportResults(fmt)`, `resultsText()` (two one-line methods; the UI uses them in Task 6).
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q --ignore=tests/test_integration_api.py` — Expected: all pass.
- [ ] **Step 5: Commit** `feat(api): result_rows event and results export`.

---

### Task 6: UI — results table and growing hash field

**Files:**
- Modify: `ui/web/index.html` (results block in the run panel; hash `<input>` → `<textarea rows="1">`; "Usernames in list: Auto / Yes / No" seg control in the target panel, hidden unless the content has more than one line or a hash file is set)
- Modify: `ui/web/app.js` (`renderEvent` case `result_rows`; `showResults`; filter; Copy all; Export menu; `onCrackDone` drops the JS potfile lookup; `store` saves `usernames`; auto-grow)
- Modify: `ui/web/shatter.css`
- Test: `tests/test_frontend.py` (Node fake-DOM harness `tests/js/run_app.mjs`, added on Windows)

**Interfaces:**
- Consumes: Task 5 event and bridge methods. Settings key `usernames` (`"auto"|"yes"|"no"`) sent with the crack settings.
- Produces (JS): `showResults(data)`, `renderResultRows()`, `copyAllResults()`, `exportResults(fmt)`, `autoGrowHash()`.

Behaviour (from the spec, UI section):
- `total` = 1 and one row: the existing big reveal (`showResult(password)`; `(empty)` shown for empty, Copy copies `""`).
- Otherwise the table: header "Results — N of M cracked", filter input, Copy all, Export ▾ (Text, CSV); columns Account (hidden when `accounts` false), Hash (middle-ellipsis, full value in `title`), Password (`(empty)` in a muted style), Source, copy button. Newest rows on top. Visible from the first row, during and after the run; cleared when a new run starts.
- Hash field: one line by default; when the value has a newline it grows up to 8 lines (`rows` = min(lines, 8), then scrolls); back to one line when one line is left. Enter does not insert a newline (keeps today's behaviour); paste does.
- All row text set with `textContent` (no `innerHTML` with result data).

- [ ] **Step 1: Write the failing tests** in `tests/test_frontend.py` via the Node harness: `test_result_rows_render_table` (two rows → two `<tr>` in `#results-body`, header text "2 of 3 cracked"), `test_single_row_uses_reveal`, `test_filter_hides_rows`, `test_hash_field_grows_on_paste`, `test_password_html_is_not_parsed` (password `<b>x</b>` rendered as text).
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_frontend.py -q` — Expected: FAIL.
- [ ] **Step 3: Implement**; keep CRLF in `app.js`; `node --check ui/web/app.js`.
- [ ] **Step 4: Run** `.venv/bin/python -m pytest -q --ignore=tests/test_integration_api.py` — Expected: all pass. Then render the run panel in headless Chrome with stub events (empty, 1 row, 40 rows with accounts, filter active) and look at each screenshot at 1100×760.
- [ ] **Step 5: Commit** `feat(ui): results table, export and multi-line hash field`.

---

### Task 7: Real-engine verification and docs

**Files:**
- Modify: `tests/test_integration_api.py` (temp potfile via `potfile_path` setting, as existing tests do)
- Modify: `README.md` (results table, list formats), `docs/ROADMAP.md` (sections 2 and 3 done), `CHANGELOG.md`

- [ ] **Step 1: Write the failing integration tests** (real hashcat, `-m 1000`, wordlist `["password", ""]`):
  - `test_pwdump_list_rows_with_accounts`: admin, bob (same NT) and eve (empty) → 3 rows, accounts set, eve empty.
  - `test_user_hash_list_md5`: `alice:<md5 password>` → row account alice.
  - `test_second_run_reports_potfile_rows`: same list again with the potfile on → run skipped, 3 rows source `potfile`.
  - `test_disabled_potfile_cracks_again`: rows source `run`.
  - `test_john_plain_list_rows_have_hashes` (skip if john missing): two raw-md5 hashes, `--format=raw-md5` → rows with hashes.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_integration_api.py -q` — Expected: new tests FAIL only if something in Tasks 1–6 is wrong; fix the cause (systematic-debugging), not the test.
- [ ] **Step 3: Run** the full suite `.venv/bin/python -m pytest -q -p no:cacheprovider` — Expected: all pass; the real potfile's md5sum is unchanged before/after.
- [ ] **Step 4: Run the app** (`shatter.pyw`) with an isolated `HOME`, crack the pwdump list, check the table, Copy all, Export CSV; screenshot.
- [ ] **Step 5: Update docs and commit** `docs: results table for hash lists`.
