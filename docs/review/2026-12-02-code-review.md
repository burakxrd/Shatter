# Shatter code review — 2026-12-02

Scope: the whole repository at `5ddda06` (branch `review/overhaul`), read by hand:
`core/`, `ui/` (Python bridge and `ui/web/`), `tests/`, packaging and CI config.
Linux (Arch, WebKitGTK, hashcat 8.1.0 with CUDA, john from the distro package) is
the test machine. The README says Windows and Linux are both supported.

Severity: **P0** breaks a core flow or loses data; **P1** wrong behaviour users will hit;
**P2** robustness, security hardening or Linux gaps; **P3** code quality.

"Verified" means it was reproduced on this machine, not only read.

---

## P0 — breaks core flows or loses data

### 1. A failed start leaves the app stuck in "already running" forever (verified)
`ui/api_crack.py` `run_crack` / `run_restore` / `run_benchmark` call
`mark_starting()` and then run `CrackManager.run_*` in a bare thread. Anything raised
inside (hashcat not configured, unknown engine, `_build_hashcat_cmd` errors) kills the
thread without calling `on_done`, so `CrackManager._starting` stays `True`.
Every later start answers `Engine is already running … starting=True` until restart.
Reproduced: start with no hashcat path, then start again.

### 2. Cracked passwords never reach the UI when "Disable Potfile" is on (verified)
`core/hc_event_parser.py` has no rule for hashcat's own `hash:password` result line, so
it becomes a `log` event, and `ui/web/app.js` `renderEvent` has no `case 'log'` —
the line is dropped. The only path that shows a password is the post-run potfile check
in `CrackManager._on_engine_done`, which is skipped when `disable_potfile` is set.
Integration test `test_md5_crack_emits_hash_cracked_or_password` fails for this reason.

### 3. Starting any crack deletes every saved checkpoint for that session name
`core/hc_engine.py` `_build_hashcat_cmd` globs `SESSIONS_DIR/{session}*.restore` and
unlinks all matches before each run. With the default name `shatter` this wipes
`shatter.restore`, `shatter1.restore`, … — the "numbered history so previous sessions
aren't lost" logic right below it can never keep anything. A user who checkpointed a
long run and then starts a quick test loses the checkpoint.

### 4. Integration tests delete the user's real potfiles
`tests/test_integration_api.py` calls `api.clear_potfile()` against the real
`tool_paths.hashcat_dir` / `jtr_dir`. Running the suite on a machine with a real
install wipes `hashcat.potfile` / `john.pot`.

### 5. Wrong password shown in the "cracked" reveal
`ui/web/app.js` `onCrackDone` matches potfile entries with
`e.hash.includes(targetHash) || targetHash.includes(e.hash)`. Any potfile hash that is
a substring of the target (or the reverse) is shown as the target's password.

---

## P1 — wrong behaviour users will hit

6. **`--show` results are not `$HEX` decoded** (`HashcatEngine._hashcat_show`).
   hashcat 8.1 writes any plain containing `:` as `$HEX[…]` (verified: `pa:ss` →
   `$HEX[70613a7373]`), so splitting the potfile on the last `:` is correct for hashcat,
   and `potfile_parser` already decodes `$HEX`. But `_hashcat_show` returns the raw
   `$HEX[…]` string to the UI. `line.strip()` in the potfile reader also drops trailing
   spaces that are part of a password.
7. **JtR potfile pre/post check never matches.** `JtrEngine._jtr_show` looks for the
   live-crack format `password (user)`, but `john --show` prints `user:password`.
8. **Wrong parser after switching engines.** `_make_output_callback` picks the parser
   from `running_engine_name` *before* the worker thread calls `_activate_engine`, so
   the first JtR run after a hashcat run is parsed with the hashcat parser (and back).
9. **`is_running` counts any hashcat/john process on the system** (`ManagedProcess.is_running`
   scans `psutil.process_iter`). A hashcat run in a terminal blocks the app; the
   integration "concurrent crack" tests are flaky because of it.
10. **`stream_process` calls `on_done` twice** when a second process is rejected
    (explicit call, then again in `finally`).
11. **Stop during "Starting…" is ignored.** `stop()` only acts on `_active_proc`;
    a stop pressed before the subprocess is stored is lost and the run starts anyway.
12. **`.cap` extraction requires JtR, other formats don't check for it** —
    `Api.extract_hash` has the condition inverted. `.cap` is parsed natively with scapy;
    `.zip`/`.rar`/… need JtR, and with `jtr_dir=None` they fail with
    `unsupported operand type(s) for /: 'NoneType' and 'str'`.
13. **Tool auto-discovery is dead code.** `tool_paths.configure()` (and so
    `find_hashcat`/`find_jtr`) is never called by the app; stale paths from another OS
    stay in `config.json` (seen on this machine: `C:\Users\…` on Linux).
14. **`warning` and `log` events are silently dropped** by the UI (no `case`), so tool-path
    warnings and every unrecognised hashcat line (errors such as "No hashes loaded")
    are invisible.
15. **`session_start` always renders "Hashcat v…"** — JtR and restore runs show
    "Hashcat vJtr Engine" / "Hashcat vRestore Mode".
16. **Start requires a hashcat path even for JtR** (`startCrack` checks `store.hcPath` only).
17. **Hashcat exit codes 3 (checkpoint quit) and 4 (runtime limit)** fall through to
    "exited with code N"; negative codes after a kill are reported as errors.

## P2 — robustness, security hardening, Linux gaps

18. **Option injection in hashcat/john argv.** Only `session_name`, `workload_profile`
    and `mask` are validated. `wordlist`, `wordlist2`, `rules`, `custom_charset_*`,
    `skip`, `limit`, `hwmon_temp_abort`, `device`, `attack_mode`, `m_value`,
    `hash_file_path` go straight into argv; a value starting with `-` becomes an option
    (e.g. `--outfile=…`, `--potfile-path=…`). JtR `--wordlist=` is concatenated.
    Values come from the local UI, so impact is limited, but the API is the trust boundary.
19. **`session_name` is used in file paths without validation** in `check_potfile` /
    `run_crack` (`TEMP_DIR / f"target_{session_id}.txt"`) — `../` escapes `temp/`.
20. **Zip-slip check uses a string prefix** (`_safe_extract_zip`): `/x/hashcat` accepts
    `/x/hashcat_evil/…`. Use `Path.is_relative_to`. The 7z paths have no check.
21. **Downloaded binaries are not verified** (no checksum/signature), only TLS.
22. **Linux potfile locations are wrong.** Distro hashcat writes
    `~/.local/share/hashcat/hashcat.potfile` (XDG); john uses `~/.john/john.pot`.
    `get_potfile` / `clear_potfile` look next to the binary (`/usr/bin`), so the
    Potfile tab is always empty on Linux and "clear" does nothing.
23. **Linux `*2john` scripts are not found.** Distro packages ship `office2john`,
    `pfx2john`, … without `.py`, or put the `.py` in `/usr/lib/john`; the extractor
    only looks for `<jtr_dir>/<name>.py`.
24. **`localStorage` threw on WebKitGTK and aborted init** — fixed in `5ddda06`.
25. **Device names go into `innerHTML`** (`loadDevices`); use `textContent`.
26. **`.gitignore` ignores `.github/` and `docs/`** while `.github/` is tracked — new
    workflow or template files are silently left out of commits.
27. **Dependencies are unpinned** (`requirements.txt`, `pyproject.toml`); the project
    classifier lists only Windows; CI runs 3.11/3.12 while the dev venv is 3.14.

## P3 — code quality

28. `ManagedProcess.stop/pause/resume/checkpoint` read `_active_proc` without the lock.
29. `CrackManager.set_tool_paths(None, …)` leaves the old `hashcat_exe` in place.
30. `last_session_info` / `checkpoint_crack` reach into private attributes of other
    objects (`hc_engine._last_session`, `_active_engine.process._active_proc`).
31. `DownloadMixin.download_hashcat` / `download_jtr` are copy-pasted.
32. `_engine_running_error` leaks internal debug state into a user-facing message.
33. The test suite has 8 failures on a machine with real hashcat (`test_integration_api.py`).

---

## Found while fixing (2026-12-02)

34. **JtR cracking is unreachable from the UI.** No control sends the `engine` setting,
    so every run uses hashcat; `JtrEngine.run_crack` is only reachable from tests.
    Not changed on this branch (needs a UI control — belongs to the redesign).
35. **A missing hashcat directory crashed `set_tool_paths`** (`iterdir` on a path that
    does not exist), so a stale path from another machine broke `Api()` and saving
    settings. Fixed.
36. **`.github/` was never committed** (it was in `.gitignore`), so the Tests workflow
    and the issue/PR templates never existed on GitHub. Fixed.
37. **The "Speed Test" ran hashcat's whole default benchmark set** — 65 modes in 8.x,
    over 8 minutes on an RTX 5060. Now MD5, SHA1, NTLM, SHA2-256. Fixed.
38. **Stop pressed right after Start could be lost**: pywebview runs each JS call on
    its own thread, so `stop_crack` could reach the backend before `start_crack`.
    Fixed in the frontend (Stop waits for the pending Start).

---

## Cloud review of PR #1 (ultrareview, 2026-12-02)

All ten findings were confirmed against the code and fixed with tests in
`tests/test_ultrareview_fixes.py`.

39. **Reinstalling hashcat deleted the portable potfile.** `_extract_7z` replaced
    the existing top-level folder; it now merges the archive into it.
40. **"Clear potfiles" could delete another install's potfile.** The candidates
    list fell through to the next existing file. `active_hashcat_potfile()` /
    `active_jtr_potfile()` now return the file the configured tool uses, even
    when it does not exist yet.
41. **A refused run overwrote a checkpoint's hash file and deleted its outfile.**
    The session is now picked (or refused) before any temp file is written.
42. **The outfile was named after the requested session, not the picked one**
    (`shatter` vs. `shatter1`), so two runs shared it. Temp files now follow the
    picked session; the pre-run `--show` uses its own scratch file.
43. **`--show` matched only lines that repeat the input hash**, so re-encoded
    modes (22000) were never reported. A single result line is accepted.
44. **Auto picked John when only the binary was on PATH, then failed to start.**
    John now runs from its binary's folder in that case.
45. **The app reported "not running" before the post-run report finished**,
    so a new Start could race the old `--show`. Busy until the report is done.
46. **A later John run or speed test reported the last hashcat session as saved.**
47. **The UI's Auto preview used only the saved paths.** The backend now reports
    which engines it can run.
48. **The John session-id rule was written out three times.** One helper.

---

## Windows test (2026-12-02, Windows 11, Python 3.14, hashcat 8.1.0, JtR 1.9.0-jumbo, RTX 5060)

Test-only portability fixes (no app change): the JtR command tests created a
fake `john` instead of `john.exe`; one test compared a path with `/`; the 7z
traversal test needs symlink rights (skipped without Developer Mode); and
`pytest` from the repo root collected John's own `test_*.py` files from the
downloaded `johntheripper/` folder (`testpaths = ["tests"]` in pyproject).

49. **Auto-discovery missed the app's own downloads.** `download_hashcat()`
    extracts to `hashcat/hashcat-<ver>/` and `download_jtr()` to
    `johntheripper/<archive dir>/run`, but the search only looked at
    `hashcat/` and `johntheripper/run`. Both are searched now (newest hashcat
    version first). Tests: `tests/test_tool_paths.py`.
50. **A freshly downloaded hashcat 8 never validated on Windows.** Its first
    `--version` builds `cache/module_options.dll.cache` and took ~30 s; the
    10 s timeout killed it before the cache was written, so every later
    validation timed out too and the download looked successful while no
    hashcat was configured. Timeout is now 120 s.
51. **The John download button could spin forever.** One busy flag covered
    both downloads, and it stayed set during the ~40 s first `hashcat
    --version` after the hashcat download. A John download clicked then was
    refused, but `downloadTool()` ignored the refusal, so the button never
    came back. Cancel was also hidden until the first progress event, and a
    single cancel flag stopped both tools. Now each tool has its own busy
    flag and cancel event, a refusal resets the button, and the progress row
    with Cancel shows on click. Tests: `tests/test_api_download.py`,
    `tests/test_frontend.py` (runs `app.js` in Node against a fake DOM;
    skipped without Node).
52. **"Password found" after Stop with the potfile disabled.** When a run
    ended without a live crack, `onCrackDone()` looked the hash up in the
    potfile and revealed any old entry as this run's result, ignoring
    "Don't use the potfile". It now skips that lookup when the setting is on.
    Stop (and stopping the speed test) also shows a toast, so it is visible
    with the event log closed. Tests: `tests/test_frontend.py`.

Open (not fixed in this PR, noted for the roadmap):

- **Missing tools are easy to miss.** With no hashcat/John, Settings only
  shows "Not found" in the path fields. A banner (and a reason on Start)
  would make it obvious.
- **Window behaviour (frameless window).** Resizing works only from the
  right and bottom edges; Windows 11 Snap Layouts never appear (Windows
  shows them only for a native maximize button); and the content stays
  880 px wide when maximized. Using the native frame would fix the first
  two; the width is a CSS choice (`.view { max-width: 880px }`).
- **Potfile entries can only be cleared all at once.** Deleting a single
  entry from the Potfile view would be useful.
53. **Restore did nothing under hashcat 8, yet reported success.** hashcat
    8's `--restore` only prints the command to resume and exits 0. Restore
    now reads the original argv from the `.restore` file (`restore_data_t`
    header, then argc lines) and re-runs it with `--restore-position`.
    Checked on the RTX 5060: the resumed run started at candidate
    741,797,462,016 instead of 0.
54. **Save & exit on Windows: honest report.** hashcat's console handler
    does not catch CTRL_BREAK, so Save & exit ends it with 0xC000013A
    (stdin `c`, CTRL_C and console input were tried; none worked). What
    survives is the position hashcat writes about once a minute. Shatter
    now reports that position ("Session saved at position N"), warns when
    none was written yet, and shows "Hashcat was interrupted." instead of
    the raw exit code. The same one-minute limit holds on Linux, where SIGINT
    also ends hashcat without saving (checked 2026-12-03 on the RTX 5060). Unnamed runs pass `--restore-disable`, so a Stop no
    longer leaves `hashcat.restore.<date>` files in the hashcat folder.
    Tests: `tests/test_restore_hc8.py`.
55. **Save & exit from the GUI read as "EXHAUSTED".** `os.kill(pid,
    CTRL_BREAK_EVENT)` needs a console; `Shatter.exe` and `pythonw` have
    none, so it failed with WinError 6, the fallback kill made hashcat exit
    1, and the log said the password was not found. The position hashcat had
    written was still kept and Restore resumed from it. The process now
    remembers a checkpoint request, so the exit reads "interrupted for Save
    & exit". The event log also showed "Restoring session" and "Restore
    file" twice (API and engine both printed them); the API copy is gone.

Open (noted during the [build] run):

- No elapsed-time display while cracking (only hashcat's ETA).
- The "Cracking stopped." toast appears only after hashcat has exited,
  which can take a moment.
- Rebuilding with `build.py` resets `dist/Shatter/temp/` (PyInstaller
  cleans the output folder), so tool paths are lost on every rebuild.
  Users who run the exe once are not affected.

The full list of open items from the Windows test, including the one-minute
limit of Save & exit on Windows, is in `docs/ROADMAP.md`, section 1, "Open
after the Windows test".

## Windows test, second batch (2026-12-04, Windows 11 Pro 26200, Python 3.14, hashcat 8.1.0, JtR 1.9.1-ce, RTX 5060)

`docs/WINDOWS_TEST.md`, steps 1–34, on `main` after PRs #2–#15, from source
and from the PyInstaller build. Fixes are on `fix/windows-batch-2`. The app
was driven through WebView2's remote debugging port (trusted mouse and key
input over CDP), native file dialogs through Win32 messages, and window
checks through Win32 hit-tests; results were read from the page, the log,
the files and the process list. Steps 1–34 pass with the fixes below.

56. **A hash list got a bogus potfile row on Windows.** hashcat prints
    notices such as `Hashfile 'C:\...\dump.txt': pwdump file format
    detected` on stdout during `--show`. The drive colon made the line parse
    as `account:hash:plain`, so a pwdump list showed an extra row with no
    account (Linux paths have no colon there, so the line was dropped).
    Both `--show` readers now skip lines starting with `Hashfile '`.
    Tests: `tests/test_engine_lists.py`; the two failing integration tests
    in `tests/test_integration_api.py` pass again.
57. **A downloaded tool did not count as set up until a restart.** After
    Download the page set the path but kept the availability it read at
    start: the missing-tools banner stayed and Auto never picked the new
    tool. The page now asks the backend again (`applyToolPaths`) when a
    download finishes. Test: `download_marks_tool_available`.
58. **Pause kept the last speed on screen.** A suspended hashcat prints no
    status, so the run panel showed 12 GH/s while paused. Pause now shows
    0 H/s; the first status after Resume brings the real value back. Test:
    `pause_shows_zero_speed`.
59. **The speed test never ended after a run that ended "Stopped".** The
    event log fires its done handler only when the status changes, and a
    speed test does not clear the log, so its final "Stopped" looked like a
    repeat: the button stayed on "Stop speed test" and `isBenchmarking`
    stayed true (blocking Restore and later speed tests). The status is
    forgotten when a speed test starts. Test:
    `speed_test_ends_after_a_stopped_run`.
60. **John showed `password:notes.txt:secret.zip::C:\...\secret.zip` as the
    password of a zip.** zip2john lines go on after the hash, `john --show`
    prints those fields behind the password, and `user:hash` lines counted
    none. They are now counted as for shadow lines (`line.count(":") - 1`,
    John's own field split). Not Windows-only: on Linux the path just has
    one colon less. Test: `tests/test_results_review_fixes.py`.
61. **Save & exit on a run without a session name ended it and kept
    nothing.** hashcat runs with `--restore-disable` then; the log said
    "interrupted for Save & exit" as if something was saved. Save & exit
    now leaves such a run going and says why. Both refusals (this one and
    "Nothing to save yet") also return their reason to the page, which shows
    it as a toast: they were only in the event log, which is closed by
    default. Tests: `tests/test_api_crack.py`,
    `tests/test_precise_checkpoint.py`, `refused_checkpoint_shows_toast`.

Also: `tests/test_potfile_delete.py` skips its symlink case where symlinks
need admin rights or Developer Mode, as `tests/test_downloader.py` does.

Open (noted, not fixed):

- A temperature abort ends with "Hashcat aborted (checkpoint or quit)."; the
  line above it names the temperature limit, but the summary is misleading.
- Stop on a resumed session deletes its checkpoint without asking (Stop
  means discard, as for a new named run). A long run resumed and stopped by
  mistake loses its saved place.
- The Command panel's Copy, pressed right after a settings change, can copy
  the previous command: the preview refreshes after a short delay.
- Settings keeps showing a saved tool path that no longer exists; only the
  banner says the tool is not set up.
- Checked through their preconditions, not by eye: Snap Layouts (the native
  maximize button answers HTMAXBUTTON) and High Contrast (forced-colors
  emulation in WebView2, not a real contrast theme).

## Windows test, third batch (2026-12-14, Windows 11 Pro 26200, Python 3.15, hashcat 8.1.0, JtR 1.9.1-ce, RTX 5060)

`docs/WINDOWS_TEST.md`, steps 1–54, on `main` after PRs #18–#23, from source
and from the PyInstaller build. Fixes are on `fix/windows-batch-3`. The app
was driven as in the second batch: WebView2's remote debugging port for the
page, Win32 messages for file dialogs and the window frame. The user's
potfiles, sessions and tool folders were backed up first and restored after.

62. **A CUDA SDK warning showed as a device.** Without the CUDA Toolkit
    hashcat prints `* Device #1: CUDA SDK Toolkit not installed or
    incorrectly installed.` in the shape of a device line; the event log's
    Device row listed it beside the GPU. A device line without memory or
    compute units is now an info message. Test:
    `tests/test_windows_batch3.py`.
63. **Save & exit right after Start ended the run and kept nothing.** On
    Windows Save & exit is CTRL_BREAK, which keeps only a `.restore` hashcat
    has already written; while hashcat was loading there was none, and the
    run panel stayed on "Saving...". When the checkpoint can only be the
    signal and hashcat has saved no position yet (no `.restore`, or one at
    `words_cur` 0), Save & exit is refused with "Nothing to save yet" and the
    run goes on. A queue is not refused: it saves its step, which starts
    over on Restore. Linux (the [c] key) is unchanged.
64. **A temperature abort read "Hashcat aborted (checkpoint or quit)."**
    (open item 10 of the second batch). Stop and Save & exit have their own
    messages, so exit code 2 now says "the GPU temperature limit (Settings)
    or a quit key". Checked by test, not by heating the GPU.
65. **Every Office hash was m=9400 and every PDF hash m=10400.** The
    detector now reads office2john's version (`*2010*` 9500, `*2013*` 9600)
    and pdf2john's revision (R 2 10400, 3/4 10500, 5 10600, 6 10700). Auto
    picks John for these, so only a Hashcat run was hit: hashcat refuses a
    Word 2013 hash as 9400 ("Token length exception") and cracked it as 9600.
66. **John's "Note:" line became the found password.** With no format John
    loads a 32-hex hash as LM and prints "Note: Passwords longer than 7
    split (property of the hash)"; the crack-line rule read it as
    `password (account)`, so the run ended with that sentence as the
    password and a results row. "Note: " lines are info.
67. **John did not get the detected format.** Detection says raw MD5,
    but a John run was started without `--format`, so John guessed (LM for
    32 hex digits) and found nothing. Fixed after the batch (2026-12-14,
    `fix/john-format`): `core/john_formats.py` maps the detected mode to
    John's name (each checked against `john --list=formats`, the raw ones by
    cracking a sample); a Format the user sets wins, and an unknown mode is
    left to John with a note. The page suggests hashcat when John is chosen
    by hand for a hash hashcat knows.
68. **Stop and Pause did not reach John's worker.** John's Windows build is a
    launcher chain: `john.exe` starts a process that starts
    `john-avx2-omp.exe` and exits. Stop killed `john.exe` only, so the worker
    kept a CPU busy after the run "stopped" and after the window closed;
    Pause left it cracking. Following the process tree was not enough (the
    middle process is gone). On Windows each run is now created suspended,
    put in a job object with KILL_ON_JOB_CLOSE and resumed: Stop terminates
    the job, Pause and Resume act on its members, and closing the job (at
    the end of the run or when Shatter exits) ends anything left. Checked in
    the app for John (pause, resume, Stop, window X) and for hashcat's Save &
    exit, which still saves its position. A stopped John run now says "John
    the Ripper was stopped." rather than "exited with code 1".
69. **The user's hashes went into `temp/shatter.log`.** The file handler took
    DEBUG from every logger, and name-that-hash logs each hash it identifies
    at DEBUG on the root logger, on every keystroke. The file takes INFO and
    up; `--debug` brings DEBUG back.
70. **A finished tool download sat at "Downloading... 22.0 / 22.0 MB (100%)"**
    for about 35 s while the archive was checked and unpacked. At 100% it
    reads "Downloaded 22.0 MB. Checking and unpacking...". Test:
    `download_complete_says_installing`.
71. **Deleting a session left `temp/show_<name>.txt`,** the hash list copy
    given to `hashcat --show`. It goes with the rest now.
72. **Extracting a .7z or .pdf said "'7z2john.pl' not found in ...\JtR\run"**
    although the script was there: John's Windows build ships the Perl
    scripts but no Perl. The error now says Perl was not found on PATH and
    how to get it.

Cloud review of PR #25: the job object is used under its own lock and a
closed job is never queried (a NULL handle means the caller's own job, so
Pause could have suspended Shatter); a pause that fails partway resumes what
it had suspended. Not changed: if the engine's own process exits while its
job keeps a worker, Pause still answers from the engine's process; John's
`john.exe` stays alive, so this does not happen today.

Also: the page names its icon, so WebView2 no longer requests
`/favicon.ico` and logs a 404; `tests/test_restore_hc8.py` uses raw strings
for Windows paths (Python 3.15 warns about `"\h"`); the scratch prune test
no longer fails while a Shatter is open on the machine.

Notes (not changed):

- Step 46: a potfile row's Copy copies the password only (its label says
  so); the checklist expected `hash:password`. The count shows all entries,
  not the filtered ones. Which is wanted is the developer's call.
- Step 50: a resumed `.restore` with an option outside the allow-list is
  refused as a whole, not run with the option dropped. Stricter than the
  checklist expected; the outfile case moved the file into `temp/` as
  described.
- Step 54 was checked by changing the pinned checksum in memory, not in a
  copy of the repository.

Open (noted, not fixed):

- A built exe runs `.py` *2john tools (office2john for .docx) with a system
  Python; without one, Office extraction fails in the build.
- `.7z` and `.pdf` extraction needs Perl on PATH (now said plainly, 72).
- With a saved tool path that points to a deleted folder, the tool button
  still says "Reinstall" (see open item 13 of the second batch).
- `build.py` ignores its arguments: `python build.py --help` starts a build.
- A checksum mismatch shows only the first 12 hex digits of each SHA-256.
- Not checked by eye: Win+Z itself (the maximize button answers
  HTMAXBUTTON) and a real contrast theme (forced-colors emulation).
