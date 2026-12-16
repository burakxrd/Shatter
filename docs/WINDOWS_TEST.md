# Windows test instructions

This file is written for a Claude Code session running on the Windows side
of the developer's dual-boot laptop. The developer starts that session and
says something like "follow docs/WINDOWS_TEST.md". Read the whole file
before you do anything.

## Context

- Repo: `burakxrd/Shatter`. This is the **third Windows batch**, the last
  check before the v1.0.0 tag. The second batch tested `main` up to PR #15
  (its fixes are PR #17). Since then PRs #18–#23 were merged, built and
  tested on Linux only: a new look, wordlist downloads, the pre-release
  bug, UI/UX and security passes, and pinned tool downloads. The CI runs
  the suite on Windows and checks that the packaged `Shatter.exe` starts,
  but nobody has clicked through them on Windows. Test `main` as it is now.
- Shatter is a pywebview desktop GUI for hashcat and John the Ripper. On
  Windows it uses WebView2. Entry point: `shatter.pyw`. Portable build:
  `python build.py` (PyInstaller, `shatter.spec`, output `dist/Shatter/`).
- Hardware: Intel CPU + RTX 5060 laptop GPU. Native Windows, so the GPU is
  available.
- Your job: run the new steps (35 onwards) first, then the earlier steps
  as a regression pass, and fix what is broken on a branch of its own (see
  Rules). The highest risk is step 35: the page now has a Content Security
  Policy, and a wrong one leaves the window blank.

Background docs: `Shatter-private/docs/review/2026-12-02-code-review.md`
(findings 1–61, in the private notes repo), `docs/ROADMAP.md`, `PRODUCT.md`, `DESIGN.md`,
`CHANGELOG.md` (what each PR changed).

## Rules

- Reply to the developer in Turkish, short and plain. If the caveman skill
  is installed in that session, use it for chat only. Code, commits and
  docs stay in normal English prose.
- Fixes go on a new branch `fix/windows-batch-3` from `main`, opened as a
  PR. Never push to `main`, never merge the PR: the merge is the
  developer's call.
- Every bug fix gets a test that fails first (TDD), then the full suite.
- Commit messages end with
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Never kill processes by name (`taskkill /IM hashcat.exe`,
  `Stop-Process -Name`): the developer may have their own runs. Kill only
  PIDs you started and checked.
- Do not delete or overwrite the developer's potfiles, `temp/config.json`
  or session files. If a test needs a clean state, back the file up first
  and restore it afterwards, and say so.
- Keep the developer's personal details out of anything sent outside the
  machine.

## Who does what

You cannot click in the WebView2 window. Split the work:

- **You:** setup, the automated suite, backend checks through Python
  scripts that call `ui.api.Api` / `core` directly, reading
  `temp/shatter.log`, checking processes and files, fixing bugs.
- **The developer:** the clicks in the app window. Give them one step at a
  time from the checklist below, say exactly what to click and what they
  should see, then check the result yourself (log, processes, files) before
  marking the step.

## 1. Setup

PowerShell, in the repo folder:

```powershell
git fetch origin
git switch main
git pull
py -3 --version            # 3.11+; note the version
py -3 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt pytest pyinstaller
```

Check the tools:

- hashcat: is there a `hashcat\hashcat-*\hashcat.exe` folder in the repo, or
  a path in `temp/config.json` (`hc_path`)? If none, step 2 of the checklist
  installs it through the app.
- John: same, `jtr_path`. John on Windows is the jumbo build with
  `run\john.exe`.
- GPU: `nvidia-smi` should list the RTX 5060.

Back up before you start and say where you put them:
`temp/config.json`, `hashcat\*\hashcat.potfile`, `john\run\john.pot` (if they exist),
and `temp/sessions/` (if it exists).

## 2. Automated suite

```powershell
.venv\Scripts\python -m pytest -q -p no:cacheprovider
```

On Linux: 687 passed (Node is needed for the page-script tests in
`tests/test_frontend.py`; without it they are skipped). Integration tests (`tests/test_integration_api.py`)
use the real hashcat and need it configured. They mock the potfile
location to a temp folder, so they never touch the real potfile; check
that this still holds on Windows (hash the real potfile before and after).

Every failure is a finding: decide whether it is a Windows bug in the app
or a test that assumes Linux (paths with `/`, `john` without `.exe`,
signals). Fix the app in the first case, make the test portable in the
second.

## 3. Checklist

Run it from source first (`.venv\Scripts\python shatter.pyw`), then the
items marked **[build]** again from `dist\Shatter\Shatter.exe` after
`.venv\Scripts\python build.py`.

Test hashes:
- MD5 of `password`: `5f4dcc3b5aa765d61d8327deb882cf99` (mode 0).
- A small wordlist: create `temp\wl.txt` with ~20 lines, `password` among
  them.
- Long run for Stop / Pause / Save & exit: MD5 of a 9-character password
  with a mask attack `?a?a?a?a?a?a?a?a?a` (it will not finish).

| # | Step | Expect | Code to read on failure |
|---|---|---|---|
| 1 | Start with no tools configured (rename the tool folders or use a copy of the repo) | Settings explains what is missing; no crash. A hashcat in `C:\hashcat` or `C:\Tools\hashcat` is **not** found on its own any more (Program Files still is): expected | `core/tool_paths.py`, `ui/api_config.py` |
| 2 | Settings → Download hashcat, then John | hashcat 8.1.0 and John 1.9.1-ce install (pinned); the log says "Installing hashcat 8.1.0" and has a SHA-256 line per download; paths filled in | `core/downloader.py` `PINNED`, `ui/api_download.py` |
| 3 | Download again (reinstall) with a line in that hashcat's `hashcat.potfile` | Potfile still there afterwards (finding 39) | `core/downloader.py` `_merge_into` |
| 4 | Cancel a download halfway | No half-extracted folder, no `.extract_tmp` left | `core/downloader.py` |
| 5 | Crack the MD5 with the wordlist **[build]** | Password shown in the result panel; Copy puts it on the clipboard | `core/hc_engine.py`, `core/hc_event_parser.py` |
| 6 | Same again | "Already cracked (from potfile)" | `HashcatEngine.check_potfile` |
| 7 | Settings → "Don't use the potfile", crack again | Password shown again | `--potfile-disable` + outfile |
| 8 | Mask run, Stop within the first second **[build]** | Message says stopped (not EXHAUSTED); no `hashcat.exe` of this run left (check by PID); Start works again at once | `core/process.py` stop, `_hashcat_exit_message`, `ui/web/js/run.js` stopCrack |
| 9 | Mask run, Pause, wait, Resume | Speed drops to 0 and comes back; status stays right | `core/process.py` pause/resume (psutil suspend) |
| 10 | Mask run with session name `job`, Save & exit | `temp/sessions/job.restore` kept; log says session saved | `ManagedProcess.checkpoint` (CTRL_BREAK_EVENT), `ui/api_crack.py` |
| 11 | Saved sessions → Resume on `job` (Open file… → `job.restore` also works) | Run resumes from the saved progress | `CrackManager.run_restore` |
| 12 | Start a new run with session name `job` while `job.restore` exists | Refused with "already has a checkpoint"; `temp/target_job.txt` and `temp/cracked_job.txt` unchanged (finding 41) | `HashcatEngine.run_crack` |
| 13 | Named session, Stop | Its new `.restore` is removed; same name starts again | `run_crack` stop branch |
| 14 | Speed test, and Stop during the speed test | Results for MD5, SHA1, NTLM, SHA2-256; Stop ends it | `run_benchmark` |
| 15 | Device list | RTX 5060 listed | `api_crack` devices |
| 16 | Temperature abort set to 50 °C on a mask run | Run stops on temperature | `--hwmon-temp-abort` |
| 17 | Extract from a password-protected `.zip` and a `.docx`, Engine = Auto | Hash extracted, Auto picks John, password cracked | `core/extractor.py`, `CrackManager.resolve_engine` |
| 18 | Potfile view, then Clear | Lists hashcat and John entries; Clear removes only the configured tools' potfiles (restore from the backup afterwards) | `tool_paths.active_*_potfile`, `ui/api.py` |
| 19 | Window: drag, resize from all four edges and corners, maximize, Win+Z (Snap Layouts), close with the title bar's X while a run is going | Dark title bar; Snap Layouts appear; tables widen to 1280 px when maximized, forms stay 880 px; no orphan process (check the PID) | `shatter.pyw`, `ui/window_theme.py`, `Api.on_closing` in `ui/api.py` |
| 20 | Repeat 5 with the wordlist and hash file in `C:\Users\<user>\Çalışma Klasörü\` | Works with spaces and non-ASCII letters | `core/sanitizer.py` `require("path")` |
| 21 | Paste `5f4dcc3b5aa765d61d8327deb882cf99`, click the NTLM chip, clear, paste it again; then load a list of `user:hash` lines | Chips show MD5/NTLM/MD4…; NTLM comes first the second time; the list is detected from its first lines | `core/detector.py` `detect_target`, `temp/mode_choices.json` |

### Since the first batch (PRs #2–#15)

| # | Step | Expect | Code to read on failure |
|---|---|---|---|
| 22 | Load a list of 3–5 `user:hash` lines (one with `password`), crack it **[build]** | The results table lists each account; filter and Copy work | `ui/web/js/results.js`, `CrackManager.last_results` |
| 23 | Add two steps to the attack queue (wordlist, then a short mask), start, then Save & exit during step 2; resume it from Saved sessions | Step states update; the queue resumes at step 2 | `core/attack_queue.py`, `ui/api.py` `start_queue` |
| 24 | Attack profiles: Measure speed, then Use "Quick check" | Times appear for each profile; Use loads the queue | `core/estimate.py`, `ui/web/js/profiles.js` |
| 25 | Command preview: Explain, Copy, then run that command in PowerShell | The command is valid PowerShell (paths quoted) and runs | `core/command_preview.py` |
| 26 | Saved sessions view: Resume, then delete a session (two clicks) | Rows show mode, attack and progress; delete removes `.restore` and the session's files | `core/sessions.py`, `ui/web/js/sessions.js` |
| 27 | Save & exit on a mask run with a session name; note the run panel's "Last saved" before and after a minute | "Last saved" counts up ("Not yet", then "N s ago"); Save & exit keeps the position hashcat last wrote (Windows uses CTRL_BREAK, so up to a minute is lost: expected) | `ManagedProcess.checkpoint`, `HashcatEngine.checkpoint_age` |
| 28 | Save & exit right after Start, before hashcat runs | "Nothing to save yet" warning; the panel does not say "Saving…" | `ui/api_crack.py` `checkpoint_crack` |
| 29 | Set the engine to Hashcat with no hashcat configured (rename the folder) | A banner on the Crack view names what is missing; Start gives the same reason | `missingToolReason` in `ui/web/js/target.js` |
| 30 | Potfile view: Delete one row (two clicks); try again while a run is going | The row goes, the other lines stay (diff against the backup); refused while running | `remove_potfile_entry` in `core/potfile_parser.py` |
| 31 | Run panel during a run: watch the elapsed time, Pause for 10 s, Resume; then Stop | The clock holds while paused; Stop shows "Stopping…" at once | `ui/web/js/results.js` `setElapsedClock` |
| 32 | Settings checkboxes in the normal theme, then with a High Contrast theme (Settings → Accessibility → Contrast themes) | Drawn boxes match the dark theme; in High Contrast a checked box is clearly different from an unchecked one; number fields' spin buttons are visible | `.check input` in `ui/web/shatter.css` |
| 33 | `build.py` twice, with tool paths saved and hashcat downloaded into `dist\Shatter\hashcat\` | After the second build, `dist\Shatter\temp\config.json`, `temp\sessions\` and `dist\Shatter\hashcat\` are still there; no `dist\.shatter-kept` left | `keep_user_data` in `build.py` |
| 34 | `build.py --package`, unzip `dist\Shatter-*-windows-x64.zip` into a new folder (with a space in its path), run it | Starts with the Shatter icon in the taskbar and Alt+Tab; data goes to that folder's `temp\`; `SHA256SUMS` matches (`Get-FileHash`) | `shatter.spec`, `build.py`, `assets/Shatter.ico` |

### New since the second batch (PRs #18–#23)

| # | Step | Expect | Code to read on failure |
|---|---|---|---|
| 35 | Start from source, then the build **[build]**; open DevTools if you can (or check the log) | The page renders (not blank); no CSP errors; buttons respond (they use inline handlers) | the CSP `<meta>` in `ui/web/index.html` (needs `'unsafe-inline'` and `'unsafe-eval'`) |
| 36 | Look over every view: Crack, Saved sessions, Potfile, Settings | Ember colours, sticky action bar at the bottom of Crack; nothing cut off at 1280 × 800 and when maximized | `ui/web/shatter.css`, `DESIGN.md` |
| 37 | Crack the MD5, then look at the result card and press Start again without Dismiss **[build]** | Card shows the password with "account · hash" under it; Start stays visible and starts a new run | `showResult` in `ui/web/js/results.js`, `setRunUI` |
| 38 | Mask run of 4 lower-case letters on a hash that is not in it (e.g. MD5 of `password`, `?l?l?l?l`) | Ends with a "No password found" card ("Every candidate was tried in …"), not a toast that says cracked | `onCrackDone` in `ui/web/js/run.js`, `CrackManager.last_outcome` |
| 39 | Same with Settings → Limit = 1000 | Card says only the Skip / Limit range was tried | `showNotFound` |
| 40 | Load a 3-hash list where all are already in the potfile | "Already cracked (from the potfile)"; toast says "3 of 3 cracked", not "before the run ended" | `run_crack` potfile early return |
| 41 | Ctrl+Enter on the Crack view; Escape with the log open | Ctrl+Enter starts a run; Escape closes the log | keydown handler in `ui/web/js/run.js` |
| 42 | Trigger more than three toasts quickly (e.g. Copy several times) | At most three on screen; long text wraps | `ui/web/js/ui.js` |
| 43 | Settings → Wordlists: download "darkweb-10k", then Use; cancel a "rockyou" download halfway | Progress shows the name and percent, then "Unpacking"; Use fills the wordlist; cancel leaves no `.part` in `wordlists\`; the folder is not touched by `build.py` | `core/wordlists.py`, `ui/api_download.py` |
| 44 | Engine = John: open Attack profiles | Use is disabled with a reason; the profiles button on the result card is hidden | `ui/web/js/profiles.js` |
| 45 | Attack queue: save a queue, then "Load saved queue ▾"; delete it (two clicks: "Delete?") | Menu lists only your saved queues (empty state when none); Escape closes only the menu | `ui/web/js/queue.js` |
| 46 | Potfile view with more than a few entries: type in the filter, Copy a row, Delete a row (two clicks) | Count updates; filter narrows the rows; Copy puts `hash:password` on the clipboard | `potfileRow` in `ui/web/js/settings.js` |
| 47 | Settings → tool rows: button text with a tool installed and without | "Reinstall" when installed, "Download portable copy" when not | `setToolButtonLabel` |
| 48 | Save & exit on a **John** run | Refused with a message (John has no checkpoint here); the run keeps going | `ui/api_crack.py` `checkpoint_crack` |
| 49 | Clear potfile while a run is going; then with no run | Refused while running; afterwards both potfiles empty (restore from backup) | `clear_potfile` in `ui/api.py` |
| 50 | Copy a `.restore` with `--outfile=C:\Users\<user>\Desktop\x.txt` in its argv into `temp\sessions\` and resume it | The outfile is moved into `temp\` (same name), nothing written to the Desktop; options outside the allow-list are dropped | `safe_restore_args`, `_into` in `core/hc_engine.py` |
| 51 | Command preview with a path containing `’` (curly apostrophe), Copy, run in PowerShell | Quoted right; runs | `ps_join` in `core/command_preview.py` |
| 52 | Put a file named `cracked_old.txt` in `temp\`, set its date back 8 days (`(Get-Item temp\cracked_old.txt).LastWriteTime = (Get-Date).AddDays(-8)`), start Shatter; repeat with a second Shatter already open | Deleted at the first start; kept when another Shatter is open; files of saved sessions and files newer than a week stay | `core/scratch.py` |
| 53 | Put a dummy `7z.exe` (any small exe renamed) in the folder you start Shatter from, then extract a `.7z` hash | The dummy is not run: programs come from PATH only. `temp\\` inherits its parent folder's permissions on Windows (the 0700 lock is Linux only), so the portable folder belongs in your user profile | `NoDefaultCurrentDirectoryInExePath` in `core/__init__.py` |
| 54 | Tamper test: in a copy of the repo, change one hex digit of `PINNED["hashcat"]["digest"]` in `core/downloader.py`, download hashcat | Fails with "does not match its pinned checksum"; nothing installed, no archive left | `verify_download` |

For each step write down: pass / fail, what was seen, and the relevant
lines from `temp/shatter.log`.

## 4. When something fails

1. Reproduce it from a Python script against `Api` / `core` when you can,
   so the fix can be tested without clicks.
2. Write the failing test under `tests/` (a Windows-only test gets
   `@pytest.mark.skipif(sys.platform != "win32", ...)`).
3. Fix, run the full suite, commit on `fix/windows-batch-3`, one commit
   per finding or a few related ones.
4. Ask the developer to repeat the checklist step in the app.
5. Add the finding to `Shatter-private/docs/review/2026-12-02-code-review.md` under a new
   "Windows test, third batch" section, numbered from 62.

## 5. Finish

- Restore every backup you made, and say so.
- Note in `docs/ROADMAP.md` ("Open after the Windows test") what passed
  and what is still open.
- Push `fix/windows-batch-3`, open the PR, and check that CI ran.
- Report to the developer in Turkish: pass/fail per step, what you fixed
  (commit hashes), what is still open, and whether the PR is ready to merge
  from the Windows side. The merge itself is the developer's call.
