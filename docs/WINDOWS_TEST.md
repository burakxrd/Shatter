# Windows test instructions

This file is written for a Claude Code session running on the Windows side
of the developer's dual-boot laptop. The developer starts that session and
says something like "follow docs/WINDOWS_TEST.md". Read the whole file
before you do anything.

## Context

- Repo: `burakxrd/Shatter`. This is the **second Windows batch**. The first
  one tested PR #1 (`review/overhaul`). Since then PRs #2–#15 were merged
  into `main`, built and tested on Linux only (Arch, hashcat 8.1 with CUDA,
  distro john). The CI runs the suite on Windows and checks that the
  packaged `Shatter.exe` starts, but nobody has clicked through them on
  Windows. Test `main` as it is now.
- Shatter is a pywebview desktop GUI for hashcat and John the Ripper. On
  Windows it uses WebView2. Entry point: `shatter.pyw`. Portable build:
  `python build.py` (PyInstaller, `shatter.spec`, output `dist/Shatter/`).
- Hardware: Intel CPU + RTX 5060 laptop GPU. Native Windows, so the GPU is
  available.
- Your job: verify the Windows-specific paths of PRs #2–#15, repeat the
  first batch's checklist as a regression pass, and fix what is broken on a
  branch of its own (see Rules).

Background docs in the repo: `docs/review/2026-12-02-code-review.md`
(findings 1–48), `docs/ROADMAP.md` (section 1 is the short form of this
checklist), `PRODUCT.md`.

## Rules

- Reply to the developer in Turkish, short and plain. If the caveman skill
  is installed in that session, use it for chat only. Code, commits and
  docs stay in normal English prose.
- Fixes go on a new branch `fix/windows-batch-2` from `main`, opened as a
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

On Linux: 616 passed (Node is needed for the page-script tests in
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
| 1 | Start with no tools configured (rename the tool folders or use a copy of the repo) | Settings explains what is missing; no crash | `core/tool_paths.py`, `ui/api_config.py` |
| 2 | Settings → Download hashcat, then John | Both install; `temp/shatter.log` has a SHA-256 line per download; paths filled in | `core/downloader.py`, `ui/api_download.py` |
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

### New since the first batch (PRs #2–#15)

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

For each step write down: pass / fail, what was seen, and the relevant
lines from `temp/shatter.log`.

## 4. When something fails

1. Reproduce it from a Python script against `Api` / `core` when you can,
   so the fix can be tested without clicks.
2. Write the failing test under `tests/` (a Windows-only test gets
   `@pytest.mark.skipif(sys.platform != "win32", ...)`).
3. Fix, run the full suite, commit on `fix/windows-batch-2`, one commit
   per finding or a few related ones.
4. Ask the developer to repeat the checklist step in the app.
5. Add the finding to `docs/review/2026-12-02-code-review.md` under a new
   "Windows test, second batch" section, numbered from 56.

## 5. Finish

- Restore every backup you made, and say so.
- Note in `docs/ROADMAP.md` ("Open after the Windows test") what passed
  and what is still open.
- Push `fix/windows-batch-2`, open the PR, and check that CI ran.
- Report to the developer in Turkish: pass/fail per step, what you fixed
  (commit hashes), what is still open, and whether the PR is ready to merge
  from the Windows side. The merge itself is the developer's call.
