# Windows test instructions

This file is written for a Claude Code session running on the Windows side
of the developer's dual-boot laptop. The developer starts that session and
says something like "follow docs/WINDOWS_TEST.md". Read the whole file
before you do anything.

## Context

- Repo: `burakxrd/Shatter`. Branch under test: `review/overhaul`, open as
  PR #1 to `main`. That branch holds a large review-fix pass, done and
  tested only on Linux (Arch, hashcat 8.1 with CUDA, distro john). The cloud
  review of the PR found nothing more after its fixes.
- Shatter is a pywebview desktop GUI for hashcat and John the Ripper. On
  Windows it uses WebView2. Entry point: `shatter.pyw`. Portable build:
  `python build.py` (PyInstaller, `shatter.spec`, output `dist/Shatter/`).
- Hardware: Intel CPU + RTX 5060 laptop GPU. Native Windows, so the GPU is
  available.
- Your job: verify the Windows-specific paths, which never ran on Windows
  after the fixes, and fix what is broken on the same branch.

Background docs in the repo: `docs/review/2026-12-02-code-review.md`
(findings 1–48), `docs/ROADMAP.md` (section 1 is the short form of this
checklist), `PRODUCT.md`.

## Rules

- Reply to the developer in Turkish, short and plain. If the caveman skill
  is installed in that session, use it for chat only. Code, commits and
  docs stay in normal English prose.
- Work on `review/overhaul`. Never push to `main`, never merge the PR.
  Pushing fixes to `review/overhaul` is fine.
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
git switch review/overhaul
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

On Linux: 204 passed. Integration tests (`tests/test_integration_api.py`)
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
| 19 | Window: drag, resize from edges, maximize, close while a run is going | No orphan process (check the PID) | `shatter.pyw`, window controls in `ui/api.py` |
| 20 | Repeat 5 with the wordlist and hash file in `C:\Users\<user>\Çalışma Klasörü\` | Works with spaces and non-ASCII letters | `core/sanitizer.py` `require("path")` |
| 21 | Paste `5f4dcc3b5aa765d61d8327deb882cf99`, click the NTLM chip, clear, paste it again; then load a list of `user:hash` lines | Chips show MD5/NTLM/MD4…; NTLM comes first the second time; the list is detected from its first lines | `core/detector.py` `detect_target`, `temp/mode_choices.json` |

For each step write down: pass / fail, what was seen, and the relevant
lines from `temp/shatter.log`.

## 4. When something fails

1. Reproduce it from a Python script against `Api` / `core` when you can,
   so the fix can be tested without clicks.
2. Write the failing test under `tests/` (a Windows-only test gets
   `@pytest.mark.skipif(sys.platform != "win32", ...)`).
3. Fix, run the full suite, commit on `review/overhaul`, one commit per
   finding or a few related ones.
4. Ask the developer to repeat the checklist step in the app.
5. Add the finding to `docs/review/2026-12-02-code-review.md` under a new
   "Windows test" section, numbered from 49.

## 5. Finish

- Restore every backup you made, and say so.
- Tick the checklist in `docs/ROADMAP.md` section 1 for the items that
  passed.
- Push `review/overhaul` and check that the PR's Tests workflow ran.
- Report to the developer in Turkish: pass/fail per step, what you fixed
  (commit hashes), what is still open, and whether the PR is ready to merge
  from the Windows side. The merge itself is the developer's call.
