# Shatter roadmap

Written 2026-12-02, after the review-fix branch (PR #1). Items are ordered by
value to the two user groups in `Shatter-private/PRODUCT.md`: professionals who want speed and
learners who need explanation. Effort estimates assume one developer who
knows the codebase.

The guiding rule from `Shatter-private/PRODUCT.md`: when the input already answers a
question (engine, mode, format), the app answers it; the expert can still
override.

---

## 0. Before merging PR #1

- Triage the ultrareview findings, fix the real ones with tests.
- Run the Windows checklist below at least in a VM.

---

## 1. Windows verification

The Windows-specific code has never run on Windows since the fixes:
process signals (`CTRL_BREAK_EVENT`), `.exe` lookup, the downloader and 7z
extraction, WebView2. None of it depends on the GPU.

### Setup

| Stage | Where | Covers |
|---|---|---|
| 1 | VM (VMware or virt-manager), Windows 11, 6–8 GB RAM, 4–6 cores, snapshot before each run | All functional checks, hashcat on CPU |
| 2 | Native Windows (dual boot), once | GPU listing, real speed, temperature abort, benchmark |

In the VM, hashcat needs an OpenCL CPU runtime (Intel CPU Runtime for
OpenCL). Laptop GPU passthrough (Intel + NVIDIA hybrid graphics) is not
practical, so GPU checks belong to stage 2.

### Checklist

Run from source (`python shatter.pyw`) and from the PyInstaller build.

- [x] First start without tools: Settings opens, Download installs hashcat and
      John, the SHA-256 lines appear in `temp/shatter.log`.
- [x] Download cancel mid-way leaves no half-extracted folder.
- [x] Crack MD5 of `password` with a small wordlist: password shown, Copy works.
- [x] Same crack with "Don't use the potfile": password shown again.
- [x] Stop within the first second: no `hashcat.exe` left in Task Manager,
      message says "stopped" (not "EXHAUSTED"), Start works again at once.
- [x] Pause / Resume during a mask run.
- [x] Save & exit with session name `job`: `.restore` file kept;
      Saved sessions → Resume resumes it and shows the password when found.
- [x] Stop on a named session: its new checkpoint is removed, same name
      starts again without the "already has a checkpoint" error.
- [x] Speed test, and Stop during the speed test.
- [x] Extract from a `.zip` and a `.docx`: Auto picks John, crack works.
- [x] Potfile view lists hashcat and John entries; Clear removes only those.
- [x] Window: drag, resize from edges, maximize, close while a run is going
      (no orphan process). The first batch found resizing on two edges
      only, no Snap Layouts and 880 px content; the second batch passes with
      the native frame (all edges and corners resize, native maximize button,
      tables 1280 px when maximized, no orphan after the title bar's X).
- [x] Paths with spaces and non-ASCII letters (`C:\Users\Çağrı\Word lists\`).

Run on 2026-12-02/03 (Windows 11, RTX 5060, hashcat 8.1.0, JtR 1.9.0-jumbo),
from source and from the build. Findings 49–55 and the open items are in
`Shatter-private/docs/review/2026-12-02-code-review.md` under "Windows test". The "stage 2"
checks below passed on the same machine.

Second batch on 2026-12-04 (PRs #2–#15 on `main`, Windows 11 Pro 26200,
hashcat 8.1.0, JtR 1.9.1-ce), all 34 steps of `Shatter-private/docs/WINDOWS_TEST.md`, from
source and from the build: all pass with findings 56–61, fixed on
`fix/windows-batch-2`. Details and the open items are in the review notes
under "Windows test, second batch"; the open items are also listed below.

Stage 2 adds: device list shows the RTX GPU, speed test numbers look sane,
temperature abort at a low value (for example 50 °C) stops the run.

### Open after the Windows test

Not fixed in PR #1. Details are in the review notes, findings 49–55.

1. **Save & exit keeps at most the last minute's position (Windows and Linux).**
   hashcat 8 does not save its position when signalled; it writes it about
   once a minute on its own. Done 2026-12-04 for Linux, and made visible on
   both: on Linux hashcat's stdin is a pseudo-terminal and Save & exit
   presses its `c` (checkpoint) key, so hashcat saves its exact position at
   the next restore point and quits (measured: a wordlist run quit in 0.2 s
   at position 944,944, where the signal kept 0). If no restore point comes
   within 20 s (a mask with a large amplifier), the signal follows, as
   before. On Windows hashcat cannot read keys without a console (ConPTY
   would be needed), so Save & exit still uses CTRL_BREAK. The run panel's
   "Last saved" stat shows how old hashcat's saved position is on both.
2. **Window: resize only from the right and bottom edges.** Done
   2026-12-04: the window uses the native frame (it was frameless, with
   handles on two edges only).
3. **Window: no Windows 11 Snap Layouts.** Done 2026-12-04: the native
   frame's maximize button brings them.
4. **Window: content stayed 880 px wide when maximized.** Done 2026-12-04:
   table views widen to 1280 px; forms keep 880 px for readability.
5. **Missing tools are easy to miss.** Settings only shows "Not found" in
   the path fields; a banner, and a reason when Start is pressed, would make
   it obvious. Done 2026-12-04: the Crack view shows a banner naming what is
   missing, with an Open Settings button, and Start gives the same reason.
   Tools found on PATH count as set up.
6. **Potfile entries can only be cleared all at once.** Add deleting a
   single entry in the Potfile view. Done 2026-12-04: each row has a Delete
   button (two clicks, as for sessions); it removes that hash and password
   from every potfile the view reads, keeps the other lines byte for byte,
   and is refused while a run is going.
7. **No elapsed time while cracking.** Only hashcat's ETA is shown. Done
   2026-12-04: the run panel's header shows the time since Start.
8. **The "Cracking stopped." toast is late.** It appears only after
   hashcat has exited, which can take a moment. Done 2026-12-04: Stop shows
   "Stopping cracking…" and the status "Stopping…" at once.
9. **`build.py` resets `dist/Shatter/temp/`.** PyInstaller cleans the
   output folder, so tool paths and sessions of a test build are lost on
   every rebuild. Users who run the exe once are not affected. Done
   2026-12-04: `build.py` renames `temp/` and the downloaded tool folders
   (`hashcat/`, `johntheripper/`) aside during the build and packing, so no
   package carries them, and back afterwards, even when the build fails. It
   never deletes them: what cannot go back stays in `dist/.shatter-kept/`,
   and the next build refuses to start until that folder is sorted out.

Open after the second batch (2026-12-04, not fixed):

10. **Temperature abort reads as "aborted (checkpoint or quit)".** The line
    above names the temperature limit; the summary should say so too. Done
    2026-12-14 (third batch, finding 64): the summary names the limit.
11. **Stop on a resumed session deletes its checkpoint without asking.** A
    long run resumed and stopped by mistake loses its saved place. Ask
    first, or keep a restored checkpoint on Stop. Done 2026-12-04 (PR #18): a
    stopped restored queue is kept at its current step; a plain restore
    already kept its `.restore`. Deleting stays an explicit action.
12. **Command panel: Copy right after a settings change can copy the old
    command** (the preview refreshes after a short delay). Done 2026-12-14:
    Copy asks for the command of the form as it is.
13. **Settings shows a saved tool path that no longer exists;** only the
    banner says the tool is not set up. Done 2026-12-14: a note under the
    path says the tool was not found there, and the button says Download.
14. **Not checked by eye:** the Snap Layouts flyout and a real contrast
    theme (their preconditions were checked: native maximize button,
    forced-colors emulation).
    Still open after v1.2.0: check both on the next Windows test.

Third batch (2026-12-14, steps 1–54, `fix/windows-batch-3`): every step
passed from source, and the build steps from the PyInstaller build, after
the fixes in review findings 62–72. Open, not fixed:

15. **John does not get the detected format** (finding 67). A John run has
    no `--format`, so John guesses (LM for 32 hex digits) and misses. Map the
    detected hashcat mode to a John format. Done 2026-12-14: a John run without
    a Format gets the John name of the detected hashcat mode
    (`core/john_formats.py`), and the log says so; with John chosen by hand
    for a hash hashcat knows, the page suggests hashcat ("Use Hashcat").
16. **Potfile Copy and count** (step 46). Copy per row gives the password
    only, the checklist expected `hash:password`; the count ignores the
    filter. Decide which is wanted. Done 2026-12-14: Copy stays the password
    (what a row's Copy is for; Copy all and export give `hash:password`), and
    the count reads "matches / entries" while filtering.
17. **The built exe needs a system Python for `.py` *2john tools** (Office
    files), and `.7z` / `.pdf` need Perl on PATH. Bundle or explain in
    Settings. Done 2026-12-14: the built app runs the `.py` tools with its
    own Python (`Shatter.exe --run-2john`, `core/script_runner.py`); checked
    in the build with no Python on PATH (a Word 2013 file). Perl is not
    bundled: Settings' John tip and the extraction error say it is needed.
    `pfx2john.py` also needs the `asn1crypto` package, which neither has.
    Done 2026-12-15: the extraction error and the John tip name asn1crypto
    and say to paste a hash extracted elsewhere; the package is not bundled.
18. **A saved tool path to a deleted folder still shows "Reinstall".** Done
    2026-12-14, with item 13.
19. **`build.py` ignores its arguments** (`--help` starts a build). Done
    2026-12-14: argparse; unknown arguments are an error.
20. **A checksum mismatch shows only 12 hex digits** of each SHA-256. Done
    2026-12-14: both full values are shown.

---

## 2. Results for hash lists — done (2026-12-03)

Implemented on `feat/results-table`: results table with accounts, potfile
rows, empty passwords, Copy all and text/CSV export; username detection for
`user:hash`, pwdump and shadow lists. Design:
`Shatter-private/docs/superpowers/specs/2026-12-03-results-table-design.md`. Note: hashcat 8
uses `--outfile-format 1,2` for `hash:plain` (format 3 is `hex_plain`).

## 3. Live results — done (2026-12-03)

The outfile is read on every status block (every 2 s); rows appear while the
run goes.

## 4. Attack queue — done (2026-12-03)

Implemented on `feat/attack-queue`: queue of hashcat steps under the attack
form, built-in ladders (Quick check, Common passwords with variations, Short
brute force, Thorough), saved queues, rows tagged with their step, Save & exit
and Restore across steps (`<session>.queue.json`), a queue potfile when the
user's potfile is off, and increment for masks. Design:
`Shatter-private/docs/superpowers/specs/2026-12-03-attack-queue-design.md`.

## 5. Attack profiles for learners — done (2026-12-03)

Implemented on `feat/attack-profiles`: an Attack profiles panel with the four
built-in ladders, a plain sentence each and an estimated time for the
selected hash mode and device; Use loads the ladder into the queue. The queue
shows per-step and total estimates. Candidates are counted in Python
(`core/estimate.py`) rather than with `hashcat --keyspace`, which leaves out
the rules and the mask's inner loop. Speeds come from a one-mode benchmark
(Measure speed) or the Speed test, cached in `temp/speeds.json`. Design:
`Shatter-private/docs/superpowers/specs/2026-12-03-attack-profiles-design.md`.

## 6. Command preview — done (2026-12-03)

Implemented on `feat/command-preview`: a Command panel above Start with the
exact command (one per queue step), Explain and Copy, and the error Start
would give. `core/command_preview.py` runs the engines' own argv builders on
throwaway engine objects, so nothing is written, deleted or changed. Design:
`Shatter-private/docs/superpowers/specs/2026-12-03-command-preview-design.md`.

## 7. Session manager — done (2026-12-03)

Implemented on `feat/session-manager`: a Sessions view built from the files
in the sessions folder (`core/sessions.py`): runs and queues with hash mode,
attack, target, progress for wordlist-based attacks, date; Resume and Delete
(two clicks; results are kept). Design:
`Shatter-private/docs/superpowers/specs/2026-12-03-session-manager-design.md`.

## 8. Better hash detection — done (2026-12-03)

Implemented on `feat/hash-detection`: every matching mode is shown as a
chip, a picked mode is remembered for its format, and hash lists (pasted or
loaded) are detected from their first lines; mixed lists are never guessed.
`hashcat --identify` was left out (see the design). Design:
`Shatter-private/docs/superpowers/specs/2026-12-03-hash-detection-design.md`.

## 9. Frontend cleanup — done (2026-12-03)

Implemented on `feat/frontend-cleanup`:

- Tailwind is gone: the few utilities still used and the base reset moved to
  `shatter.css`; screenshots of every view are pixel-identical.
- `app.js` is split into 13 classic scripts under `ui/web/js/` (not ES
  modules: the inline handlers and the backend's `evaluate_js` callbacks
  need the global scope).
- Line endings were already LF with a `.gitattributes`.
- An impeccable audit (17/20) found and fixed a reduced-motion flicker, the
  confirm dialog's focus handling and the radio groups' keyboard support.
  Then, on the owner's word: control borders raised to 3:1 (a
  `--control-line` token), fonts converted to WOFF2 (1.5 MB to 0.5 MB),
  and candidate chips given a 24px minimum (measured: they were already
  25px).
- `DESIGN.md` records the design system ("The Night Shift Console").

## 10. Packaging and distribution — done (2026-12-03)

Implemented on `feat/packaging`:

- One PyInstaller spec for both platforms, the owner's icon everywhere (a
  multi-size `.ico` for Windows; `.desktop` entry, AppImage icon and the
  GTK window icon on Linux).
- Linux: an AppImage and a tar.gz built on Ubuntu 22.04. WebKitGTK and GTK
  come from the host (bundling them breaks WebKit's helper processes);
  only Python's own libraries are bundled (60 MB instead of 900 MB). User
  data goes to `~/.local/share/shatter`, since the AppImage is read-only.
- Windows: the portable zip, as before, without UPX.
- `.github/workflows/release.yml`: a `v*` tag builds both, starts each one
  as a smoke test, and publishes them with `SHA256SUMS`; PRs that touch the
  packaging run the same build and checks.
- Tool downloads are verified against the SHA-256 GitHub publishes for each
  release asset (hashcat has it; John's older assets do not, so those are
  logged as unverified).

## 11. Deferred minors from the review — done (2026-12-04)

- 7z extraction refuses archives that contain links, from the headers,
  before anything is written (a member could otherwise be written through a
  link while the archive is unpacked); the docstring says so.
- A custom charset may start with `-`: it always follows its `-1`..`-4`
  option, where hashcat reads it as the option's argument.
- A speed test that fails (or cannot start) no longer says "Benchmark
  complete."
- A saved tool path that is invalid and replaced by a discovered one shows a
  warning naming both paths.
- `CrackManager.stop()` also stops the other engine if it still runs.
- `api_crack.py` and `crack_manager.py` use public properties
  (`starting`, `active_process_alive`, `last_session`,
  `last_restore_file`, `JtrEngine.available`) instead of private
  attributes.
- `download_hashcat` / `download_jtr` share `_fetch_and_extract`; the
  archive is deleted even when extraction fails.
- The "already running" message no longer shows internal state (it goes to
  the log).
- John found on PATH (distro packages) is logged as such, not as "not
  found".
- `core/jtr_engine.py` imports are at the top.

## 11a. Found later

- Checkboxes render as the platform's own white squares on Ubuntu (seen in
  the release workflow's screenshot); draw them with the design system's
  Control Edge border and an ember check, so every platform matches. Done
  2026-12-04. The number fields' spin buttons were white squares too: the
  page now declares `color-scheme: dark`, so WebKit draws them dark.
- First release: after the Windows batch test, tag `v1.0.0` (it must match
  `pyproject.toml`); the release workflow publishes the packages. Done:
  v1.0.0 (2026-07-17), v1.1.0 (2026-07-24), v1.2.0 (2026-12-16).

## 12. Demo GIFs for the README — done (2026-12-14)

Requested by the owner. Short looping GIFs recorded from the real app with
sample data: paste a hash and crack it, a hash list filling the results table,
an attack queue walking its steps. Small files (a few MB each), placed in
`docs/media/` and shown near the top of the README. Done: `crack.gif`, `hash-list.gif` and
`attack-queue.gif` (0.4–1.1 MB), recorded on Windows through WebView2's
debugging port from sample data in a neutral folder, with the command panel
and event log closed so no local path shows; every toast was checked.

---

## Suggested order

1. PR #1: ultrareview fixes, Windows VM checklist, merge.
2. Results for hash lists (2) and live results (3): together they make
   multi-hash work usable.
3. Command preview (6) and attack profiles (5): cheap, big win for learners.
4. Attack queue (4) and session manager (7).
5. Frontend cleanup (9) before the UI grows further.
6. Packaging (10) when a release is planned.
7. Demo GIFs (12) last, once the UI is final.

Bugs found on the way are fixed as they come; Windows is tested in one
batch at the end, with CI covering unit and frontend tests on Windows for
every PR.
