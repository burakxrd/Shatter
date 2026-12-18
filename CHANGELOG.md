# Changelog

All notable changes to Shatter will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **Version details in Shatter.exe** — product name, publisher and version now show in the exe's Properties › Details (set from `pyproject.toml`); the release build checks them
- **winget manifest** — `packaging/winget/` holds the files to submit Shatter to the Windows Package Manager, with the steps

### Changed
- **README** — Windows users can unblock the zip before extracting to skip the SmartScreen prompt

## [1.2.1] — 2026-12-16

### Fixed
- **Captures whose M1 belongs to another attempt** — when the captured M1 carries another ANonce than the M3 that follows the M2, the M2+M3 line is now written next to the M1+M2 one; before, only the M1+M2 line was written and hashcat could not crack it (found with aircrack-ng's `testm1m2m3.pcap`)

## [1.2.0] — 2026-12-16

Hash lists, attack queues and a safer install chain. The highlights:
- **Hash lists** get a live results table (account, hash, password, source) and username-aware `user:hash`, pwdump and shadow input.
- **Attack queue and profiles** run hashcat steps one after another, as one-click ladders with time estimates.
- **Command preview** shows the exact command before Start, with Explain for every option.
- **Wordlist downloads** and pinned, checksum-verified hashcat and John downloads; Windows and Linux packages with SHA256SUMS.

The full list follows.

### Added
- **Results table for hash lists** — every cracked account appears while the run goes, with account, hash, password and source (this run / potfile); "N of M cracked", filter, Copy all, export as text or CSV
- **Username-aware lists** — `user:hash`, pwdump and `/etc/shadow` lists are recognised and passed to hashcat with `--username` (a normalised copy; the user's file is never changed); Auto / Yes / No override
- **Multi-line hash field** — one line for one hash, grows when a list is pasted
- Potfile hits for a whole list are shown before and after the run; a list that is already fully cracked is not run again
- **Attack queue** — hashcat steps run one after another on the same target, ending early when everything is cracked; built-in ladders, saved queues, result rows tagged with their step; Save & exit and Restore continue from the running step
- **Attack profiles** — the built-in ladders as one-click cards with a plain description and an estimated time on the selected device; Measure speed benchmarks the hash mode; the queue shows per-step and total time estimates
- **Command preview** — the exact hashcat/john command before Start (one per queue step), with Explain (each option in plain words) and Copy
- **Pinned install chain**: hashcat 8.1.0 and John 1.9.1-ce download from pinned URLs and must match a SHA-256 in code (a download with no checksum is no longer installed); auto-discovery no longer looks in C:\hashcat, C:\Tools or C:\john, which any local account can create; finished runs' files in temp/ (their hashes and cracked passwords) are deleted at startup once a week old, unless a saved session needs them or another Shatter is open; CI actions are pinned by commit, tests run with a read-only token, release builds install a hashed lock file, appimagetool and the AppImage runtime are pinned and checked, and release files get build provenance attestations
- **Pre-release UI pass**: Start scrolls to the run panel; a run that found nothing ends with a "No password found" card (with a way to the profiles); a list run ends with a "N of M cracked" toast and its table in view; the found password shows its account and hash; the detected type takes its own line instead of being cut; below ~1150px the event log covers the page instead of squeezing it, takes focus and closes with Escape; profiles are off while John is the engine; "Load ladder" is now "Load saved queue" with only saved queues and a two-click delete; the panel toggles are ghost buttons and Explain shows its pressed state; the potfile gets a filter, a count, Copy per row, wrapping passwords and a 500-row cap; long toasts wrap; info tips open towards the page near its edges; profile cards no longer repeat "measure the speed"; the salted-list note shows only for salted modes; tool buttons say "Download portable copy" beside a system install; wordlist progress keeps the list's name; the empty event log says what will appear; Ctrl+Enter starts
- **Pre-release bug pass**: a finished wordlist download no longer leaves Settings stuck on Downloading; a session that used --increment-min/max restores its hash list; Save & exit refuses John runs (nothing resumable would be kept) and no longer calls a step that reached its end "saved"; Clear potfiles refuses during a run and reports files it could not delete; hashcat's Exhausted line no longer ends the run in the page before the backend has finished; uppercase hex:salt lists match hashcat's lowercase results
- **Pre-release security pass**: a resumed .restore passes on only the options Shatter writes (others are refused, and an outfile or potfile outside temp/ is moved into it); PowerShell copies escape the typographic single quotes; temp/ is private (0700) on Linux; Windows looks up 7z, perl and John on PATH only, not in the current folder first; the page gets a local-only Content-Security-Policy; the window hooks are no longer callable from the page
- **Start stays after a result**: a found password no longer hides Start; the password card sits above it and Start is hidden only while a run is going
- **Wordlist downloads**: Settings › Wordlists downloads rockyou and three other SecLists password lists from a pinned commit, each checked against a recorded SHA-256; Use makes one the wordlist, and the first download becomes it when none is set
- **Form polish**: Start sticks to the bottom; profile cards align, Use is full width and the loaded profile shows as Selected; the command highlights flags and values over paths; an unreadable wordlist or rule file is flagged next to its name; Clear rules only with rules; device names fit
- **Ember identity back**: the logo heads the rail, section titles are ember, Start is a wide glowing bar, the run panel and progress glow, and panels sit clearly above the background
- **Checkboxes drawn in CSS**, so they match the dark theme on every platform (WebKitGTK drew white squares); the page declares `color-scheme: dark`, so native parts such as spin buttons draw dark too
- **`build.py` keeps a test build's data** across rebuilds: `temp/` (settings, sessions) and downloaded tools; packages never include them
- **Missing-tool banner** on the Crack view, with the same reason when Start is pressed
- **Delete one potfile entry** from the Potfile view
- **Elapsed time** in the run panel; Stop says "Stopping…" at once
- **Precise Save & exit on Linux** — presses hashcat's checkpoint key, so the exact position is saved (the signal kept the last once-a-minute save); the run panel shows when the position was last saved
- **Native window frame** — resize from every edge, Windows 11 Snap Layouts and the platform's maximize; the title bar is dark (Ink on Windows 11); Potfile and Saved sessions use the width of a large window
- **Review leftovers (ROADMAP §11)** — 7z downloads with links are refused before extraction; custom charsets may start with `-`; a failed speed test no longer reports success; a replaced tool path is announced; Stop reaches both engines; plainer "already running" message
- **Packages for Windows and Linux** — a tag builds a portable Windows zip, a Linux AppImage and tar.gz with the Shatter icon, checks that each starts, and publishes them with SHA256SUMS; the Linux build uses the system's WebKitGTK and keeps data in `~/.local/share/shatter`
- **Verified tool downloads** — hashcat and John downloads are checked against the SHA-256 GitHub publishes for the release asset; a mismatch deletes the file
- **Frontend cleanup** — the precompiled Tailwind build is removed (plain `shatter.css`); `app.js` is split into scripts under `ui/web/js/`; `DESIGN.md` documents the design system
- **Accessibility** — looping animations no longer flicker with reduced motion; the confirm dialog keeps and returns focus; segmented controls take arrow keys; fields, buttons and chips have 3:1 borders
- **Smaller fonts** — the bundled fonts ship as WOFF2 (1.5 MB to 0.5 MB)
- **Hash type candidates** — every hashcat mode that matches a hash is shown as a chip; a picked mode is remembered for that format; hash lists are detected from their first lines, and mixed lists ask for the mode instead of guessing
- **Saved sessions** — a Sessions view lists saved runs and queues (mode, attack, target, progress, date) with Resume and Delete; replaces the Restore file dialog (still available as Open file…)
- **Increment for masks** — mask and hybrid attacks can try the mask's shorter beginnings (lengths min–max)
- **Windows test, third batch** — Stop, Pause and closing the window reach John's worker process (runs are held in a job object); Save & exit is refused until hashcat has saved a first position; Office and PDF hashes get their version's hashcat mode; John's "Note:" lines and the CUDA SDK warning are no longer read as a password or a device; a temperature abort says so; hashes no longer reach shatter.log; a finished tool download says it is unpacking; deleting a session removes its --show list; a missing Perl is named
- **John gets the detected hash type** — a John run without a Format passes the detected type as `--format` (raw MD5 no longer loads as LM and finds nothing); choosing John by hand for a hash hashcat knows shows "Use Hashcat", the faster GPU engine
- **Smaller fixes after the Windows test** — the potfile count reads "matches / entries" while filtering; Settings flags a saved tool folder that no longer holds the tool and offers Download; the command panel's Copy gives the current command even right after a change; a checksum mismatch shows both full SHA-256 values; `build.py --help` prints its usage instead of building
- **Office extraction in the built app without Python** — the app runs John's `.py` extractors (office2john, ssh2john) with its own Python, so Extract from file works on machines with no Python installed
- CI runs the tests on Windows as well

### Changed
- hashcat outfile format is now `1,2` (`hash:plain`), so each password is tied to its hash
- John gets a line-labelled copy of lists without usernames, so its results name the hash

### Fixed
- **WPA1 and 802.11w captures** — handshakes from a capture file were written with the key version as hashcat's line type (`WPA*01*`, `WPA*03*`), so hashcat read a WPA1 handshake as a PMKID line and refused the CMAC one; every handshake line is now `WPA*02*`
- **Captures without the first handshake message** — an M2 is now paired with the AP's following M3 (replay counter one higher) when no M1 was captured, as hashcat's M2+M3 pair; before, such captures gave "No WPA/WPA2 handshake found"

## [1.1.0] — 2026-07-24

### Fixed
- **Checkpoint / Save & Exit** — Replaced `CREATE_NO_WINDOW` with `SW_HIDE` so hashcat's `CTRL_BREAK` handler works correctly; checkpoint now reliably saves the session
- **Restore session tracking** — `run_restore` now correctly sets `_last_session` / `_last_restore_file` so "Session saved" confirmation appears after a checkpoint on a restored session
- **Restore file dialog** — File browser now opens directly in `temp/sessions/` instead of the hashcat install folder
- **Extract Hash — JtR guard** — `.txt` / plain hash files no longer blocked by "JtR not configured" error; JtR is only required for packet capture files (`.cap`, `.pcap`, `.pcapng`)
- **Tool path validation warning** — When a configured tool path fails validation, a visible warning is shown in the UI instead of silently accepting a broken path
- **`is_running` race window on restore** — `_starting` flag is now set before `run_restore` begins, eliminating a brief window where the UI could show the session as idle
- **`on_done` callback exceptions** — Exceptions thrown inside `on_done` are now logged instead of silently swallowed
- **`detect_hash` empty input** — Empty or whitespace-only hash strings no longer reach the detection library
- **Window resize bounds** — `resize()` clamps values to 400–4096 × 300–2160 to prevent invalid window states
- **Session name with spaces** — Session names containing spaces are now rejected by the sanitizer (spaces break hashcat CLI argument parsing)

### Improved
- **`run_crack` / `run_restore` unified** — Shared output and completion callbacks extracted into `_make_output_callback()` / `_make_done_callback()`; fixes applied once now cover both code paths
- **`is_running` performance** — `psutil` system-wide process scan is cached for 1 second, reducing CPU overhead during active polling
- **Code quality** — All Turkish-language comments and docstrings translated to English

### Tests
- Added `test_api_crack.py` (19 tests) — callback behaviour, session saved logic, `run_restore` / `run_crack` API, checkpoint
- Added `test_engine_restore.py` (25 tests) — exit code messages, session dedup, `_run_hashcat` tracking, restore command construction, `on_done` guarantee

---

## [1.0.0] — 2026-07-17

### Added
- **Automatic Hash Detection** — 300+ hash types via name-that-hash + 30+ Hashcat-specific regex fallback patterns
- **Encrypted File Extraction** — Support for 12 formats (ZIP, RAR, 7z, PDF, Office, KeePass, SSH, GPG, PFX) via `*2john` tools
- **Native PCAP Parser** — Built-in Scapy-based WPA/WPA2 handshake parser → hashcat mode 22000 output
- **5 Attack Modes** — Straight, Combinator, Brute-force/Mask, Hybrid Wordlist+Mask, Hybrid Mask+Wordlist
- **Process Management** — Pause, Resume, Checkpoint (Save & Exit), Restore, Kill
- **Live Progress Tracking** — Real-time progress bar, speed, ETA, and recovered count from hashcat status output
- **Potfile Viewer** — Searchable table of cracked hash:password pairs with copy and clear
- **Automatic Tool Discovery** — Auto-finds Hashcat and JtR in common Windows paths, PATH, and user directories
- **Benchmark** — Quick MD5 + NTLM speed test on selected GPU device
- **Multi-Rule Stacking** — Apply multiple `.rule` files simultaneously
- **Custom Charsets** — 4 user-defined character sets
- **Skip / Limit** — Keyspace splitting support
- **Session Management** — Named sessions with checkpoint and restore
- **Modern UI** — pywebview + Tailwind CSS dark theme with frameless window
- **Structured Event Log** — Parsed hashcat output displayed as typed event cards
- **Rotating Log File** — 5 MB max with 3 backups in `temp/shatter.log`
- **Config Persistence** — Auto-save/restore of all settings via `temp/config.json`
