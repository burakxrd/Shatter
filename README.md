<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/shatter-logo-dark.svg">
    <img src="assets/logo/shatter-logo-light.svg" alt="Shatter" height="112">
  </picture>
</h1>

<p align="center">
  <strong>GUI for Hashcat &amp; John the Ripper</strong><br>
  <em>Automatic hash detection, encrypted file extraction and WPA handshake parsing in one desktop app.</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-3776ab?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="License">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-0078d4?logo=windows&logoColor=white" alt="Platform">
</p>

---

Shatter is a desktop app for Hashcat and John the Ripper, for learners who don't want to memorise hashcat commands and for pentesters who want to work fast. Paste a hash, let it detect the type, and crack it without the command line.

<p align="center"><strong><a href="https://github.com/burakxrd/Shatter/releases/latest">Download for Windows or Linux</a></strong></p>

<p align="center">
  <img src="docs/media/crack.gif" alt="Pasting an MD5 hash: Shatter detects MD5, runs hashcat on the GPU and shows the password" width="880">
</p>

<details>
<summary><strong>More: a hash list and an attack queue</strong></summary>

<p align="center">
  <img src="docs/media/hash-list.gif" alt="A user:hash list of ten accounts; the results table fills with seven cracked accounts" width="880">
</p>
<p align="center"><em>A <code>user:hash</code> list: accounts are recognised, and the results table fills while hashcat runs.</em></p>

<p align="center">
  <img src="docs/media/attack-queue.gif" alt="The Thorough profile loads five queue steps; the queue cracks four hashes in three steps and skips the rest" width="880">
</p>
<p align="center"><em>An attack profile becomes a queue: each step runs in turn, rows are tagged with their step, and the queue stops once everything is cracked.</em></p>

</details>

---

## Quick Start

Packages for every release are on the [Releases](https://github.com/burakxrd/Shatter/releases) page, with a `SHA256SUMS` file. Check a download with `sha256sum -c SHA256SUMS --ignore-missing` (Linux) or `Get-FileHash <file>` (PowerShell). Each file also carries a build provenance attestation: `gh attestation verify <file> --repo burakxrd/Shatter` confirms it was built by this repository's release workflow.

### Windows (winget)

```powershell
winget install burakxrd.Shatter
```

Then start it with `shatter` from a new terminal. Settings, sessions and downloaded tools are kept in winget's package folder, under `%LOCALAPPDATA%\Microsoft\WinGet\Packages\`. Keeping them across `winget upgrade` has not been tested yet, so copy that folder before you upgrade or uninstall.

### Windows (Portable)

Download `Shatter-<version>-windows-x64.zip`, extract it and run `Shatter.exe`. No installation; settings, sessions and downloaded tools stay in the folder. Needs the Microsoft Edge WebView2 runtime (included in Windows 11 and in updated Windows 10).

`Shatter.exe` is not code-signed yet, so the first time you run it Windows SmartScreen may say "Windows protected your PC". Check the zip against `SHA256SUMS` or its attestation as described above, then choose **More info** › **Run anyway**.

To skip that prompt, check the zip the same way first, then unblock it before extracting: right-click the zip › **Properties** › tick **Unblock** › **OK**, then extract. Windows then treats the extracted files as local instead of downloaded. Some antivirus programs may also flag the hashcat and John the Ripper files Shatter downloads as "HackTool"; that is a label for security tools, not a sign of infection.

### Linux (AppImage or tar.gz)

Shatter uses the system's WebKitGTK, so install it with the cracking tools first:

```bash
sudo apt install gir1.2-webkit2-4.1 hashcat john       # Ubuntu 22.04+ / Debian 12+
sudo dnf install webkit2gtk4.1 hashcat john            # Fedora
sudo pacman -S webkit2gtk-4.1 hashcat john             # Arch
```

Then either run the AppImage:

```bash
chmod +x Shatter-<version>-x86_64.AppImage
./Shatter-<version>-x86_64.AppImage
```

or extract `Shatter-<version>-linux-x86_64.tar.gz` and run `Shatter/Shatter`. Settings, sessions and logs go to `~/.local/share/shatter`. If the AppImage reports that FUSE is missing, install `libfuse2` (or `fuse3`), or run it with `--appimage-extract-and-run`.

### Windows (From source)

```bash
git clone https://github.com/burakxrd/Shatter.git
cd Shatter
pip install -r requirements.txt
python shatter.pyw
```

### Linux (From source)

```bash
# 1. Install system dependencies (Ubuntu/Debian)
sudo apt install python3-gi gir1.2-webkit2-4.1 hashcat john

# Fedora
# sudo dnf install python3-gobject webkit2gtk4.1 hashcat john

# Arch
# sudo pacman -S python-gobject webkit2gtk-4.1 hashcat john

# 2. Clone and run
git clone https://github.com/burakxrd/Shatter.git
cd Shatter
pip install -r requirements.txt
python3 shatter.pyw
```

> **Note:** On Linux, Hashcat and JtR are installed via your package manager. Shatter auto-discovers them in standard paths (`/usr/bin`, `/usr/share/john`, etc.). If installed elsewhere, set the paths manually in Settings → Tool Paths.

Requires Python 3.11+.

### Building the packages

`python build.py --package` builds the one-folder app (`dist/Shatter/`) and packs it for the current platform; on Linux `--appimage` also makes the AppImage (needs `appimagetool`). Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds both platforms, checks that each package starts, and publishes them with `SHA256SUMS` and build provenance. Release builds install `requirements-build.lock` with `--require-hashes`; regenerate it with the command at the top of `requirements-build.in` after changing a dependency.

---

## Features

**Hash Detection**
- 300+ hash types via [name-that-hash](https://github.com/HashPals/Name-That-Hash) with 30+ additional Hashcat-specific regex fallback patterns
- Auto-maps to Hashcat `-m` mode with 300ms debounce as you type

**Encrypted File Extraction**
Pulls hashes directly from encrypted files using `*2john` tools: `.zip`, `.rar`, `.7z`, `.pdf`, `.docx/.xlsx/.pptx`, `.kdbx` (KeePass), `.ssh`, `.gpg`, `.pfx`

**PCAP Parsing**
Built-in Scapy-based WPA/WPA2 handshake parser for `.cap`, `.pcap`, `.pcapng` → outputs in hashcat mode 22000 format directly

**Attack Modes**
All 5 Hashcat modes (Wordlist, Combinator, Mask, Hybrid ×2) with multi-rule stacking, 4 custom charsets, and skip/limit for keyspace splitting

**Engine Choice**
Auto picks John the Ripper for hashes pulled by `*2john` tools, for hashes hashcat has no mode for, or when hashcat is missing; otherwise Hashcat. Either engine can be forced.

**Results for Hash Lists**
Paste a list or load a list file: cracked accounts appear in a results table while the run goes (account, hash, password, and whether it came from this run or the potfile), with "N of M cracked", a filter, Copy all and export as text or CSV. Lists with usernames work without extra options: plain `user:hash` lines, pwdump dumps (`user:rid:lm:nt:::`) and `/etc/shadow` are recognised automatically (Auto / Yes / No to override). Empty passwords are reported. A single hash keeps the big password reveal.

**Attack Queue**
Line up attack steps once and walk away: add the attack the form describes with "Add to queue", or load a built-in ladder (Quick check, Common passwords with variations, Short brute force, Thorough). Steps run one after another on the same hash or list with hashcat; the queue ends early when everything is cracked, and each result row says which step found it. Queues can be saved under a name. Save & exit keeps the queue, and Restore continues from the running step; if a restored step fails, the queue is kept at that step so Restore can retry it. Masks also support increment (lengths min–max).

**Attack Profiles**
Not sure which attack to run? The Attack profiles panel offers the four built-in ladders with one plain sentence each and an estimated time for the selected hash type and device ("≈ about 3 hours"); Use loads one into the queue. Times come from the number of candidates (wordlist lines × rules, mask combinations) and the device's measured speed for that hash mode: a one-click Measure speed runs a short hashcat benchmark for that mode with the kernels the run will use (pure, or optimized with -O; hashcat 7 can only measure optimized ones, and the estimate then says it is approximate), and the Speed test results are reused. With Skip or Limit set no times are shown. The queue shows the time of each step and the total. The panel can be hidden.

**Command Preview**
The Command panel above Start shows the exact hashcat or john command Start will run (one per step for a queue), updated as you change the form. Explain lists each option with a plain line on what it does; Copy puts the command on the clipboard, quoted for your shell. Problems Start would hit, such as a session name that already has a checkpoint, show there before you press Start.

**Hash Type Detection**
Several hash types can share a format (MD5, NTLM and MD4 are all 32 hex characters). Shatter picks the most likely one and shows the others as chips under the hash; pick another and it is remembered for that format. Hash lists, pasted or loaded, are detected from their first lines; a list whose lines are of different types asks for the mode instead of guessing.

**Saved Sessions**
The Sessions view lists every run and queue saved with Save & exit: name, hash mode, attack, target and number of hashes, progress at save time (for wordlist-based attacks) and when it was saved. Resume continues it where it stopped; Delete removes the checkpoint (found passwords are kept). "Open file…" still resumes a checkpoint kept elsewhere.

**Process Control**
Pause, Resume, Checkpoint (Save & Exit), Restore, Kill — all wired to the actual hashcat/john process via `psutil` and `CTRL_BREAK` / `SIGINT`

**Potfile Viewer**
Searchable table of cracked hash:password pairs from both `hashcat.potfile` and `john.pot`

**Auto Tool Setup**
Discovers Hashcat and JtR automatically on first run. On Windows, downloads them from within the app. On Linux, guides you to install via package manager. The downloads are pinned releases (hashcat 8.1.0, John 1.9.1-ce) from their official GitHub pages, and each must match a SHA-256 recorded in Shatter; a file that does not match is deleted and nothing is installed. Settings › Wordlists downloads rockyou and three other SecLists password lists, each checked against a recorded SHA-256 the same way.

---

## Architecture

The main files:

```
Shatter/
├── shatter.pyw           # Entry point (pywebview window)
├── core/
│   ├── hc_engine.py      # Hashcat command building and execution
│   ├── jtr_engine.py     # John the Ripper command building and execution
│   ├── engine_base.py    # Abstract base class for engines
│   ├── crack_manager.py  # Orchestrates between Hashcat and JtR engines
│   ├── process.py        # Subprocess lifecycle (pause, resume, checkpoint, kill)
│   ├── detector.py       # Hash type detection (NTH + regex fallback)
│   ├── cap_parser.py     # Scapy-based .cap → hc22000 converter
│   ├── potfile_parser.py # Hashcat & JtR potfile parsing
│   ├── sanitizer.py      # CLI argument validation
│   ├── tool_paths.py     # Hashcat & JtR auto-discovery and validation
│   └── log_config.py     # Logging setup (rotating file + console)
├── ui/
│   ├── api.py            # Python ↔ JS bridge (pywebview js_api)
│   ├── api_crack.py      # Crack / restore / checkpoint mixin
│   ├── api_config.py     # Config and tool path management mixin
│   ├── api_download.py   # Hashcat & JtR download mixin
│   └── web/              # Frontend: index.html, shatter.css (all styles), js/ (scripts)
├── tests/                # pytest suite (unit + GPU integration tests)
└── temp/                 # Runtime config, sessions, logs
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

---

## Security

To report a vulnerability, see [SECURITY.md](SECURITY.md).

---

## Ethical use

Use Shatter only on hashes, files and systems you own or have written permission to test. Cracking passwords you are not authorised to test is illegal in most countries.

---

## License

[MIT License](LICENSE)

---

Built with Claude Code; design, testing and review by me.
