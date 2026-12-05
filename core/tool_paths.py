"""core.tool_paths — Hashcat & JtR path discovery, validation, and persistence.

First-run flow:
  1. Load saved paths from config
  2. Validate them (exe exists + runs)
  3. If invalid → auto-search common locations + PATH
  4. If still not found → user picks manually via setup dialog
  5. Save valid paths → never ask again
"""

import logging
import re
import shutil
import subprocess
import sys
from pathlib import Path

from core import APP_ROOT

log = logging.getLogger(__name__)

# ──────────────────────────────────────────────
#  Common search locations (Windows-focused)
# ──────────────────────────────────────────────

# Only folders other accounts cannot write: any local user may create
# C:\hashcat or C:\Tools, and a planted hashcat.exe there would run as
# whoever starts Shatter. Such installs are picked once with Browse.
_HASHCAT_SEARCH = [
    APP_ROOT / "hashcat",
    Path("C:/Program Files/hashcat"),
    Path("C:/Program Files (x86)/hashcat"),
]

_JTR_SEARCH = [
    APP_ROOT / "johntheripper" / "run",
    APP_ROOT / "john" / "run",
    Path("C:/Program Files/john/run"),
    Path("C:/Program Files (x86)/john/run"),
]

# download_jtr() unpacks the release archive here, keeping its top folder
# (e.g. johntheripper/JtR/run), so its run dir is one level down.
_JTR_DOWNLOAD_ROOTS = [APP_ROOT / "johntheripper"]

if sys.platform == "win32":
    _home = Path.home()
    _HASHCAT_SEARCH += [
        _home / "hashcat",
        _home / "Desktop" / "hashcat",
        _home / "Downloads" / "hashcat",
        _home / "Tools" / "hashcat",
    ]
    _JTR_SEARCH += [
        _home / "john" / "run",
        _home / "Tools" / "john" / "run",
    ]
else:
    # Linux / macOS — common package manager and manual install locations
    _HASHCAT_SEARCH += [
        Path("/usr/bin"),
        Path("/usr/local/bin"),
        Path("/snap/bin"),
        Path("/opt/hashcat"),
        Path.home() / "hashcat",
        Path.home() / ".local" / "bin",
    ]
    _JTR_SEARCH += [
        Path("/usr/share/john"),
        Path("/usr/lib/john"),
        Path("/opt/john/run"),
        Path("/usr/local/share/john"),
        Path("/snap/john-the-ripper/current/run"),
        Path.home() / "john" / "run",
    ]


# ──────────────────────────────────────────────
#  Validation
# ──────────────────────────────────────────────

def _find_hashcat_exe(directory: Path) -> Path | None:
    for name in ("hashcat.exe", "hashcat"):
        exe = directory / name
        if exe.is_file():
            return exe
    return None


_VERSION_TIMEOUT = 120  # seconds


def _version_key(path: Path) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", path.name))


def _with_versioned_subdirs(search_dir: Path) -> list[Path]:
    """search_dir itself, then its hashcat-<version> subfolders, newest first.

    download_hashcat() extracts the release into <APP_ROOT>/hashcat/hashcat-<ver>/.
    """
    dirs = [search_dir]
    try:
        subs = [p for p in search_dir.iterdir()
                if p.is_dir() and p.name.lower().startswith("hashcat")]
    except OSError:
        subs = []
    return dirs + sorted(subs, key=_version_key, reverse=True)


def validate_hashcat(directory: str | Path) -> Path | None:
    d = Path(directory)
    if not d.is_dir():
        return None
    exe = _find_hashcat_exe(d)
    if not exe:
        return None
    try:
        r = subprocess.run(
            [str(exe), "--version"],
            # hashcat 8.x builds cache/module_options.dll.cache on its first
            # run (~30 s on Windows). A shorter timeout kills it before the
            # cache is written, so every later validation would time out too.
            capture_output=True, text=True, timeout=_VERSION_TIMEOUT, cwd=str(d),
            # CREATE_NO_WINDOW is safe here: this is --version only, no CTRL_BREAK needed.
            # (stream_process uses SW_HIDE instead for actual cracking sessions.)
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        if r.returncode == 0 and r.stdout.strip():
            log.info("Hashcat validated: %s (%s)", exe, r.stdout.strip())
            return exe
    except Exception as e:
        log.debug("Hashcat validation failed at %s: %s", exe, e)
    return None


def validate_jtr(run_dir: str | Path) -> Path | None:
    d = Path(run_dir)
    if not d.is_dir():
        return None
    markers = ["zip2john.exe", "zip2john", "office2john.py", "rar2john.exe"]
    if any((d / m).is_file() for m in markers):
        log.info("JtR validated: %s", d)
        return d
    return None


# ──────────────────────────────────────────────
#  Auto-discovery
# ──────────────────────────────────────────────

def find_hashcat() -> Path | None:
    for search_dir in _HASHCAT_SEARCH:
        for candidate in _with_versioned_subdirs(search_dir):
            exe = validate_hashcat(candidate)
            if exe:
                return exe
    which = shutil.which("hashcat") or shutil.which("hashcat.exe")
    if which:
        exe_path = Path(which)
        if validate_hashcat(exe_path.parent):
            return exe_path
    log.warning("Hashcat not found in any common location.")
    return None


def find_jtr() -> Path | None:
    for search_dir in _JTR_SEARCH:
        result = validate_jtr(search_dir)
        if result:
            return result
    for root in _JTR_DOWNLOAD_ROOTS:
        try:
            runs = sorted(root.glob("*/run"))
        except OSError:
            runs = []
        for run_dir in runs:
            result = validate_jtr(run_dir)
            if result:
                return result
    which = shutil.which("john") or shutil.which("john.exe")
    if which:
        run_dir = Path(which).parent
        if validate_jtr(run_dir):
            return run_dir
    log.warning("John the Ripper not found in any common location.")
    return None


# ──────────────────────────────────────────────
#  Path State (module-level, set once at startup)
# ──────────────────────────────────────────────

hashcat_exe: Path | None = None
hashcat_dir: Path | None = None
jtr_dir: Path | None = None


def configure(config: dict) -> dict[str, str]:
    global hashcat_exe, hashcat_dir, jtr_dir
    result = {"hashcat_dir": "", "jtr_dir": ""}

    saved_hc = config.get("hashcat_dir", "")
    if saved_hc:
        exe = validate_hashcat(saved_hc)
        if exe:
            hashcat_exe = exe
            hashcat_dir = exe.parent
            result["hashcat_dir"] = str(hashcat_dir)

    if not hashcat_exe:
        exe = find_hashcat()
        if exe:
            hashcat_exe = exe
            hashcat_dir = exe.parent
            result["hashcat_dir"] = str(hashcat_dir)

    saved_jtr = config.get("jtr_dir", "")
    if saved_jtr:
        d = validate_jtr(saved_jtr)
        if d:
            jtr_dir = d
            result["jtr_dir"] = str(jtr_dir)

    if not jtr_dir:
        d = find_jtr()
        if d:
            jtr_dir = d
            result["jtr_dir"] = str(jtr_dir)

    log.info("Tool paths — hashcat: %s, jtr: %s", hashcat_exe, jtr_dir)
    return result


def set_hashcat_dir(path: str) -> bool:
    global hashcat_exe, hashcat_dir
    exe = validate_hashcat(path)
    if exe:
        hashcat_exe = exe
        hashcat_dir = exe.parent
        return True
    return False


def set_jtr_dir(path: str) -> bool:
    global jtr_dir
    d = validate_jtr(path)
    if d:
        jtr_dir = d
        return True
    return False


# ──────────────────────────────────────────────
#  Potfile locations
# ──────────────────────────────────────────────

def hashcat_potfile_candidates() -> list[Path]:
    """Possible hashcat potfiles, most specific first.

    Portable/Windows installs keep the potfile next to the binary; distro
    packages on Linux use the XDG data dir (older versions ~/.hashcat).
    """
    home = Path.home()
    paths = [hashcat_dir / "hashcat.potfile"] if hashcat_dir else []
    # hashcat prefers a legacy ~/.hashcat folder over the XDG one when it exists.
    return paths + [
        home / ".hashcat" / "hashcat.potfile",
        home / ".local" / "share" / "hashcat" / "hashcat.potfile",
    ]


def jtr_potfile_candidates() -> list[Path]:
    """Possible John the Ripper potfiles, most specific first."""
    paths = [jtr_dir / "john.pot", jtr_dir / "run" / "john.pot"] if jtr_dir else []
    return paths + [Path.home() / ".john" / "john.pot"]


# Folders a distro/system package installs binaries into. hashcat and john
# run from there use the per-user profile folder, not the binary's folder.
_SYSTEM_BIN_DIRS = {Path(p) for p in (
    "/usr/bin", "/usr/local/bin", "/bin", "/usr/sbin", "/opt/homebrew/bin",
    "/usr/lib/john", "/usr/share/john", "/usr/libexec/john",
)}


def active_hashcat_potfile() -> Path | None:
    """The potfile the configured hashcat writes to (it may not exist yet).

    Windows and portable installs keep it next to the binary. A system install
    uses ~/.hashcat when that folder exists, else $XDG_DATA_HOME/hashcat.
    Never falls back to another install's potfile.
    """
    import os
    if hashcat_dir is None:
        return None
    if sys.platform == "win32" or Path(hashcat_dir) not in _SYSTEM_BIN_DIRS:
        return Path(hashcat_dir) / "hashcat.potfile"
    home = Path.home()
    if (home / ".hashcat").is_dir():
        return home / ".hashcat" / "hashcat.potfile"
    data = Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share")
    return data / "hashcat" / "hashcat.potfile"


def active_jtr_potfile() -> Path | None:
    """The potfile the configured John writes to (it may not exist yet).

    A jumbo build run from its own folder keeps john.pot next to the binary;
    a distro install (scripts in a system folder, john on PATH) uses ~/.john.
    """
    if jtr_dir is not None and Path(jtr_dir) not in _SYSTEM_BIN_DIRS:
        d = Path(jtr_dir)
        for run_dir in (d, d / "run"):
            if (run_dir / "john").is_file() or (run_dir / "john.exe").is_file():
                return run_dir / "john.pot"
    if jtr_dir is None and not shutil.which("john"):
        return None
    return Path.home() / ".john" / "john.pot"


def shown_potfiles() -> list[Path]:
    """The existing potfiles of the configured tools: what the Potfile view
    reads and what Clear deletes."""
    return [p for p in (active_hashcat_potfile(), active_jtr_potfile()) if p and p.is_file()]
