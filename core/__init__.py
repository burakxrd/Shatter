"""core — Backend logic package for Shatter.

Provides a single source of truth for the project root and temp directory.
Handles both development and PyInstaller frozen (packaged) modes.
"""

import os
import sys
from pathlib import Path


def data_root(frozen: bool, platform: str, executable: str, env: dict) -> Path:
    """Where Shatter keeps user data (temp/, sessions, downloaded tools).

    - Development: the project root.
    - Windows build: the folder of Shatter.exe (a portable folder).
    - Linux build: $XDG_DATA_HOME/shatter (~/.local/share/shatter). An
      AppImage runs from a read-only mount, and the tar.gz folder may be
      installed somewhere the user cannot write, so data never goes there.
    """
    if not frozen:
        return Path(__file__).resolve().parent.parent
    if platform == "win32":
        return Path(executable).resolve().parent
    xdg = env.get("XDG_DATA_HOME") or ""
    if not Path(xdg).is_absolute():   # the XDG spec: ignore unset or relative values
        xdg = str(Path(env.get("HOME") or Path.home()) / ".local" / "share")
    return Path(xdg) / "shatter"


# APP_ROOT   → user data (temp/, sessions, downloaded hashcat/John)
# BUNDLE_DIR → bundled assets (ui/web/, assets/); sys._MEIPASS when frozen
APP_ROOT = data_root(getattr(sys, "frozen", False), sys.platform, sys.executable, dict(os.environ))
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))

TEMP_DIR = APP_ROOT / "temp"
TEMP_DIR.mkdir(parents=True, exist_ok=True)
# temp/ holds pasted hashes, cracked passwords and potfiles: the owner's
# alone, whatever the umask (the files inside cannot be reached through it).
if os.name == "posix":
    try:
        os.chmod(TEMP_DIR, 0o700)
    except OSError:
        pass
# Windows: look up programs (7z, perl, john) on PATH only, never in the
# current folder first, where a download folder could plant one.
if sys.platform == "win32":
    os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")
