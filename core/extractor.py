import logging
import subprocess
import sys
from pathlib import Path

from core.cap_parser import cap_to_hc22000_string

def _python_command() -> list[str]:
    """How to run a .py *2john tool: this Python from source; in the built
    app the app itself (core/script_runner.py), as most Windows machines have
    no Python on PATH."""
    if not getattr(sys, "frozen", False):
        return [sys.executable]
    from core.script_runner import RUN_FLAG
    return [sys.executable, RUN_FLAG]

log = logging.getLogger(__name__)

_IS_WIN = sys.platform == "win32"


def _tool_name(base: str, ext: str) -> str:
    """Return platform-appropriate tool name.

    On Windows *2john binaries end with the given *ext* (.exe, .py, .pl).
    On Linux the compiled tools have no extension; script tools keep theirs.
    """
    if ext in (".py", ".pl"):
        return f"{base}{ext}"  # scripts keep extension everywhere
    return f"{base}{ext}" if _IS_WIN else base


# Mapping: file extension -> (base tool name, native extension, extra args)
_HASH_EXTRACTORS_RAW: dict[str, tuple[str, str, list[str]]] = {
    ".zip":  ("zip2john",     ".exe", []),
    ".rar":  ("rar2john",     ".exe", []),
    ".7z":   ("7z2john",      ".pl",  []),
    ".pdf":  ("pdf2john",     ".pl",  []),
    ".docx": ("office2john",  ".py",  []),
    ".xlsx": ("office2john",  ".py",  []),
    ".pptx": ("office2john",  ".py",  []),
    ".doc":  ("office2john",  ".py",  []),
    ".xls":  ("office2john",  ".py",  []),
    ".kdbx": ("keepass2john", ".exe", []),
    ".ssh":  ("ssh2john",     ".py",  []),
    ".gpg":  ("gpg2john",     ".exe", []),
    ".pfx":  ("pfx2john",     ".py",  []),
}

# Build the runtime mapping with platform-correct names
HASH_EXTRACTORS: dict[str, tuple[str, list[str]]] = {
    ext: (_tool_name(base, native_ext), extra)
    for ext, (base, native_ext, extra) in _HASH_EXTRACTORS_RAW.items()
}

# Where distro packages put the *2john scripts (Arch: /usr/lib/john).
_SYSTEM_JTR_DIRS: tuple[Path, ...] = () if _IS_WIN else (Path("/usr/lib/john"), Path("/usr/share/john"))


def resolve_tool(jtr_dir: Path, base: str, ext: str) -> list[str] | None:
    """Return the command prefix that runs a *2john tool, or None if not found.

    Looks in jtr_dir, then the distro script dirs, then PATH. Scripts get their
    interpreter prepended; distro packages often ship them without extension.
    """
    import shutil
    if ext in (".py", ".pl"):
        names = [f"{base}{ext}", base]
    else:
        names = [f"{base}{ext}"] if _IS_WIN else [base]

    found: Path | None = None
    for d in ([jtr_dir] if jtr_dir else []) + list(_SYSTEM_JTR_DIRS):
        found = next((d / n for n in names if (d / n).is_file()), None)
        if found:
            break
    if found is None:
        which = shutil.which(base)
        if not which:
            return None
        found = Path(which)

    if found.suffix == ".py":
        return [*_python_command(), str(found)]
    if found.suffix == ".pl":
        perl = shutil.which("perl")
        if not perl:
            # John's Windows build ships the script but no Perl to run it.
            raise FileNotFoundError(
                f"{found.name} is a Perl script and Perl was not found on PATH. "
                "Install Perl (on Windows, for example Strawberry Perl) and start Shatter again.")
        return [perl, str(found)]
    return [str(found)]


_ASN1CRYPTO_MISSING = (
    "pfx2john.py needs the Python package asn1crypto, which Shatter does not include. "
    "Run John's pfx2john.py with a Python that has it (pip install asn1crypto), "
    "then paste the hash it prints into the hash field.")


# Extensions handled natively by cap_parser (not via *2john tools)
CAP_EXTENSIONS = {".cap", ".pcap", ".pcapng"}

import os

def _calculate_timeout(filepath: str, base: int = 30, per_mb: int = 10, max_timeout: int = 300) -> int:
    try:
        size_mb = os.path.getsize(filepath) / (1024 * 1024)
    except OSError:
        return base
    return min(base + int(size_mb * per_mb), max_timeout)

from core.result import ParseResult

def extract_hash_from_file(filepath: str, jtr_dir: Path) -> ParseResult:
    """
    Try to extract a hash from an encrypted file.
    Returns: ParseResult
    """
    ext = Path(filepath).suffix.lower()

    if ext in CAP_EXTENSIONS:
        res = cap_to_hc22000_string(filepath)
        if not res.ok:
            return ParseResult(error=res.error)
        return ParseResult(data=res.data, engine="hashcat")

    extractor = HASH_EXTRACTORS.get(ext)

    if not extractor:
        supported = ', '.join(sorted(set(HASH_EXTRACTORS) | CAP_EXTENSIONS))
        return ParseResult(error=f"No extractor for '{ext}' files. Supported: {supported}")

    tool, extra = extractor
    base, native_ext, _ = _HASH_EXTRACTORS_RAW[ext]
    try:
        prefix = resolve_tool(jtr_dir, base, native_ext)
    except FileNotFoundError as e:
        return ParseResult(error=str(e))
    if prefix is None:
        return ParseResult(error=f"'{tool}' not found in {jtr_dir}, the system John dirs or PATH.")

    cmd: list[str] = prefix + extra + [filepath]

    log.info("Running: %s", ' '.join(cmd))
    timeout = _calculate_timeout(filepath)

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        output = result.stdout.strip()
        if not output and "asn1crypto" in result.stderr:
            # pfx2john.py imports asn1crypto; its own advice (pip install)
            # does nothing for the packaged app, which runs it with its own Python.
            return ParseResult(error=_ASN1CRYPTO_MISSING)
        if not output and result.stderr.strip():
            return ParseResult(error=f"{tool} error: {result.stderr.strip()}")
        if not output:
            return ParseResult(error=f"{tool} returned no output.")

        lines = output.splitlines()
        raw_hash_line = ""
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(("warning:", "file ", "usage:", "note:")):
                continue

            if ':$' in stripped or stripped.startswith('$'):
                raw_hash_line = stripped
                break

        if not raw_hash_line:
            return ParseResult(error=f"No valid hash pattern found in {tool} output.")

        return ParseResult(data=raw_hash_line, engine="jtr")

    except FileNotFoundError:
        return ParseResult(error=f"'{tool}' not found. Install John the Ripper and ensure it's in PATH.")
    except subprocess.TimeoutExpired:
        return ParseResult(error=f"'{tool}' timed out.")
    except Exception as e:
        return ParseResult(error=f"Extraction failed: {e}")
