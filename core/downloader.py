"""core/downloader.py — Download Hashcat & JtR (Windows) from pinned releases.

Handles:
- The release Shatter installs, pinned by URL and SHA-256 (PINNED)
- File download with progress reporting
- Archive extraction (.7z via 7-Zip or py7zr, .zip via zipfile)
- Post-extraction directory discovery

A download that does not match its pinned SHA-256 is deleted and nothing is
installed. A newer hashcat or John reaches users with a Shatter update that
moves the pin (or by picking a folder in Settings).
"""

import logging
import sys
import zipfile
from collections.abc import Callable
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen, Request

log = logging.getLogger(__name__)

# The releases Shatter installs. hashcat's SHA-256 is the one GitHub
# publishes for the asset; John's release publishes none, so its value was
# taken from the asset when it was pinned (2026-12-05).
PINNED = {
    "hashcat": {
        "version": "8.1.0",
        "name": "hashcat-8.1.0.7z",
        "browser_download_url": "https://github.com/hashcat/hashcat/releases/download/v8.1.0/hashcat-8.1.0.7z",
        "digest": "sha256:876b8f03c980580a5293334476ddf9ebf5781c4f730c87373c1b4d44eeea97a0",
        "size": 23049543,
    },
    "jtr": {
        "version": "1.9.1-ce",
        "name": "winX64_1_JtR.zip",
        "browser_download_url": "https://github.com/openwall/john-packages/releases/download/v1.9.1-ce/winX64_1_JtR.zip",
        "digest": "sha256:bab72da045d151c0482eb415ce172376323f58148ba395b51e0fe93ef23eb014",
        "size": 62900185,
    },
}


def _download_file(
    url: str,
    dest: Path,
    on_progress: Callable[[int, int], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    max_bytes: int | None = None,
) -> str:
    """Download a file from url to dest, calling on_progress(downloaded, total)
    periodically. With max_bytes (a pinned file's size), a longer response
    is cut off and deleted rather than written out in full."""
    req = Request(url, headers={"User-Agent": "Shatter/1.0"})
    with urlopen(req, timeout=600) as resp:
        total = int(resp.headers.get("Content-Length", 0))
        downloaded = 0

        with open(dest, "wb") as f:
            while True:
                if is_cancelled and is_cancelled():
                    f.close()
                    dest.unlink(missing_ok=True)
                    raise InterruptedError("Download cancelled by user.")
                chunk = resp.read(64 * 1024)
                if not chunk:
                    break
                f.write(chunk)
                downloaded += len(chunk)
                if max_bytes is not None and downloaded > max_bytes:
                    f.close()
                    dest.unlink(missing_ok=True)
                    raise ValueError(f"{dest.name} is larger than the pinned file; it was deleted.")
                if on_progress:
                    on_progress(downloaded, total)

    digest = _sha256(dest)
    log.info("Downloaded %s (%d bytes, sha256 %s)", dest.name, downloaded, digest)
    return digest


def published_sha256(asset: dict) -> str | None:
    """The SHA-256 GitHub publishes for a release asset ("digest":
    "sha256:<hex>"), or None when the release has none (older assets)."""
    digest = asset.get("digest") or ""
    algo, _, value = digest.partition(":")
    value = value.strip().lower()
    if algo.lower() == "sha256" and len(value) == 64 and all(c in "0123456789abcdef" for c in value):
        return value
    return None


def verify_download(path: Path, asset: dict, actual: str | None = None) -> None:
    """Check a downloaded asset against its pinned SHA-256.

    A mismatch, or no checksum at all, deletes the file and raises ValueError.
    """
    expected = published_sha256(asset)
    if expected is None:
        # Fail closed: nothing unverified is unpacked and run.
        path.unlink(missing_ok=True)
        raise ValueError(f"{path.name} has no SHA-256 to check it against; it was not installed.")
    actual = actual or _sha256(path)
    if actual != expected:
        path.unlink(missing_ok=True)
        raise ValueError(
            f"{path.name} does not match its pinned checksum "
            f"(expected {expected[:12]}..., got {actual[:12]}...). The download "
            "was deleted; try again."
        )
    log.info("%s: SHA-256 matches the published checksum.", path.name)


def _sha256(path: Path) -> str:
    """SHA-256 of a file."""
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_extract_zip(archive: Path, dest: Path) -> None:
    """Extract a .zip archive with path traversal protection (Zip Slip)."""
    dest_resolved = dest.resolve()
    with zipfile.ZipFile(archive, "r") as z:
        for member in z.infolist():
            target = (dest / member.filename).resolve()
            if not target.is_relative_to(dest_resolved):
                raise ValueError(
                    f"Blocked path traversal in archive: {member.filename}"
                )
        z.extractall(dest)


def _extract_7z(archive: Path, dest: Path) -> None:
    """Extract a .7z archive into dest, refusing anything that escapes it.

    Links are refused before extraction: an archive with a link "a -> /etc"
    and a file "a/x" would write through the link while it is unpacked,
    before any check on the result could run. hashcat's releases have none.
    The archive is then unpacked into a scratch dir inside dest; every path
    must resolve inside that dir before it is moved in.
    """
    import os
    import shutil
    _refuse_7z_links(archive)
    tmp = dest / ".extract_tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    try:
        _extract_7z_raw(archive, tmp)
        root = tmp.resolve()
        for dirpath, dirnames, filenames in os.walk(tmp):
            for name in dirnames + filenames:
                if not (Path(dirpath) / name).resolve().is_relative_to(root):
                    raise ValueError(f"Blocked path traversal in archive: {name}")
        _merge_into(tmp, dest)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _refuse_7z_links(archive: Path) -> None:
    """Raise ValueError if the .7z holds a symlink or junction (headers only).

    Fails closed: an archive whose headers cannot be read is refused, since
    the check after extraction would come too late to stop a write through
    a link.
    """
    try:
        import py7zr
    except ImportError:
        raise ImportError(
            "py7zr is needed to check .7z downloads (pip install py7zr), or "
            "download hashcat manually from https://hashcat.net/hashcat/ "
            "and set the path in Settings → Tool Paths."
        )
    try:
        with py7zr.SevenZipFile(archive, "r") as z:
            members = list(z.files)
    except Exception as e:
        raise ValueError(
            f"Could not check {archive.name} for links ({e}); it was not extracted. "
            "Download hashcat manually from https://hashcat.net/hashcat/ and set "
            "the path in Settings → Tool Paths."
        ) from e
    for f in members:
        if f.is_symlink or f.is_junction:
            raise ValueError(f"Refusing an archive that contains a link: {f.filename}")


def _merge_into(src: Path, dst: Path) -> None:
    """Move src's contents into dst, replacing files the archive ships and
    keeping everything else (the portable potfile, user rules, ...)."""
    import shutil
    for item in src.iterdir():
        target = dst / item.name
        if item.is_dir() and not item.is_symlink() and target.is_dir() and not target.is_symlink():
            _merge_into(item, target)
            continue
        if target.is_dir() and not target.is_symlink():
            shutil.rmtree(target)
        elif target.exists() or target.is_symlink():
            target.unlink()
        shutil.move(str(item), str(target))


def _extract_7z_raw(archive: Path, dest: Path) -> None:
    """Extract a .7z archive (no containment checks; see _extract_7z).

    Strategy:
      1. Try system/bundled 7z.exe (handles BCJ2 and all filters)
      2. Fall back to py7zr (pure-Python, but lacks BCJ2 support)
    """
    # ── Attempt 1: subprocess 7z (reliable, handles BCJ2) ──
    import shutil
    exe_7z = shutil.which("7z") or shutil.which("7z.exe")
    if not exe_7z:
        # Check common Windows paths
        for candidate in [
            Path("C:/Program Files/7-Zip/7z.exe"),
            Path("C:/Program Files (x86)/7-Zip/7z.exe"),
        ]:
            if candidate.is_file():
                exe_7z = str(candidate)
                break

    if exe_7z:
        try:
            import subprocess as _sp
            kwargs = {}
            if sys.platform == "win32":
                kwargs["creationflags"] = _sp.CREATE_NO_WINDOW
            result = _sp.run(
                [exe_7z, "x", str(archive), f"-o{dest}", "-y"],
                capture_output=True, text=True, timeout=120, **kwargs,
            )
            if result.returncode == 0:
                log.info("Extracted .7z via system 7z")
                return
            log.warning("7z subprocess failed (rc=%d): %s", result.returncode, result.stderr[:200])
        except Exception as e:
            log.warning("7z subprocess error: %s", e)

    # ── Attempt 2: py7zr (pure Python fallback) ──
    try:
        import py7zr
    except ImportError:
        raise ImportError(
            "Could not extract .7z archive. Either install 7-Zip (https://7-zip.org) "
            "or download hashcat manually from https://hashcat.net/hashcat/ "
            "and set the path in Settings → Tool Paths."
        )
    try:
        with py7zr.SevenZipFile(archive, "r") as z:
            z.extractall(dest)
    except Exception as e:
        err_msg = str(e)
        if "BCJ2" in err_msg or "not supported" in err_msg:
            raise RuntimeError(
                "Extraction failed (BCJ2 compression not supported). "
                "Either install 7-Zip (https://7-zip.org) and retry, "
                "or download hashcat manually from https://hashcat.net/hashcat/ "
                "and set the path in Settings → Tool Paths."
            ) from e
        raise


def _fetch_and_extract(
    asset: dict,
    dest_dir: Path,
    on_progress: Callable[[int, int], None] | None,
    is_cancelled: Callable[[], bool] | None,
) -> None:
    """Download a release asset into dest_dir, verify it, extract it there
    (.7z or .zip) and delete the archive."""
    url = asset["browser_download_url"]
    filename = asset["name"]
    log.info("Downloading %s from %s", filename, url)

    dest_dir.mkdir(parents=True, exist_ok=True)
    archive_path = dest_dir / filename

    try:
        digest = _download_file(url, archive_path, on_progress, is_cancelled,
                                max_bytes=asset.get("size"))
    except HTTPError as e:
        archive_path.unlink(missing_ok=True)
        raise ConnectionError(
            f"The pinned download of {filename} returned HTTP {e.code}. Pick the "
            "tool's folder in Settings, or update Shatter.") from e
    except URLError as e:
        archive_path.unlink(missing_ok=True)
        raise ConnectionError(
            f"Could not reach GitHub ({e.reason}). Check your internet connection.") from e
    verify_download(archive_path, asset, digest)

    log.info("Extracting %s...", filename)
    try:
        if filename.endswith(".7z"):
            _extract_7z(archive_path, dest_dir)
        else:
            _safe_extract_zip(archive_path, dest_dir)
    finally:
        archive_path.unlink(missing_ok=True)


def download_hashcat(
    dest_dir: Path,
    on_progress: Callable[[int, int], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> Path:
    """Download the pinned hashcat release and extract it.

    Args:
        dest_dir: Directory to extract into (e.g. APP_ROOT / "hashcat").
        on_progress: Optional callback(downloaded_bytes, total_bytes).

    Returns:
        Path to the directory containing hashcat binary.

    Raises:
        FileNotFoundError: If the release asset or exe can't be found.
        ImportError: If py7zr is needed but not installed.
        RuntimeError: If on Linux (use package manager instead).
    """
    if sys.platform != "win32":
        raise RuntimeError(
            "Auto-download is only available on Windows. "
            "On Linux, install hashcat via your package manager:\n"
            "  Ubuntu/Debian: sudo apt install hashcat\n"
            "  Fedora:        sudo dnf install hashcat\n"
            "  Arch:          sudo pacman -S hashcat\n"
            "Then set the path in Settings → Tool Paths."
        )

    asset = PINNED["hashcat"]
    log.info("Installing hashcat %s", asset["version"])
    _fetch_and_extract(asset, dest_dir, on_progress, is_cancelled)

    # Find hashcat binary in extracted contents
    exe_name = "hashcat.exe" if sys.platform == "win32" else "hashcat"
    for item in sorted(dest_dir.iterdir()):
        if item.is_dir() and "hashcat" in item.name.lower():
            exe = item / exe_name
            if exe.is_file():
                log.info("Hashcat installed at %s", item)
                return item

    # Maybe extracted flat (no subdirectory)
    if (dest_dir / exe_name).is_file():
        return dest_dir

    raise FileNotFoundError(f"{exe_name} not found after extraction.")


def download_jtr(
    dest_dir: Path,
    on_progress: Callable[[int, int], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> Path:
    """Download the pinned John the Ripper release and extract it.

    Args:
        dest_dir: Directory to extract into (e.g. APP_ROOT / "johntheripper").
        on_progress: Optional callback(downloaded_bytes, total_bytes).

    Returns:
        Path to the JtR "run" directory containing *2john tools.

    Raises:
        FileNotFoundError: If the release asset or run dir can't be found.
        RuntimeError: If on Linux (use package manager instead).
    """
    if sys.platform != "win32":
        raise RuntimeError(
            "Auto-download is only available on Windows. "
            "On Linux, install John the Ripper via your package manager:\n"
            "  Ubuntu/Debian: sudo apt install john\n"
            "  Fedora:        sudo dnf install john\n"
            "  Arch:          sudo pacman -S john\n"
            "Then set the path in Settings → Tool Paths."
        )

    asset = PINNED["jtr"]
    log.info("Installing John the Ripper %s", asset["version"])
    _fetch_and_extract(asset, dest_dir, on_progress, is_cancelled)

    # Find the "run" directory containing *2john tools
    markers = ["zip2john.exe", "zip2john", "office2john.py", "rar2john.exe"]
    for run_dir in dest_dir.rglob("run"):
        if run_dir.is_dir() and any((run_dir / m).is_file() for m in markers):
            log.info("JtR run directory found at %s", run_dir)
            return run_dir

    raise FileNotFoundError("JtR run directory not found after extraction.")
