"""core/wordlists.py — Download well-known password lists from SecLists.

Each list is fetched from a pinned SecLists commit and checked against a
SHA-256 recorded here, so the file Shatter keeps is the one that was
reviewed. rockyou comes as a .tar.gz with one member; it is streamed out
under a fixed name (no path from the archive is used).
"""

import logging
import os
import tarfile
from collections.abc import Callable
from pathlib import Path

from core.downloader import _download_file

log = logging.getLogger(__name__)

SECLISTS_COMMIT = "7a5ba4399ce9ab6a41a87aff18faf8c44b2fc795"
_RAW = "https://raw.githubusercontent.com/danielmiessler/SecLists/{commit}/{path}"

# id -> what the Settings view shows and how to fetch it.
CATALOG: dict[str, dict] = {
    "rockyou": {
        "name": "rockyou",
        "file": "rockyou.txt",
        "path": "Passwords/Leaked-Databases/rockyou.txt.tar.gz",
        "sha256": "47c070a029bcdb4cbd0e02c69fed136ef46dce4048ddbadf177daa5e885b8172",
        "archive_member": "rockyou.txt",
        "download_bytes": 53291283,
        "final_bytes": 139921497,
        "words": "14.3 million",
        "size": "134 MB",
        "about": "The classic: real passwords from the 2009 RockYou leak. The default choice for a wordlist attack.",
    },
    "xato-1m": {
        "name": "xato-net top 1 million",
        "file": "xato-net-10-million-passwords-1000000.txt",
        "path": "Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt",
        "sha256": "424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51",
        "download_bytes": 8557632,
        "final_bytes": 8557632,
        "words": "1 million",
        "size": "8.6 MB",
        "about": "The million most common passwords from a 10-million-password collection, most common first.",
    },
    "ncsc-100k": {
        "name": "NCSC top 100,000",
        "file": "100k-most-used-passwords-NCSC.txt",
        "path": "Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt",
        "sha256": "c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0",
        "download_bytes": 835538,
        "final_bytes": 835538,
        "words": "100,000",
        "size": "0.8 MB",
        "about": "The UK National Cyber Security Centre's list of the most used breached passwords.",
    },
    "darkweb-10k": {
        "name": "darkweb2017 top 10,000",
        "file": "darkweb2017_top-10000.txt",
        "path": "Passwords/Common-Credentials/darkweb2017_top-10000.txt",
        "sha256": "479f095b0dfbae07546245441f64a45b7137352617b4caf25b81ea551e67c9af",
        "download_bytes": 82603,
        "final_bytes": 82603,
        "words": "10,000",
        "size": "80 KB",
        "about": "A short list of the most common passwords: a quick first try.",
    },
}


def installed_path(list_id: str, dest_dir: Path) -> Path | None:
    """The downloaded file of a list, or None when it is not there or is not
    the size the verified download has (truncated, or some other file)."""
    entry = CATALOG.get(list_id)
    if not entry:
        return None
    p = dest_dir / entry["file"]
    try:
        return p if p.is_file() and p.stat().st_size == entry["final_bytes"] else None
    except OSError:
        return None


def remove_partial(dest_dir: Path) -> None:
    """Delete .part files a closed app left mid-download."""
    if dest_dir.is_dir():
        for p in dest_dir.glob("*.part"):
            p.unlink(missing_ok=True)


def list_wordlists(dest_dir: Path) -> list[dict]:
    """The catalog for the Settings view, with each list's installed path."""
    out = []
    for list_id, e in CATALOG.items():
        p = installed_path(list_id, dest_dir)
        out.append({"id": list_id, "name": e["name"], "words": e["words"], "size": e["size"],
                    "about": e["about"], "path": str(p) if p else None})
    return out


def download_wordlist(
    list_id: str,
    dest_dir: Path,
    on_progress: Callable[[int, int], None] | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    on_extract: Callable[[], None] | None = None,
) -> Path:
    """Download one list into dest_dir and return its path.

    A checksum mismatch deletes the download and raises ValueError; a
    cancel raises InterruptedError. Nothing is left half-written: files are
    written under a .part name and renamed when complete.
    """
    entry = CATALOG.get(list_id)
    if entry is None:
        raise ValueError(f"Unknown wordlist: {list_id}")
    dest_dir.mkdir(parents=True, exist_ok=True)
    url = _RAW.format(commit=SECLISTS_COMMIT, path=entry["path"])
    download = dest_dir / (Path(entry["path"]).name + ".part")
    final = dest_dir / entry["file"]
    try:
        digest = _download_file(url, download, on_progress, is_cancelled)
        if digest != entry["sha256"]:
            raise ValueError(
                f"{entry['name']} does not match its recorded checksum (expected "
                f"{entry['sha256'][:12]}..., got {digest[:12]}...). The download was deleted; try again.")
        if "archive_member" in entry:
            if on_extract:
                on_extract()
            _extract_member(download, entry["archive_member"], final, is_cancelled)
        else:
            os.replace(download, final)
    finally:
        download.unlink(missing_ok=True)
    log.info("Wordlist %s ready: %s", list_id, final)
    return final


def _extract_member(archive: Path, member: str, final: Path,
                    is_cancelled: Callable[[], bool] | None) -> None:
    """Stream one regular-file member of a .tar.gz to `final`, in one pass
    over the archive (no member index, so Cancel is checked throughout)."""
    part = final.with_name(final.name + ".part")
    try:
        with tarfile.open(archive, "r|gz") as tar:
            for info in tar:
                if is_cancelled and is_cancelled():
                    raise InterruptedError("Download cancelled by user.")
                if info.name.removeprefix("./") != member:
                    continue
                if not info.isreg():
                    raise ValueError(f"{member} in {archive.name} is not a regular file.")
                src = tar.extractfile(info)
                with open(part, "wb") as out:
                    for chunk in iter(lambda: src.read(1 << 20), b""):
                        if is_cancelled and is_cancelled():
                            raise InterruptedError("Download cancelled by user.")
                        out.write(chunk)
                break
            else:
                raise ValueError(f"{archive.name} has no {member} in it. The download was deleted; try again.")
        os.replace(part, final)
    finally:
        part.unlink(missing_ok=True)
