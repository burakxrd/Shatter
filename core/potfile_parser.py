"""core/potfile_parser.py — Parse Hashcat & JtR potfiles.

Design decisions:
  - Generator-based (yield) → O(1) memory regardless of potfile size.
  - Single generic reader → no copy-paste between hashcat / jtr.
  - Separate line parsers for format-specific logic (rsplit strategy is the same
    today, but keeping them split allows divergence later without touching the reader).
"""

import logging
import threading
from collections.abc import Iterator
from pathlib import Path

log = logging.getLogger(__name__)

# pywebview runs each API call on its own thread: two quick deletes must not
# both read the same file, or the second write would restore the first entry.
_REWRITE_LOCK = threading.Lock()


# ──────────────────────────────────────────────────────────────────────
#  Generic potfile reader (shared between hashcat & jtr)
# ──────────────────────────────────────────────────────────────────────

def _iter_potfile(
    pot_path: Path,
    line_parser,
    source_label: str,
) -> Iterator[dict]:
    """Lazily yield parsed entries from a potfile.

    Args:
        pot_path:      Path to the .potfile / .pot file.
        line_parser:   Callable(line: str) -> dict | None
        source_label:  "hashcat" or "jtr" — stamped onto each entry.
    """
    if not pot_path or not pot_path.exists():
        return

    try:
        with open(pot_path, "r", encoding="utf-8", errors="replace") as f:
            for line_num, raw_line in enumerate(f, 1):
                line = raw_line.rstrip("\r\n")
                if not line.strip() or line.startswith("#"):
                    continue
                try:
                    entry = line_parser(line)
                    if entry:
                        entry["source"] = source_label
                        yield entry
                except (ValueError, IndexError) as e:
                    log.debug("Skipping %s potfile line %d: %s", source_label, line_num, e)
    except OSError as e:
        log.error("Failed to read %s potfile %s: %s", source_label, pot_path, e)


# ──────────────────────────────────────────────────────────────────────
#  Line parsers
# ──────────────────────────────────────────────────────────────────────

def _parse_potline(line: str) -> dict | None:
    """Parse a single potfile line (shared format: HASH:PLAINTEXT).

    Both Hashcat and JtR use the last ':' as the separator.
    """
    if ":" not in line:
        return None

    h, p = line.rsplit(":", 1)
    if not h:
        return None

    # "raw" is the field as written ($HEX[...] kept): two passwords that
    # decode to the same text stay apart, for delete.
    return {"hash": h, "password": decode_hex_password(p), "raw": p}


def decode_hex_password(pwd: str) -> str:
    """Decode passwords in $HEX[...] format."""
    if pwd.startswith("$HEX[") and pwd.endswith("]"):
        try:
            return bytes.fromhex(pwd[5:-1]).decode("utf-8", errors="replace")
        except ValueError:
            return pwd
    return pwd


# ──────────────────────────────────────────────────────────────────────
#  Public API — drop-in replacements (now generators)
# ──────────────────────────────────────────────────────────────────────

def remove_potfile_entry(pot_path: Path, hash_value: str, raw_password: str) -> int:
    """Drop the lines of a potfile with this hash and password field (as
    written in the file, see _parse_potline's "raw").

    Other lines are kept byte for byte. The file is replaced atomically,
    keeping its mode (and a symlink's target is the file changed); it is left
    untouched when nothing matches. Returns the number of lines removed.
    """
    with _REWRITE_LOCK:
        return _remove_entry_locked(pot_path.resolve(), hash_value, raw_password)


def _remove_entry_locked(pot_path: Path, hash_value: str, raw_password: str) -> int:
    import os
    import stat
    import tempfile

    data = pot_path.read_bytes()
    kept: list[bytes] = []
    removed = 0
    for raw in data.splitlines(keepends=True):
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        entry = _parse_potline(line) if line.strip() and not line.startswith("#") else None
        if entry and entry["hash"] == hash_value and entry["raw"] == raw_password:
            removed += 1
            continue
        kept.append(raw)
    if not removed:
        return 0
    fd, tmp = tempfile.mkstemp(prefix=pot_path.name + ".", dir=pot_path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(b"".join(kept))
        os.chmod(tmp, stat.S_IMODE(pot_path.stat().st_mode))
        os.replace(tmp, pot_path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return removed


def parse_hashcat_potfile(pot_path: Path) -> Iterator[dict]:
    """Lazily yield entries from a Hashcat potfile."""
    yield from _iter_potfile(pot_path, _parse_potline, "hashcat")


def parse_jtr_potfile(pot_path: Path) -> Iterator[dict]:
    """Lazily yield entries from a JtR potfile."""
    yield from _iter_potfile(pot_path, _parse_potline, "jtr")
