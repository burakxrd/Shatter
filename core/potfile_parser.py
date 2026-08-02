"""core/potfile_parser.py — Parse Hashcat & JtR potfiles.

Design decisions:
  - Generator-based (yield) → O(1) memory regardless of potfile size.
  - Single generic reader → no copy-paste between hashcat / jtr.
  - Separate line parsers for format-specific logic (rsplit strategy is the same
    today, but keeping them split allows divergence later without touching the reader).
"""

import logging
from collections.abc import Iterator
from pathlib import Path

log = logging.getLogger(__name__)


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
                line = raw_line.strip()
                if not line or line.startswith("#"):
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

    return {"hash": h, "password": _decode_hex_password(p)}


def _decode_hex_password(pwd: str) -> str:
    """Decode passwords in $HEX[...] format."""
    pwd = pwd.strip()
    if pwd.startswith("$HEX[") and pwd.endswith("]"):
        try:
            return bytes.fromhex(pwd[5:-1]).decode("utf-8", errors="replace")
        except ValueError:
            return pwd
    return pwd


# ──────────────────────────────────────────────────────────────────────
#  Public API — drop-in replacements (now generators)
# ──────────────────────────────────────────────────────────────────────

def parse_hashcat_potfile(pot_path: Path) -> Iterator[dict]:
    """Lazily yield entries from a Hashcat potfile."""
    yield from _iter_potfile(pot_path, _parse_potline, "hashcat")


def parse_jtr_potfile(pot_path: Path) -> Iterator[dict]:
    """Lazily yield entries from a JtR potfile."""
    yield from _iter_potfile(pot_path, _parse_potline, "jtr")
