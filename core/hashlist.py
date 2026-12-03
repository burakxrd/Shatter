"""core/hashlist.py — the target of a crack run as a list of entries.

Reads a pasted hash or a hash list once, recognises whether its lines carry
usernames (plain ``user:hash``, pwdump, ``/etc/shadow``), and prepares the
input file each engine needs. The user's own file is never modified.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_PWDUMP = re.compile(r"^([^:]+):\d+:([0-9A-Fa-f]{32}):([0-9A-Fa-f]{32}):::")
_SHADOW = re.compile(r"^([^:]+):(\$[^:]+):\d*:")
_HEX = re.compile(r"^[0-9A-Fa-f]+$")
_HEX_HASH_LENGTHS = {16, 32, 40, 56, 64, 96, 128}

# Modes whose hashes contain ':' themselves; Auto never treats them as user:hash.
_COLON_MODES = {"22000", "22001", "2500", "5500", "5600", "13100", "18200"}

# How many lines detection looks at.
_SAMPLE = 200

JOHN_LABEL = re.compile(r"^#(\d+)$")


@dataclass
class Entry:
    line_no: int          # 1-based among non-empty lines
    account: str | None
    hash: str


def _norm(hash_text: str) -> str:
    """Join key: hex-only hashes compare case-insensitively, others exactly."""
    h = hash_text.strip()
    return h.lower() if _HEX.match(h) else h


@dataclass
class HashList:
    kind: str                       # "plain" | "user" | "pwdump" | "shadow"
    entries: list[Entry]
    needs_username: bool
    _index: dict[str, list[Entry]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for e in self.entries:
            self._index.setdefault(_norm(e.hash), []).append(e)

    def find(self, hash_text: str) -> list[Entry]:
        return self._index.get(_norm(hash_text), [])

    def by_account(self, account: str) -> list[Entry]:
        return [e for e in self.entries if e.account == account]

    def by_line(self, line_no: int) -> Entry | None:
        if 1 <= line_no <= len(self.entries):
            return self.entries[line_no - 1]
        return None

    @property
    def has_accounts(self) -> bool:
        return any(e.account for e in self.entries)


def _looks_like_user_line(line: str) -> bool:
    if ":" not in line:
        return False
    user, rest = line.split(":", 1)
    if not user or _HEX.match(user):
        return False  # hash:salt, not user:hash
    if rest.startswith("$"):
        return True
    return bool(_HEX.match(rest)) and len(rest) in _HEX_HASH_LENGTHS


def _detect(lines: list[str], mode: str | None) -> str:
    sample = lines[:_SAMPLE]
    if not sample:
        return "plain"
    if all(_PWDUMP.match(ln) for ln in sample):
        return "pwdump"
    if all(_SHADOW.match(ln) for ln in sample):
        return "shadow"
    if (mode or "") not in _COLON_MODES and all(_looks_like_user_line(ln) for ln in sample):
        return "user"
    return "plain"


def load_hashlist(text: str, mode: str | None, usernames: str = "auto") -> HashList:
    """Build the list model from pasted text or a list file's content.

    usernames: "auto" (detect), "yes" (every line is user:hash), "no" (plain).
    """
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if usernames == "yes":
        kind = "user"
    elif usernames == "no":
        kind = "plain"
    else:
        kind = _detect(lines, mode)

    entries: list[Entry] = []
    for n, line in enumerate(lines, 1):
        account: str | None = None
        hash_text = line
        if kind == "pwdump" and (m := _PWDUMP.match(line)):
            account = m.group(1)
            hash_text = m.group(2) if mode == "3000" else m.group(3)
        elif kind == "shadow" and (m := _SHADOW.match(line)):
            account, hash_text = m.group(1), m.group(2)
        elif kind == "user" and ":" in line:
            account, hash_text = line.split(":", 1)
        entries.append(Entry(n, account, hash_text))

    return HashList(kind=kind, entries=entries, needs_username=kind in ("user", "shadow"))


def _write_lines(dest: Path, lines: list[str]) -> Path:
    dest.write_text("".join(f"{ln}\n" for ln in lines), encoding="utf-8")
    return dest


def write_hashcat_input(hl: HashList, original: Path | None, dest: Path) -> Path:
    """The file hashcat should read.

    plain and pwdump lists go as they are (hashcat reads pwdump itself);
    user and shadow lists become account:hash lines in dest, for --username.
    """
    if original is not None and hl.kind in ("plain", "pwdump"):
        return original
    if hl.kind in ("user", "shadow"):
        return _write_lines(dest, [f"{e.account}:{e.hash}" for e in hl.entries])
    return _write_lines(dest, [e.hash for e in hl.entries])


def write_john_input(hl: HashList, original: Path | None, dest: Path) -> Path:
    """The file John should read.

    John labels lines without a username '?', so a plain list gets one
    '#<line>' label per line; lists with usernames go as they are.
    """
    if hl.kind == "plain":
        return _write_lines(dest, [f"#{e.line_no}:{e.hash}" for e in hl.entries])
    if original is not None:
        return original
    return _write_lines(dest, [f"{e.account}:{e.hash}" for e in hl.entries])
