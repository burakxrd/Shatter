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

JOHN_LABEL = re.compile(r"^#(\d+)$")


@dataclass
class Entry:
    line_no: int          # 1-based among non-empty lines
    account: str | None
    hash: str
    raw: str = ""         # the line as the user gave it
    # Fields `john --show` prints after the password for this line
    # (pwdump keeps rid:lm:nt:::, shadow keeps its aging fields).
    trailing: int = 0


def _norm(hash_text: str) -> str:
    """Join key: hex-only hashes compare case-insensitively, others exactly.
    In hex:salt the hex part is folded too (hashcat writes it in lower case
    in --outfile and --show); the salt keeps its case."""
    h = hash_text.strip()
    if _HEX.match(h):
        return h.lower()
    head, sep, rest = h.partition(":")
    if sep and _HEX.match(head):
        return head.lower() + sep + rest
    return h


@dataclass
class HashList:
    kind: str                       # "plain" | "user" | "pwdump" | "shadow"
    entries: list[Entry]
    needs_username: bool
    _index: dict[str, list[Entry]] = field(default_factory=dict, repr=False)
    _accounts: dict[str, list[Entry]] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for e in self.entries:
            self._index.setdefault(_norm(e.hash), []).append(e)
            if e.account is not None:
                self._accounts.setdefault(e.account, []).append(e)

    def find(self, hash_text: str) -> list[Entry]:
        return self._index.get(_norm(hash_text), [])

    def by_account(self, account: str) -> list[Entry]:
        return self._accounts.get(account, [])

    @property
    def has_colon_hashes(self) -> bool:
        return any(":" in e.hash for e in self.entries)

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
    # Every line must agree: a list whose later lines differ is read as plain.
    sample = lines
    if not sample:
        return "plain"
    if all(_PWDUMP.match(ln) for ln in sample):
        return "pwdump"
    if all(_SHADOW.match(ln) for ln in sample):
        return "shadow"
    if (mode or "") not in _COLON_MODES and all(_looks_like_user_line(ln) for ln in sample):
        return "user"
    return "plain"


def scan_kind(lines, mode: str | None, usernames: str = "auto") -> tuple[str, bool]:
    """(kind, any line has ':') for a stream of lines, without keeping them.

    Same answer as load_hashlist's detection, for lists too big to load.
    """
    pwdump = shadow = user = True
    colon = seen = False
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        seen = True
        colon = colon or ":" in line
        pwdump = pwdump and bool(_PWDUMP.match(line))
        shadow = shadow and bool(_SHADOW.match(line))
        user = user and _looks_like_user_line(line)
    if usernames == "yes":
        return "user", colon
    if usernames == "no" or not seen:
        return "plain", colon
    if pwdump:
        return "pwdump", colon
    if shadow:
        return "shadow", colon
    if (mode or "") not in _COLON_MODES and user:
        return "user", colon
    return "plain", colon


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
        trailing = 0
        if kind == "pwdump" and (m := _PWDUMP.match(line)):
            account = m.group(1)
            hash_text = m.group(2) if mode == "3000" else m.group(3)
            trailing = line.count(":")          # john keeps every field after the login
        elif kind == "shadow" and (m := _SHADOW.match(line)):
            account, hash_text = m.group(1), m.group(2)
            trailing = line.count(":") - 1      # john replaces the hash field
        elif kind == "user" and ":" in line:
            account, hash_text = line.split(":", 1)
            # *2john lines go on after the hash (zip2john: file:archive::path);
            # john --show prints those fields behind the password.
            trailing = line.count(":") - 1
        entries.append(Entry(n, account, hash_text, line, trailing))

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
    if hl.kind == "pwdump":
        # Pasted pwdump stays pwdump, so --show --username can name the accounts.
        return _write_lines(dest, [e.raw for e in hl.entries])
    if hl.kind in ("user", "shadow"):
        return _write_lines(dest, [f"{e.account}:{e.hash}" for e in hl.entries])
    return _write_lines(dest, [e.hash for e in hl.entries])


def john_input_path(hl: HashList, original: Path | None, dest: Path) -> Path:
    """The file write_john_input gives John, without writing anything."""
    if hl.kind == "plain" and not hl.has_colon_hashes:
        return dest
    return original if original is not None else dest


def write_john_input(hl: HashList, original: Path | None, dest: Path) -> Path:
    """The file John should read.

    John labels lines without a username '?', so a plain list gets one
    '#<line>' label per line; lists with usernames go as they are.
    """
    if hl.kind == "plain" and not hl.has_colon_hashes:
        return _write_lines(dest, [f"#{e.line_no}:{e.hash}" for e in hl.entries])
    # Formats with ':' inside the hash (NetNTLM, AS-REP, hash:salt) would read
    # '#n' as the login and shift every field: give them to John as they are.
    if original is not None:
        return original
    return _write_lines(dest, [e.raw for e in hl.entries])
