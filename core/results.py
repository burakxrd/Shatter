"""core/results.py — collect the cracked entries of one run as rows.

Rows come from hashcat's outfile (``hash:plain``), from ``--show`` output
(``user:hash:plain`` or ``hash:plain``) and from John (``label`` + plain).
Each list entry yields at most one row; a hash that matches no entry (modes
that hashcat writes back in another form, such as 22000) yields one row per
written hash and password, without an account. Never a guessed account.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass

from core.hashlist import JOHN_LABEL, Entry, HashList
from core.potfile_parser import decode_hex_password


@dataclass(frozen=True)
class ResultRow:
    account: str | None
    hash: str
    password: str
    source: str  # "run" | "potfile"

    def to_dict(self) -> dict:
        return {
            "account": self.account,
            "hash": self.hash,
            "password": self.password,
            "empty": self.password == "",
            "source": self.source,
        }


def _strip_eol(line: str) -> str:
    # Only the line ending: spaces can be part of a password.
    return line.rstrip("\r\n")


class ResultCollector:
    def __init__(self, hl: HashList) -> None:
        self._hl = hl
        self._rows: list[ResultRow] = []
        self._done_entries: set[int] = set()       # id() of cracked entries
        self._unmatched: set[tuple[str, str]] = set()
        self._recovered = 0

    # ── sources ──

    def _add(self, entries: list[Entry], hash_text: str, plain: str, source: str) -> list[ResultRow]:
        new: list[ResultRow] = []
        if entries:
            for e in entries:
                if id(e) in self._done_entries:
                    continue
                self._done_entries.add(id(e))
                new.append(ResultRow(e.account, e.hash, plain, source))
        else:
            key = (hash_text, plain)
            if key not in self._unmatched:
                self._unmatched.add(key)
                new.append(ResultRow(None, hash_text, plain, source))
        self._rows.extend(new)
        return new

    def add_outfile_lines(self, lines: list[str], source: str = "run") -> list[ResultRow]:
        """hashcat --outfile-format 1,2 lines: hash[:salt]:plain."""
        new: list[ResultRow] = []
        for raw in lines:
            line = _strip_eol(raw)
            if ":" not in line:
                continue
            hash_text, plain = line.rsplit(":", 1)
            new += self._add(self._hl.find(hash_text), hash_text,
                             decode_hex_password(plain), source)
        return new

    def add_show_lines(self, lines: list[str], with_username: bool) -> list[ResultRow]:
        """hashcat --show lines; source "potfile". Already cracked entries are skipped."""
        new: list[ResultRow] = []
        for raw in lines:
            line = _strip_eol(raw)
            if ":" not in line:
                continue
            account = None
            if with_username:
                account, line = line.split(":", 1)
                if ":" not in line:
                    continue
            hash_text, plain = line.rsplit(":", 1)
            entries = self._hl.find(hash_text)
            if account is not None:
                entries = [e for e in entries if e.account == account] or entries
            new += self._add(entries, hash_text, decode_hex_password(plain), "potfile")
        return new

    def add_john(self, label: str, plain: str, source: str) -> list[ResultRow]:
        """A John result: label is '#<line>' (labelled copy), an account, or '?'."""
        if m := JOHN_LABEL.match(label):
            entry = self._hl.by_line(int(m.group(1)))
            entries = [entry] if entry else []
            return self._add(entries, entry.hash if entry else "", plain, source)
        if label and label != "?":
            return self._add(self._hl.by_account(label), "", plain, source)
        return self._add([], "", plain, source)

    def set_recovered(self, n: int) -> None:
        self._recovered = max(self._recovered, n)

    # ── state ──

    @property
    def rows(self) -> list[ResultRow]:
        return list(self._rows)

    @property
    def total(self) -> int:
        return len(self._hl.entries)

    @property
    def has_accounts(self) -> bool:
        return self._hl.has_accounts

    def summary(self) -> tuple[int, int]:
        cracked = max(len(self._done_entries) + len(self._unmatched), self._recovered)
        if self.total == 0:
            return cracked, 0  # list unknown (restore whose list file is gone)
        return min(cracked, self.total), self.total

    @property
    def all_cracked(self) -> bool:
        return self.total > 0 and len(self._done_entries) == self.total


def export_text(rows: list[ResultRow]) -> str:
    """account:password per row, or hash:password for rows without an account."""
    return "".join(f"{r.account if r.account else r.hash}:{r.password}\n" for r in rows)


def export_csv(rows: list[ResultRow]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["account", "hash", "password", "source"])
    for r in rows:
        w.writerow([r.account or "", r.hash, r.password, r.source])
    return buf.getvalue()
