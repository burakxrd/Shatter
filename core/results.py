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
    key: str = ""  # stable id: a later row with the same key replaces it
    step: int | None = None  # attack queue step that found it

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "step": self.step,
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
        self._done_entries: dict[int, int] = {}    # id(entry) -> index in _rows
        self._unmatched: set[tuple[str, str]] = set()
        self._recovered = 0
        # The attack queue step running now; stamped on new rows.
        self.step: int | None = None

    # ── sources ──

    def _add(self, entries: list[Entry], hash_text: str, plain: str, source: str,
             authoritative: bool = False, account: str | None = None) -> list[ResultRow]:
        """New rows (and, when authoritative, corrected ones) for these entries."""
        out: list[ResultRow] = []
        if entries:
            for e in entries:
                idx = self._done_entries.get(id(e))
                if idx is not None:
                    old = self._rows[idx]
                    if authoritative and old.password != plain:
                        # John's live line loses ':' prefixes and edge spaces;
                        # its --show output is exact.
                        fixed = ResultRow(old.account, old.hash, plain, old.source, old.key, old.step)
                        self._rows[idx] = fixed
                        out.append(fixed)
                    continue
                self._done_entries[id(e)] = len(self._rows)
                row = ResultRow(e.account, e.hash, plain, source, f"e{e.line_no}", self.step)
                self._rows.append(row)
                out.append(row)
        else:
            key = (f"{account or ''}|{hash_text}", plain)
            if key not in self._unmatched:
                self._unmatched.add(key)
                row = ResultRow(account, hash_text, plain, source, f"u{len(self._unmatched)}", self.step)
                self._rows.append(row)
                out.append(row)
        return out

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

    def add_john(self, label: str, plain: str, source: str,
                 authoritative: bool = False) -> list[ResultRow]:
        """A John result: label is '#<line>' (labelled copy), an account, or '?'.

        authoritative (John's --show) corrects a row first seen on a live line.
        """
        if m := JOHN_LABEL.match(label):
            entry = self._hl.by_line(int(m.group(1)))
            entries = [entry] if entry else []
            return self._add(entries, entry.hash if entry else "", plain, source, authoritative)
        if label and label != "?":
            entries = self._hl.by_account(label)
            # A login John took from the hash line itself (NetNTLM and the
            # like): it is John's own name for the line, not a guess.
            return self._add(entries, "", plain, source, authoritative,
                             account=None if entries else label)
        return self._add([], "", plain, source, authoritative)

    def restore_rows(self, rows: list[dict]) -> list[ResultRow]:
        """Re-add rows saved by a queue (Save & exit), with their steps."""
        out: list[ResultRow] = []
        saved_step = self.step
        try:
            for d in rows:
                self.step = d.get("step")
                entries = [e for e in self._hl.find(d.get("hash") or "")
                           if e.account == d.get("account")]
                out += self._add(entries, d.get("hash") or "", d.get("password") or "",
                                 d.get("source") or "run", account=d.get("account"))
        finally:
            self.step = saved_step
        return out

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
    """account:password per row, hash:password without an account, or the
    password alone when John named neither."""
    out = []
    for r in rows:
        name = r.account or r.hash
        out.append(f"{name}:{r.password}\n" if name else f"{r.password}\n")
    return "".join(out)


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: str) -> str:
    """Cracked passwords and usernames come from the target: a cell that a
    spreadsheet would run as a formula gets a leading apostrophe."""
    return f"'{value}" if value.startswith(_FORMULA_START) else value


def export_csv(rows: list[ResultRow]) -> str:
    """CSV for spreadsheets. Cells starting with = + - @ get a leading ' so
    they are not run as formulas; the text export keeps passwords exact."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["account", "hash", "password", "source"])
    for r in rows:
        w.writerow([_csv_cell(r.account or ""), _csv_cell(r.hash), _csv_cell(r.password), r.source])
    return buf.getvalue()
