"""core/command_preview.py — the exact command Start would run, built without running it.

The preview uses the engines' own argv builders on throwaway engine objects,
so the text matches what Start runs and the live engines (their session,
outfile and input file) are never touched. Nothing is written or deleted.
"""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

from core.hashlist import HashList, john_input_path, load_hashlist, scan_kind
from core.john_formats import john_format_for

_WINDOWS = sys.platform == "win32"

# A list file bigger than this is scanned for its format, not loaded.
_FULL_READ_LIMIT = 20 * 1024 * 1024
_SAMPLE_LINES = 10_000

_ATTACKS = {
    "0": "Attack mode 0 (wordlist): tries each line of the wordlist, with the rules if any.",
    "1": "Attack mode 1 (combinator): every word of the left wordlist joined with every word of the right one.",
    "3": "Attack mode 3 (mask): tries every combination the mask allows.",
    "6": "Attack mode 6 (hybrid): each wordlist word followed by the mask.",
    "7": "Attack mode 7 (hybrid): the mask followed by each wordlist word.",
    "9": "Attack mode 9 (association): each hash tried with its own hint word.",
}

_HC_VALUE_HELP = {
    "-m": "Hash type: hashcat mode {v}.",
    "-d": "Device #{v} runs the attack.",
    "-w": "Workload profile {v}: 1 low, 2 default, 3 high, 4 nightmare (the desktop may lag).",
    "--session": "Session name: Save & exit and Restore continue the run under it.",
    "--restore-file-path": "Where hashcat keeps this session's checkpoint (Shatter's sessions folder).",
    "--hwmon-temp-abort": "Stop if the device reaches {v} °C.",
    "--potfile-path": "Use this potfile instead of hashcat's own.",
    "--increment-min": "Shortest mask length to try: {v}.",
    "--increment-max": "Longest mask length to try: {v}.",
    "-s": "Skip the first {v} candidates.",
    "--limit": "Stop after {v} candidates.",
    "--outfile": "Cracked passwords also go to this file, so Shatter can show them even without the potfile.",
    "--outfile-format": "Outfile lines as hash:password (format 1,2).",
    "-r": "Rule file: each word is also tried with every change this file lists.",
    "-1": "Custom charset ?1: {v}",
    "-2": "Custom charset ?2: {v}",
    "-3": "Custom charset ?3: {v}",
    "-4": "Custom charset ?4: {v}",
}

_HC_FLAG_HELP = {
    "--status": "Print a status block regularly; Shatter reads the progress from it.",
    "--status-timer=2": "A status block every 2 seconds.",
    "-O": "Optimized kernels: faster, but they limit the password length (often to 31 characters).",
    "--restore-disable": "No checkpoint file: a run without a session name cannot be restored.",
    "--potfile-disable": "Don't read or write the potfile: hashes cracked before are cracked again.",
    "--self-test-disable": "Skip hashcat's kernel self-test at startup.",
    "--increment": "Also try the mask's shorter beginnings.",
    "--username": "Lines start with a username: hashcat skips it and keeps it with the result.",
}

_VALUE_FLAGS = {"-a", "-m", "-d", "-w", "-r", "-s", "-l", "-1", "-2", "-3", "-4",
                "--session", "--outfile-format", "--hwmon-temp-abort", "--increment-min", "--increment-max"}

_MASK_HELP = "Mask: ?l lower, ?u upper, ?d digit, ?s symbol, ?a all of them; other characters stay as they are."
_TARGET_HELP = "The hashes to crack."


_PS_SAFE = re.compile(r"^[A-Za-z0-9_\-./:\\=]+$")
_PS_QUOTES = "'\u2018\u2019\u201a\u201b"


def ps_join(argv: list[str]) -> str:
    """A PowerShell command line (Windows Terminal's default shell).

    Anything but plain characters goes in single quotes, where PowerShell
    expands nothing ($, backtick) and a comma does not make an array. A
    quoted program path needs the call operator &.
    """
    def q(tok: str) -> str:
        if _PS_SAFE.match(tok):
            return tok
        # PowerShell also ends a single-quoted string at the typographic
        # quotes U+2018-U+201B; each is escaped by doubling, like '.
        for c in _PS_QUOTES:
            tok = tok.replace(c, c * 2)
        return "'" + tok + "'"
    parts = [q(t) for t in argv]
    if parts and parts[0] != argv[0]:
        parts[0] = "& " + parts[0]
    return " ".join(parts)


def _quote(argv: list[str]) -> str:
    return ps_join(argv) if _WINDOWS else shlex.join(argv)


def _tokens(argv: list[str]) -> list[dict]:
    """The command line split for display: each quoted token with a kind
    (prog, flag, value, path, arg), so the page can make the flags stand
    out from long paths. Joined with spaces, the texts give `text`."""
    if _WINDOWS:
        # One token at a time; ps_join puts "& " before a quoted first token,
        # which only the program keeps.
        quoted = [ps_join([t]) for t in argv]
        quoted = [q[2:] if i and q.startswith("& ") else q for i, q in enumerate(quoted)]
    else:
        quoted = [shlex.quote(t) for t in argv]
    out = []
    prev_flag = None
    for i, (raw, q) in enumerate(zip(argv, quoted)):
        if i == 0:
            kind = "prog"
        elif raw.startswith("-"):
            kind = "flag"
        elif ("/" in raw or "\\" in raw) and len(raw) > 12:
            kind = "path"
        elif prev_flag in _VALUE_FLAGS:
            kind = "value"
        else:
            kind = "arg"
        prev_flag = raw if kind == "flag" else None
        out.append({"t": q, "k": kind})
    return out


def _hashcat_parts(argv: list[str], settings: dict, target: Path) -> list[dict]:
    parts = [{"text": argv[0], "help": "The hashcat program."}]
    a_mode = settings.get("attack_mode") or "0"
    wordlists = [settings.get("wordlist"), settings.get("wordlist2")]
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok == "-a" and i + 1 < len(argv):
            v = argv[i + 1]
            parts.append({"text": f"-a {v}", "help": _ATTACKS.get(v, f"Attack mode {v}.")})
            i += 2
            continue
        if tok in _HC_VALUE_HELP and i + 1 < len(argv):
            v = argv[i + 1]
            parts.append({"text": f"{tok} {v}", "help": _HC_VALUE_HELP[tok].format(v=v)})
            i += 2
            continue
        if tok in _HC_FLAG_HELP:
            help_text = _HC_FLAG_HELP[tok]
        elif tok == str(target):
            help_text = _TARGET_HELP
        elif tok == settings.get("mask") and a_mode in ("3", "6", "7"):
            help_text = _MASK_HELP
        elif tok in wordlists:
            help_text = ("Right wordlist: joined after each word of the left one."
                         if a_mode == "1" and tok == wordlists[1] and tok != wordlists[0]
                         else "Wordlist: one candidate password per line.")
        else:
            help_text = "Passed to hashcat as is."
        parts.append({"text": tok, "help": help_text})
        i += 1
    return parts


def _john_parts(argv: list[str], target: Path) -> list[dict]:
    parts = [{"text": argv[0], "help": "The John the Ripper program."}]
    for tok in argv[1:]:
        if tok.startswith("--format="):
            h = f"Hash format for John: {tok.split('=', 1)[1]}."
        elif tok.startswith("--wordlist="):
            h = "Wordlist: one candidate password per line."
        elif tok.startswith("--mask="):
            h = _MASK_HELP
        elif tok.startswith("--pot="):
            h = "A scratch potfile, emptied at Start: hashes cracked before are cracked again."
        elif tok.startswith("--progress-every="):
            h = "Print the progress every 2 seconds; Shatter reads it."
        elif tok == str(target):
            h = _TARGET_HELP
        else:
            h = "Passed to John as is."
        parts.append({"text": tok, "help": h})
    return parts


class _ScannedList(HashList):
    """A big list's format, scanned from every line; entries are a sample."""
    def __init__(self, kind: str, colon: bool, sample: HashList) -> None:
        super().__init__(kind=kind, entries=sample.entries,
                         needs_username=kind in ("user", "shadow"))
        self._colon = colon

    @property
    def has_colon_hashes(self) -> bool:
        # A plain list's hash is its whole line.
        return self._colon if self.kind == "plain" else super().has_colon_hashes


_scan_cache: dict[tuple, tuple[str, bool]] = {}


def _load_target(hash_value: str, mode: str | None, settings: dict,
                 notes: list[str]) -> tuple[HashList, Path | None]:
    """The run's list model and the user's list file.

    A big list is not loaded: its format is scanned from every line (cached
    by path, size and mtime), as load_hashlist detects it at Start.
    """
    usernames = settings.get("usernames") or "auto"
    path = settings.get("hash_file_path")
    if not path:
        return load_hashlist(hash_value, mode, usernames), None
    from core.sanitizer import require
    original = Path(require("path", path))
    st = original.stat()
    if st.st_size <= _FULL_READ_LIMIT:
        text = original.read_text(encoding="utf-8-sig", errors="replace")
        return load_hashlist(text, mode, usernames), original
    key = (str(original), st.st_size, st.st_mtime_ns, mode, usernames)
    if key not in _scan_cache:
        with open(original, "r", encoding="utf-8-sig", errors="replace") as f:
            _scan_cache[key] = scan_kind(f, mode, usernames)
    kind, colon = _scan_cache[key]
    with open(original, "r", encoding="utf-8-sig", errors="replace") as f:
        sample = "".join(line for _, line in zip(range(_SAMPLE_LINES), f))
    return _ScannedList(kind, colon, load_hashlist(sample, mode, "no")), original


def _pasted(hl: HashList) -> str:
    return "the pasted hash" if len(hl.entries) == 1 else "the pasted hashes"


def _hashcat_command(mgr, target_list: tuple[HashList, Path | None], m_value: str,
                     settings: dict, label: str, notes: list[str]) -> dict:
    from core.hc_engine import HashcatEngine
    live = mgr.hc_engine
    eng = HashcatEngine(live.hashcat_exe, live.hashcat_dir)
    hl, original = target_list
    eng.last_hashlist = hl
    argv = eng._build_hashcat_cmd(m_value, settings, original)
    target = eng.last_input
    if target != original:
        what = _pasted(hl) if original is None else "a cleaned copy of the list"
        note = f"Shatter writes {what} to {target.name} when you press Start."
        if note not in notes:
            notes.append(note)
    return {"label": label, "argv": argv, "text": _quote(argv), "tokens": _tokens(argv),
            "parts": _hashcat_parts(argv, settings, target)}


def _john_command(mgr, target_list: tuple[HashList, Path | None], m_value: str,
                  settings: dict, notes: list[str]) -> dict:
    import core.jtr_engine as je
    eng = je.JtrEngine(mgr.jtr_engine.jtr_dir)
    eng.jtr_exe = mgr.jtr_engine.jtr_exe   # set_tool_paths may point into run/
    hl, original = target_list
    dest = je.TEMP_DIR / f"jtr_list_{eng._session_id(settings)}.txt"
    target = john_input_path(hl, original, dest)
    fmt, note = john_format_for(settings, m_value)
    if note:
        notes.append(note)
    argv = eng._build_jtr_cmd(fmt, settings, target)
    if target != original:
        what = _pasted(hl) if original is None else "a labelled copy of the list"
        notes.append(f"Shatter writes {what} to {target.name} when you press Start.")
    if (settings.get("attack_mode") or "0") == "0" and not settings.get("wordlist"):
        notes.append("Without a wordlist John runs its default modes: single, wordlist, then incremental.")
    return {"label": "", "argv": argv, "text": _quote(argv), "tokens": _tokens(argv),
            "parts": _john_parts(argv, target)}


def _start_problem(engine: str, m_value: str, settings: dict,
                   steps: list[dict] | None) -> str | None:
    """The checks the page makes at Start (js/run.js startCrack), so the panel
    never shows a command Start would refuse. A queue's steps are checked by
    _new_queue."""
    if engine == "hashcat" and not (m_value or "").strip():
        return "Enter the hashcat mode (-m), or set the engine to Auto so John can detect it."
    if steps:
        return None
    mode = settings.get("attack_mode") or "0"
    if engine == "jtr":
        if mode not in ("0", "3"):
            return "John runs wordlist and mask attacks only; hybrid and combinator attacks need hashcat."
        if mode == "3" and not settings.get("mask"):
            return "Enter a mask, for example ?u?l?l?l?d?d."
        return None
    if mode in ("0", "1", "6", "7") and not settings.get("wordlist"):
        return "Choose a wordlist for this attack mode."
    if mode == "1" and not settings.get("wordlist2"):
        return "Combinator attacks need a second (right) wordlist."
    if mode in ("3", "6", "7") and not settings.get("mask"):
        return "Enter a mask, for example ?u?l?l?l?d?d."
    return None


def preview(mgr, hash_value: str, m_value: str, settings: dict,
            steps: list[dict] | None = None) -> dict:
    """The command(s) Start would run, or the error Start would report.

    Returns {engine, commands: [{label, argv, text, parts}], notes, error}.
    """
    out: dict = {"engine": None, "commands": [], "notes": [], "error": None}
    hash_value = hash_value or ""
    if not settings.get("hash_file_path") and not hash_value.strip():
        out["error"] = "Paste a hash or load a hash list to see the command."
        return out
    try:
        engine = mgr.resolve_engine(settings, m_value)
        out["engine"] = engine
        settings = {**settings, "engine": engine}
        if problem := _start_problem(engine, m_value, settings, steps):
            out["error"] = problem
            return out
        notes = out["notes"]
        target_list = _load_target(hash_value, None if engine == "jtr" else m_value,
                                   settings, notes)
        if steps:
            messages: list[str] = []
            queue = mgr._new_queue(hash_value, m_value, settings, steps, messages.append)
            if queue is None:
                out["error"] = " ".join(m.strip().removeprefix("[!] ") for m in messages)
                return out
            given = settings.get("session_name")
            if not given or given == "shatter":
                notes.append(f"The session name ({queue.session}) is fixed when the queue starts.")
            for i, step in enumerate(queue.steps):
                s = {**queue.settings, **step, "outfile_suffix": f"_s{i + 1}"}
                out["commands"].append(
                    _hashcat_command(mgr, target_list, m_value, s, f"Step {i + 1}", notes))
        elif engine == "jtr":
            out["commands"].append(_john_command(mgr, target_list, m_value, settings, notes))
        else:
            out["commands"].append(
                _hashcat_command(mgr, target_list, m_value, settings, "", notes))
        if _WINDOWS:
            notes.append("Copy gives a PowerShell command.")
    except (OSError, ValueError) as e:
        out["commands"], out["notes"], out["error"] = [], [], str(e)
    return out
