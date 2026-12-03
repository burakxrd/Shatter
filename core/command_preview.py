"""core/command_preview.py — the exact command Start would run, built without running it.

The preview uses the engines' own argv builders on throwaway engine objects,
so the text matches what Start runs and the live engines (their session,
outfile and input file) are never touched. Nothing is written or deleted.
"""

from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path

from core.hashlist import HashList, john_input_path, load_hashlist

_WINDOWS = sys.platform == "win32"

# A list file bigger than this is sampled: only its kind matters here.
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

_MASK_HELP = "Mask: ?l lower, ?u upper, ?d digit, ?s symbol, ?a all of them; other characters stay as they are."
_TARGET_HELP = "The hashes to crack."


def _quote(argv: list[str]) -> str:
    return subprocess.list2cmdline(argv) if _WINDOWS else shlex.join(argv)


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


def _load_target(hash_value: str, mode: str | None, settings: dict,
                 notes: list[str]) -> tuple[HashList, Path | None]:
    """The run's list model, read the cheap way, and the user's list file."""
    path = settings.get("hash_file_path")
    if not path:
        return load_hashlist(hash_value, mode, settings.get("usernames") or "auto"), None
    original = Path(path)
    if original.stat().st_size <= _FULL_READ_LIMIT:
        text = original.read_text(encoding="utf-8-sig", errors="replace")
    else:
        lines = []
        with open(original, "r", encoding="utf-8-sig", errors="replace") as f:
            for _, line in zip(range(_SAMPLE_LINES), f):
                lines.append(line)
        text = "".join(lines)
        notes.append("The list's format was read from its first lines.")
    return load_hashlist(text, mode, settings.get("usernames") or "auto"), original


def _pasted(hl: HashList) -> str:
    return "the pasted hash" if len(hl.entries) == 1 else "the pasted hashes"


def _hashcat_command(mgr, hash_value: str, m_value: str, settings: dict,
                     label: str, notes: list[str]) -> dict:
    from core.hc_engine import HashcatEngine
    live = mgr.hc_engine
    eng = HashcatEngine(live.hashcat_exe, live.hashcat_dir)
    hl, original = _load_target(hash_value, m_value, settings, notes)
    eng.last_hashlist = hl
    argv = eng._build_hashcat_cmd(m_value, settings, original)
    target = eng.last_input
    if target != original:
        what = _pasted(hl) if original is None else "a cleaned copy of the list"
        note = f"Shatter writes {what} to {target.name} when you press Start."
        if note not in notes:
            notes.append(note)
    return {"label": label, "argv": argv, "text": _quote(argv),
            "parts": _hashcat_parts(argv, settings, target)}


def _john_command(mgr, hash_value: str, settings: dict, notes: list[str]) -> dict:
    import core.jtr_engine as je
    eng = je.JtrEngine(mgr.jtr_engine.jtr_dir)
    hl, original = _load_target(hash_value, None, settings, notes)
    dest = je.TEMP_DIR / f"jtr_list_{eng._session_id(settings)}.txt"
    target = john_input_path(hl, original, dest)
    argv = eng._build_jtr_cmd(settings.get("jtr_format") or None, settings, target)
    if target != original:
        what = _pasted(hl) if original is None else "a labelled copy of the list"
        notes.append(f"Shatter writes {what} to {target.name} when you press Start.")
    if (settings.get("attack_mode") or "0") == "0" and not settings.get("wordlist"):
        notes.append("Without a wordlist John runs its default modes: single, wordlist, then incremental.")
    return {"label": "", "argv": argv, "text": _quote(argv), "parts": _john_parts(argv, target)}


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
        notes = out["notes"]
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
                    _hashcat_command(mgr, hash_value, m_value, s, f"Step {i + 1}", notes))
        elif engine == "jtr":
            out["commands"].append(_john_command(mgr, hash_value, settings, notes))
        else:
            out["commands"].append(_hashcat_command(mgr, hash_value, m_value, settings, "", notes))
    except (OSError, ValueError) as e:
        out["commands"], out["error"] = [], str(e)
    return out
