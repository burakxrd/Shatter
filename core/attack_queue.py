"""core/attack_queue.py — attack queue steps, built-in ladders and the queue file.

A step is the attack part of the run settings (attack mode, wordlists, rules,
mask, charsets, increment). Everything else (target, hash mode, device,
potfile, ...) is shared by every step of a queue.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime
from pathlib import Path

STEP_KEYS = (
    "attack_mode", "wordlist", "wordlist2", "rules", "mask",
    "custom_charset_1", "custom_charset_2", "custom_charset_3", "custom_charset_4",
    "increment", "increment_min", "increment_max",
)

_WORDLIST_MODES = ("0", "1", "6", "7", "9")
_MASK_MODES = ("3", "6", "7")
_SPLIT = re.compile(r"[\\/]")


def step_from_settings(settings: dict) -> dict:
    """The attack keys of settings, without empty values."""
    step = {}
    for k in STEP_KEYS:
        v = settings.get(k)
        if v in (None, "", False, []):
            continue
        step[k] = list(v) if k == "rules" else v
    return step


def _name(path: str) -> str:
    # Windows and POSIX separators alike: the label shows the file name only.
    return _SPLIT.split(path)[-1]


def step_label(step: dict) -> str:
    """One line describing the step, with file names only."""
    mode = step.get("attack_mode") or "0"
    wl = _name(step["wordlist"]) if step.get("wordlist") else "(no wordlist)"
    mask = step.get("mask") or "(no mask)"
    if mode == "1":
        wl2 = _name(step["wordlist2"]) if step.get("wordlist2") else "(no wordlist)"
        label = f"Combinator {wl} + {wl2}"
    elif mode == "3":
        label = f"Mask {mask}"
    elif mode == "6":
        label = f"Hybrid {wl} + {mask}"
    elif mode == "7":
        label = f"Hybrid {mask} + {wl}"
    else:
        label = " + ".join([f"Wordlist {wl}"] + [_name(r) for r in step.get("rules", [])])
    if step.get("increment") and mode in _MASK_MODES:
        lo = step.get("increment_min") or "1"
        hi = step.get("increment_max") or str(mask.count("?") or len(mask))
        label += f", lengths {lo}–{hi}"
    return label


def step_problem(step: dict) -> str | None:
    """What keeps the step from running, or None."""
    mode = step.get("attack_mode") or "0"
    if mode in _WORDLIST_MODES and not step.get("wordlist"):
        return "needs a wordlist"
    if mode == "1" and not step.get("wordlist2"):
        return "needs a wordlist"
    if mode in _MASK_MODES and not step.get("mask"):
        return "needs a mask"
    return None


def rules_dir(hashcat_dir: Path | None) -> Path | None:
    """The folder of rule files that came with hashcat."""
    candidates = []
    if hashcat_dir is not None:
        candidates.append(Path(hashcat_dir) / "rules")
    candidates.append(Path("/usr/share/hashcat/rules"))
    return next((c for c in candidates if c.is_dir()), None)


def builtin_ladders(wordlist: str | None, rules: Path | None) -> list[dict]:
    """The built-in ladders; wordlist steps use the given wordlist."""
    def rule(*names: str) -> list[str]:
        if rules is None:
            return []
        for n in names:
            if (rules / n).is_file():
                return [str(rules / n)]
        return []

    def wl(*rule_names: str) -> dict:
        s: dict = {"attack_mode": "0"}
        if wordlist:
            s["wordlist"] = wordlist
        r = rule(*rule_names) if rule_names else []
        if r:
            s["rules"] = r
        return s

    def mask(m: str, hi: int, mode: str = "3") -> dict:
        s = {"attack_mode": mode, "mask": m, "increment": True,
             "increment_min": "1", "increment_max": str(hi)}
        if mode != "3" and wordlist:
            s["wordlist"] = wordlist
        return s

    best = ("best66.rule", "best64.rule")
    return [
        {"name": "Quick check", "builtin": True, "steps": [wl()],
         "description": "Tries each password in your wordlist once. "
                        "Finds the passwords people use most."},
        {"name": "Common passwords with variations", "builtin": True,
         "steps": [wl(), wl(*best)],
         "description": "Your wordlist, then each word with common changes "
                        "such as Password1 or p@ssword."},
        {"name": "Short brute force", "builtin": True, "steps": [mask("?a" * 6, 6)],
         "description": "Every mix of letters, digits and symbols, up to 6 characters."},
        {"name": "Thorough", "builtin": True,
         "description": "All of the above, a bigger set of changes, words with 4 digits "
                        "added, then everything up to 7 characters. Can take days.",
         "steps": [
            wl(), wl(*best), wl("rockyou-30000.rule"),
            mask("?d" * 4, 4, mode="6"), mask("?a" * 7, 7)]},
    ]


@dataclass
class QueueFile:
    """What Restore needs to continue a queue saved by Save & exit."""
    session: str
    steps: list[dict]
    states: list[str]
    cracked: list[int]
    current: int
    hash_value: str
    m_value: str
    settings: dict
    rows: list[dict] = field(default_factory=list)
    potfile: str | None = None

    def save(self, path: Path) -> None:
        data = {"shatter_queue": 1, **asdict(self)}
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: Path) -> "QueueFile":
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise ValueError(f"Not a Shatter queue file: {path}") from e
        if not isinstance(data, dict) or data.get("shatter_queue") != 1:
            raise ValueError(f"Not a Shatter queue file: {path}")
        names = {f.name for f in fields(cls)}
        try:
            q = cls(**{k: v for k, v in data.items() if k in names})
        except TypeError as e:
            raise ValueError(f"Damaged queue file: {path}") from e
        # These values name files the queue writes and deletes: only the
        # shapes Shatter itself writes are accepted.
        from core.sanitizer import validate_cli_arg
        ok, _ = validate_cli_arg("session_name", q.session if isinstance(q.session, str) else "")
        if not ok:
            raise ValueError(f"Damaged queue file (session name): {path}")
        if q.potfile is not None and Path(q.potfile) != queue_file_path(q.session).with_name(f"{q.session}.pot"):
            raise ValueError(f"Damaged queue file (potfile): {path}")
        if (not isinstance(q.steps, list) or len(q.states) != len(q.steps)
                or len(q.cracked) != len(q.steps) or not 0 <= q.current < len(q.steps)):
            raise ValueError(f"Damaged queue file (steps): {path}")
        return q


def queue_file_path(session: str) -> Path:
    from core import hc_engine  # read at call time: tests move SESSIONS_DIR
    return hc_engine.SESSIONS_DIR / f"{session}.queue.json"


def default_session_name(now: datetime) -> str:
    return now.strftime("queue-%Y%m%d-%H%M%S")
