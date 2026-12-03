"""core/estimate.py — how many candidates an attack step tries, and how long that takes.

Candidates are counted here rather than with `hashcat --keyspace`: hashcat
reports the base keyspace without the amplifier (rules, the mask's inner
loop), so a wordlist with best64 would read as the wordlist alone.

Speeds come from hashcat's benchmark, cached per device and hash mode in
temp/speeds.json.
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
from datetime import datetime
from pathlib import Path

from core import TEMP_DIR

SPEEDS_FILE = TEMP_DIR / "speeds.json"
_SPEEDS_LOCK = threading.Lock()

_CHARSETS = {
    "l": "abcdefghijklmnopqrstuvwxyz",
    "u": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "d": "0123456789",
    "h": "0123456789abcdef",
    "H": "0123456789ABCDEF",
    "s": " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
}
_CHARSETS["a"] = _CHARSETS["l"] + _CHARSETS["u"] + _CHARSETS["d"] + _CHARSETS["s"]
_SIZES = {k: len(v) for k, v in _CHARSETS.items()}
_SIZES["b"] = 256

_line_cache: dict[tuple[str, int, int], int] = {}
_line_inflight: dict[tuple[str, int, int], threading.Event] = {}
_line_lock = threading.Lock()


def count_lines(path: str) -> int | None:
    """Lines of a file (a last line without a newline counts), or None if unreadable."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (str(path), st.st_size, st.st_mtime_ns)
    with _line_lock:
        if key in _line_cache:
            return _line_cache[key]
        # A big wordlist takes seconds to count: callers asking meanwhile
        # wait for the first count instead of reading the file again.
        waiting = _line_inflight.get(key)
        if waiting is None:
            _line_inflight[key] = threading.Event()
    if waiting is not None:
        waiting.wait()
        with _line_lock:
            return _line_cache.get(key)
    n: int | None = 0
    last = b"\n"
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                n += chunk.count(b"\n")
                last = chunk[-1:]
        if last != b"\n":
            n += 1
    except OSError:
        n = None
    finally:
        with _line_lock:
            if n is not None:
                _line_cache[key] = n
            _line_inflight.pop(key).set()
    return n


def count_rules(path: str) -> int | None:
    """Rules in a hashcat rule file: non-empty lines that are not comments."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return sum(1 for line in f if line.strip() and not line.lstrip().startswith("#"))
    except OSError:
        return None


def _charset_size(spec: str) -> int | None:
    """Size of a custom charset given on the command line (?x expanded)."""
    if not spec or "/" in spec or "\\" in spec or spec.endswith(".hcchr"):
        return None     # a charset file: not counted
    chars: set[str] = set()
    i = 0
    while i < len(spec):
        c = spec[i]
        if c == "?" and i + 1 < len(spec):
            k = spec[i + 1]
            if k == "?":
                chars.add("?")
            elif k in _CHARSETS:
                chars.update(_CHARSETS[k])
            elif k == "b":
                chars.update(chr(x) for x in range(256))
            else:
                return None
            i += 2
        else:
            chars.add(c)
            i += 1
    return len(chars)


def _mask_positions(mask: str, charsets: dict) -> list[int] | None:
    sizes = []
    i = 0
    while i < len(mask):
        c = mask[i]
        if c == "?":
            if i + 1 >= len(mask):
                return None
            k = mask[i + 1]
            if k == "?":
                sizes.append(1)
            elif k in _SIZES:
                sizes.append(_SIZES[k])
            elif k in "1234":
                n = _charset_size(charsets.get(k) or "")
                if n is None:
                    return None
                sizes.append(n)
            else:
                return None
            i += 2
        else:
            sizes.append(1)
            i += 1
    return sizes


def mask_count(mask: str, charsets: dict, lengths: tuple[int, int] | None = None) -> int | None:
    """Candidates of a mask; with lengths (lo, hi), summed over those prefix lengths."""
    sizes = _mask_positions(mask, charsets)
    if not sizes:
        return None
    if lengths is None:
        return math.prod(sizes)
    lo, hi = max(1, lengths[0]), min(len(sizes), lengths[1])
    if lo > hi:
        return None
    return sum(math.prod(sizes[:n]) for n in range(lo, hi + 1))


def _int(v, default: int) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _step_mask(step: dict) -> int | None:
    mask = step.get("mask")
    if not mask:
        return None
    charsets = {k: step.get(f"custom_charset_{k}") for k in "1234"}
    lengths = None
    if step.get("increment"):
        positions = _mask_positions(mask, charsets)
        if positions is None:
            return None
        lengths = (_int(step.get("increment_min"), 1),
                   _int(step.get("increment_max"), len(positions)))
    return mask_count(mask, charsets, lengths)


def step_candidates(step: dict) -> int | None:
    """Candidates the step tries, or None when they cannot be counted."""
    mode = str(step.get("attack_mode") or "0")
    if mode == "3":
        return _step_mask(step)
    wl = step.get("wordlist")
    words = count_lines(wl) if wl else None
    if words is None:
        return None
    if mode == "0":
        total = words
        for r in step.get("rules") or []:
            n = count_rules(r)
            if not n:
                return None
            total *= n
        return total
    if mode == "1":
        right = count_lines(step["wordlist2"]) if step.get("wordlist2") else None
        return None if right is None else words * right
    if mode in ("6", "7"):
        m = _step_mask(step)
        return None if m is None else words * m
    return None


# ── Speeds ──

_UNITS = {"": 1.0, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12, "P": 1e15}
_SPEED_RE = re.compile(r"^\s*([\d.]+)\s*([kMGTP]?)H/s")
_MACHINE_RE = re.compile(r"^\d+:\d+:-?\d+:-?\d+:[\d.]+:(\d+)\s*$")


def parse_speed_text(text: str) -> float | None:
    """H/s from hashcat's speed text, such as '31239.8 MH/s'."""
    m = _SPEED_RE.match(text or "")
    if not m:
        return None
    try:
        return float(m.group(1)) * _UNITS[m.group(2)]
    except ValueError:
        return None


def parse_benchmark_lines(lines) -> float | None:
    """Total H/s from `hashcat -b --machine-readable` output, summed over devices."""
    total, found = 0.0, False
    for line in lines:
        m = _MACHINE_RE.match(line.strip())
        if m:
            total += float(m.group(1))
            found = True
    return total if found else None


def _read_speeds() -> dict:
    try:
        with open(SPEEDS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


KERNELS = ("optimized", "pure")


def _key(mode: str, device: str, kernel: str) -> str:
    return f"{device}|{mode}|{kernel}"


def get_speed(mode: str, device: str, kernel: str = "optimized") -> float | None:
    """The stored H/s for this mode, device and kernel type (optimized: -O)."""
    with _SPEEDS_LOCK:
        entry = _read_speeds().get(_key(mode, device, kernel))
    try:
        hps = float(entry["hps"])
    except (TypeError, KeyError, ValueError):
        return None
    return hps if hps > 0 else None


def speed_for(mode: str, device: str, optimized: bool) -> tuple[float | None, bool]:
    """(H/s, approximate) for a run with or without -O.

    A run without -O uses pure kernels. When only the optimized speed is
    known (hashcat 7 has no pure-kernel benchmark), it is used and marked
    approximate: pure kernels are slower.
    """
    if optimized:
        return get_speed(mode, device, "optimized"), False
    pure = get_speed(mode, device, "pure")
    if pure is not None:
        return pure, False
    opt = get_speed(mode, device, "optimized")
    return opt, opt is not None


def store_speed(mode: str, device: str, hps: float, kernel: str = "optimized") -> None:
    if kernel not in KERNELS:
        raise ValueError(f"Unknown kernel type: {kernel}")
    with _SPEEDS_LOCK:
        data = _read_speeds()
        data[_key(mode, device, kernel)] = {"hps": hps, "at": datetime.now().isoformat(timespec="seconds")}
        tmp = SPEEDS_FILE.with_name(f"{SPEEDS_FILE.name}.{os.getpid()}.tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, SPEEDS_FILE)
        except OSError:
            Path(tmp).unlink(missing_ok=True)


# ── Estimates ──

def estimate(steps: list[dict], hps: float | None) -> dict:
    """Candidates and seconds per step, and the total (None if any step is unknown)."""
    out = []
    for step in steps:
        n = step_candidates(step)
        secs = n / hps if (n is not None and hps) else None
        out.append({"candidates": n, "seconds": secs})
    known = [s["seconds"] for s in out]
    total = sum(known) if out and all(s is not None for s in known) else None
    return {"steps": out, "total": total}


def _round(x: float) -> int:
    return max(1, math.floor(x + 0.5))


def phrase(seconds: float) -> str:
    """A rounded, plain phrase for a duration.

    The unit moves up when the rounded value reaches the next one, so 59.8
    minutes reads "about 1 hour", not "about 60 minutes".
    """
    if seconds < 60:
        return "under a minute"
    for unit, size, next_size in (("minute", 60, 3600), ("hour", 3600, 86400),
                                  ("day", 86400, 86400 * 365)):
        value = _round(seconds / size)
        if value * size < next_size:
            return f"about {value} {unit}{'' if value == 1 else 's'}"
    return "more than a year"
