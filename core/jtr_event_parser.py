"""core/jtr_event_parser.py — Parse John the Ripper stdout into structured UI events.

Architecture: table-driven parser (same pattern as hc_event_parser).
Each rule is a (pattern, handler) pair evaluated in order; first match wins.
"""

import re
from collections.abc import Callable

# ──────────────────────────────────────────────────────────────────────
#  Noise filters — lines we never want to surface to the UI
# ──────────────────────────────────────────────────────────────────────

_NOISE_PREFIXES = (
    "Using default input encoding",
    "Press ",
    "Proceeding with",
    "Cost ",
)

_NOISE_STARTS_CI = (
    "john the ripper",
    "warning:",
)


def _is_noise(s: str) -> bool:
    """Fast check: should this line be silently dropped?"""
    if any(s.startswith(p) for p in _NOISE_PREFIXES):
        return True
    sl = s.lower()
    if any(sl.startswith(p) for p in _NOISE_STARTS_CI):
        return True
    return False


def _is_loaded_info(s: str) -> bool:
    """Special case: 'Loaded N password hashes' is surfaced as info, not noise."""
    sl = s.lower()
    return "loaded" in sl and "password" in sl and not sl.startswith("no password")


# ──────────────────────────────────────────────────────────────────────
#  Handlers
# ──────────────────────────────────────────────────────────────────────

def _h_separator(s, m):
    return {"type": "separator"}

def _h_error(s, m):
    return {"type": "error", "data": {"message": s[3:].strip()}}

def _h_success(s, m):
    return {"type": "success", "data": {"message": s[3:].strip()}}

def _h_info(s, m):
    return {"type": "info", "data": {"message": s[3:].strip()}}

def _h_status_done(s, m):
    return {"type": "status", "data": {"status": "Completed"}}

def _h_progress(s, m):
    return {"type": "progress", "data": {
        "current": m.group(1),
        "total": "100",
        "percent": m.group(1),
    }}

_CRACKED_FALSE_POSITIVES = (" DONE ", "Warning:", "Cost ")
_CRACKED_BANNER_STARTS = ("john the ripper", "linux", "macos")

def _h_cracked(s, m):
    pwd = m.group(1).strip()
    # Reject status/banner lines that look like cracked passwords
    if any(fp in pwd for fp in _CRACKED_FALSE_POSITIVES):
        return None
    if any(pwd.lower().startswith(b) for b in _CRACKED_BANNER_STARTS):
        return None
    user_or_hash = m.group(2).strip() if m.lastindex and m.lastindex >= 2 else "N/A"
    return {"type": "hash_cracked", "data": {"hash": user_or_hash, "password": pwd}}

def _h_password_found(s, m):
    from core.potfile_parser import decode_hex_password
    parts = s.split(":", 1)
    if len(parts) == 2 and parts[1].strip():
        password = decode_hex_password(parts[1].strip())
        return {"type": "hash_cracked", "data": {"hash": "Session Result", "password": password}}
    return {"type": "success", "data": {"message": s[1:].strip()}}


# ──────────────────────────────────────────────────────────────────────
#  Rule table — evaluated top-to-bottom, first match wins.
#
#  Format: (pattern, handler)
#    pattern = str              →  checked with s.startswith(pattern)
#    pattern = ("contains", x)  →  checked with x in s (fast pre-filter)
#    pattern = ("search", regex) →  searched (not anchored) with .search(s)
#    pattern = compiled regex   →  matched with .match(s)
# ──────────────────────────────────────────────────────────────────────

def _h_nothing_left(s, m):
    return {"type": "info", "data": {"message": "Already cracked: every hash is in John's potfile. Open the Potfile view to see it."}}


def _h_nothing_loaded(s, m):
    return {"type": "error", "data": {"message": "John loaded no hashes: the format is not recognised. Set the Format field or check the hash."}}


_RULES: list[tuple] = [
    # ── Decorative ──
    ("─",                                                              _h_separator),
    ("====",                                                           _h_separator),

    # ── Bracketed messages from our own wrapper ──
    ("[!",                                                             _h_error),
    ("[+]",                                                            _h_success),
    ("[*]",                                                            _h_info),

    # ── Double-check message from CrackManager ──
    ("✅  PASSWORD:",                                                  _h_password_found),
    ("✅  PASSWORD FOUND:",                                            _h_password_found),

    # ── "(see FAQ)" status lines: they end in "(...)" like a cracked line ──
    ("No password hashes left to crack",                               _h_nothing_left),
    ("No password hashes loaded",                                      _h_nothing_loaded),

    # ── JtR structured output ──
    (re.compile(r'^(\d+)g\s+(\d+:\d+:\d+:\d+)\s+DONE\s+(.*)'),        _h_status_done),
    (("search", re.compile(r'(\d+(?:\.\d+)?)%\s+\(ETA:\s*([^)]+)\)')), _h_progress),

    # ── Cracked password: "password123      (admin)" ──
    # Only attempt if the line has " (" and ends with ")"
    (re.compile(r'^(?:[^:]+:\s*)?(.*?)\s+\(([^)]{1,64})\)$'),         _h_cracked),
]

# Build the flat ordered dispatch list
_ORDERED_RULES: list[tuple] = []

for pattern, handler in _RULES:
    if isinstance(pattern, str):
        _ORDERED_RULES.append(("prefix", pattern, handler))
    elif isinstance(pattern, tuple) and pattern[0] == "contains":
        _ORDERED_RULES.append(("contains", pattern[1], handler))
    elif isinstance(pattern, tuple) and pattern[0] == "search":
        _ORDERED_RULES.append(("search", pattern[1], handler))
    elif isinstance(pattern, re.Pattern):
        _ORDERED_RULES.append(("regex", pattern, handler))


# ──────────────────────────────────────────────────────────────────────
#  Public API
# ──────────────────────────────────────────────────────────────────────

def parse_jtr_line(line: str) -> dict | None:
    """Parse a raw John the Ripper output line into a structured event dict.

    Returns an event dict on match, or None for noise / blank lines.
    """
    s = line.strip()
    if not s:
        return None

    # Special case: "Loaded N password hashes" → surface as info
    if _is_loaded_info(s):
        return {"type": "info", "data": {"message": s}}

    # Fast exit for known noise
    if _is_noise(s):
        return None

    # Walk the rule table — first match wins
    for kind, pattern, handler in _ORDERED_RULES:
        if kind == "prefix":
            if s.startswith(pattern):
                return handler(s, None)
        elif kind == "contains":
            if pattern in s:
                return handler(s, None)
        elif kind == "search":
            m = pattern.search(s)
            if m:
                return handler(s, m)
        else:  # regex
            m = pattern.match(s)
            if m:
                return handler(s, m)

    # Unrecognised line — surface as generic log
    return {"type": "log", "data": {"message": s}}
