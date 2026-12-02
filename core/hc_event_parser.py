"""core/hc_event_parser.py — Parse hashcat stdout into structured UI events.

Architecture: table-driven parser.  Each rule is a (pattern, handler) pair
evaluated in order.  The first match wins.  This makes ordering explicit
and adding new patterns a one-liner.

Rule types:
  - PREFIX rules  → fast string checks (startswith / contains)
  - REGEX rules   → compiled regex matched against the stripped line
  - FALLBACK      → catch-all at the end of the table

Handler signature:  (line: str, match: re.Match | None) -> dict | None
  Return a dict to emit an event, or None to suppress (noise).
"""

import re
from collections.abc import Callable

# ──────────────────────────────────────────────────────────────────────
#  Noise filters — lines we never want to surface to the UI
# ──────────────────────────────────────────────────────────────────────

_NOISE_PREFIXES = (
    "Minimum password", "Maximum password",
    "Minimum salt length", "Maximum salt length",
    "Optimizers applied", "Watchdog:", "Hashes:", "Bitmaps:", "Rules:",
    "CUDA API", "OpenCL API",
    "Kernel.Feature", "Guess.Queue", "Guess.Base", "Rejected",
    "Restore.Point", "Restore.Sub", "Candidate.Engine",
    "Candidates.#", "Hardware.Mon",
    "ATTENTION!", "Pure kernels", "If you want to switch",
    "See the above message",
    "Started:", "Stopped:",
    "Dictionary cache", "Initializing",
    "Benchmarking uses",
)

_NOISE_CONTAINS = ("Please be patient", "nvmlDeviceGetFanSpeed", "[s]tatus [p]ause")


def _is_noise(s: str) -> bool:
    """Fast check: should this line be silently dropped?"""
    if any(s.startswith(p) for p in _NOISE_PREFIXES):
        return True
    if any(c in s for c in _NOISE_CONTAINS):
        return True
    return False


# ──────────────────────────────────────────────────────────────────────
#  Handlers — each returns an event dict (or None to suppress)
# ──────────────────────────────────────────────────────────────────────

def _h_separator(s, m):
    return {"type": "separator"}

def _h_error_bracket(s, m):
    return {"type": "error", "data": {"message": s[3:].strip()}}

def _h_error_prefix(s, m):
    return {"type": "error", "data": {"message": s[6:].strip()}}

def _h_success(s, m):
    return {"type": "success", "data": {"message": s[3:].strip()}}

def _h_info(s, m):
    return {"type": "info", "data": {"message": s[3:].strip()}}

def _h_password_found(s, m):
    from core.potfile_parser import decode_hex_password
    parts = s.split(":", 1)
    if len(parts) == 2 and parts[1].strip():
        password = decode_hex_password(parts[1].strip())
        return {"type": "hash_cracked", "data": {"hash": "Session Result", "password": password}}
    return {"type": "success", "data": {"message": s[1:].strip()}}

def _h_checkmark(s, m):
    return {"type": "success", "data": {"message": s[1:].strip()}}

def _h_cross(s, m):
    return {"type": "error", "data": {"message": s.replace("❌", "").strip()}}

def _h_version(s, m):
    return {"type": "session_start", "data": {"version": f"Hashcat v{m.group(1)}"}}

def _h_device(s, m):
    if "skipped" in s.lower():
        return None
    return {"type": "device_info", "data": {
        "id": m.group(1),
        "name": m.group(2).strip().rstrip(","),
        "memory_total": m.group(4) or "",
        "mcu": m.group(5) or "",
    }}

def _h_filename(s, m):
    path = m.group(1).strip()
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    return {"type": "wordlist_file", "data": {"path": path, "name": name}}

def _h_passwords(s, m):
    return {"type": "wordlist_count", "data": {"count": m.group(1).replace(",", "")}}

def _h_hash_mode(s, m):
    return {"type": "hash_mode", "data": {"mode": m.group(1), "name": m.group(2).strip()}}

def _h_status(s, m):
    return {"type": "status", "data": {"status": m.group(1).strip()}}

def _h_speed(s, m):
    return {"type": "speed", "data": {"device": m.group(1), "speed": m.group(2).strip()}}

def _h_recovered(s, m):
    return {"type": "recovered", "data": {"found": m.group(1), "total": m.group(2), "percent": m.group(3)}}

def _h_progress(s, m):
    return {"type": "progress", "data": {
        "current": m.group(1).replace(",", ""),
        "total": m.group(2).replace(",", ""),
        "percent": m.group(3),
    }}

def _h_eta(s, m):
    return {"type": "eta", "data": {"eta": m.group(1).strip()}}

def _h_started(s, m):
    return {"type": "started", "data": {"started": m.group(1).strip()}}


# ──────────────────────────────────────────────────────────────────────
#  Rule table — evaluated top-to-bottom, first match wins.
#
#  Format: (pattern, handler)
#    pattern = compiled regex   →  matched with .match(s)
#    pattern = str              →  checked with s.startswith(pattern)
#    pattern = ("contains", x)  →  checked with x in s
# ──────────────────────────────────────────────────────────────────────

_RULES: list[tuple] = [
    # ── Decorative ──
    ("─",                                                                    _h_separator),
    ("====",                                                                 _h_separator),

    # ── Bracketed messages from our own wrapper ──
    ("[!",                                                                   _h_error_bracket),
    ("ERROR:",                                                               _h_error_prefix),
    ("[+]",                                                                  _h_success),
    ("[*]",                                                                  _h_info),

    # ── Emoji-prefixed (cracked password / error) ──
    ("✅  PASSWORD:",                                                        _h_password_found),
    ("✅  PASSWORD FOUND:",                                                  _h_password_found),
    ("✅",                                                                   _h_checkmark),
    (("contains", "❌"),                                                     _h_cross),

    # ── Hashcat structured output (regex rules) ──
    (re.compile(r'^hashcat \(v([\d.]+)\) starting'),                         _h_version),
    (re.compile(r'^\*\s*Device\s*#(\d+):\s*(.+?)(?:,\s*(\d+)/(\d+)\s*MB'
                r'(?:\s*\([^)]*\))?)?(?:,\s*(\d+)MCU)?$'),                  _h_device),
    (re.compile(r'^\*\s*Filename\.*:\s*(.+)'),                               _h_filename),
    (re.compile(r'^\*\s*Passwords\.*:\s*([\d,]+)'),                          _h_passwords),

    # ── Hash mode (3 formats: status line, benchmark header, benchmark star) ──
    (re.compile(r'^\*\s*Hash-Mode\s+(\d+)\s*\((.+)\)'),                     _h_hash_mode),
    (re.compile(r'^Hash[.\s]*Mode\.*:\s*(\d+)\s*\((.+)\)'),                 _h_hash_mode),
    (re.compile(r'^Hashmode:\s*(\d+)\s*-\s*(.+)'),                          _h_hash_mode),

    # ── Remaining "* " lines are noise (device warnings, etc.) ──
    ("* ",                                                                   lambda s, m: None),

    # ── Live stats ──
    (re.compile(r'^Status\.*:\s*(.+)'),                                      _h_status),
    (re.compile(r'^Speed\.#(\d+|\*)\.*:\s*(.+?)(?:\s*@|$)'),                 _h_speed),
    (re.compile(r'^Recovered\.*:\s*(\d+)/(\d+)\s*\(([\d.]+)%\)'),           _h_recovered),
    (re.compile(r'^Progress\.*:\s*([\d,]+)/([\d,]+)\s*\(([\d.]+)%\)'),      _h_progress),
    (re.compile(r'^Time\.Estimated\.*:\s*(.+)'),                             _h_eta),
    (re.compile(r'^Time\.Started\.*:\s*(.+)'),                               _h_started),
]

_ORDERED_RULES: list[tuple] = []

for pattern, handler in _RULES:
    if isinstance(pattern, str):
        _ORDERED_RULES.append(("prefix", pattern, handler))
    elif isinstance(pattern, tuple) and pattern[0] == "contains":
        _ORDERED_RULES.append(("contains", pattern[1], handler))
    elif isinstance(pattern, re.Pattern):
        _ORDERED_RULES.append(("regex", pattern, handler))

# Catch-all regex for unrecognised status-style lines (Key......: value)
_RE_STATUS_LINE = re.compile(r'^[\w.*#]+\.+:\s')


# ──────────────────────────────────────────────────────────────────────
#  Public API
# ──────────────────────────────────────────────────────────────────────

def parse_hc_line(line: str) -> dict | None:
    """Parse a raw hashcat output line into a structured event dict.

    Returns an event dict on match, or None for noise / blank lines.
    """
    s = line.strip()
    if not s:
        return None

    # Fast exit for known noise — avoids walking the entire rule table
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
        else:  # regex
            m = pattern.match(s)
            if m:
                return handler(s, m)

    # ── Fallback filter for unrecognised status-style lines ──
    if _RE_STATUS_LINE.match(s):
        return None

    # Unrecognised line — surface as generic log
    return {"type": "log", "data": {"message": s}}
