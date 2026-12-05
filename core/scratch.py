"""core/scratch.py — Prune the per-run files a finished run leaves in temp/.

Each run writes its pasted hashes (target_*), its cracked passwords
(cracked_*), a --show list (show_*) and John's scratch files there. They are
kept while a saved session (a .restore or a queue file in sessions/) may
still need them, and for a week after their last change (a .restore kept
outside sessions/ can still find them). Older ones are deleted at startup,
unless another Shatter is open: its run may be using them.
"""

from __future__ import annotations

import logging
import os
import re
import time
from pathlib import Path

log = logging.getLogger(__name__)

_SCRATCH = re.compile(r"^(?:cracked|target|show|jtr_list|jtr)_(?P<rest>.+)\.(?:txt|pot)$")
_QUEUE_SUFFIX = ".queue.json"
_MAX_AGE = 7 * 24 * 3600
_PID_FILE = "shatter.pid"


def _saved_names(sessions_dir: Path) -> set[str]:
    names: set[str] = set()
    if sessions_dir.is_dir():
        for p in sessions_dir.iterdir():
            if p.name.endswith(_QUEUE_SUFFIX):
                names.add(p.name[:-len(_QUEUE_SUFFIX)])
            elif p.suffix == ".restore":
                names.add(p.stem)
    return names


def other_instance_running(temp_dir: Path) -> bool:
    """True when the pid in temp/shatter.pid is another live Shatter."""
    try:
        pid = int((temp_dir / _PID_FILE).read_text().strip())
    except (OSError, ValueError):
        return False
    if pid == os.getpid():
        return False
    try:
        import psutil
        proc = psutil.Process(pid)
        cmd = " ".join(proc.cmdline()).lower()
        return "shatter" in cmd or "shatter" in proc.name().lower()
    except Exception:
        return False


def claim_instance(temp_dir: Path) -> None:
    """Record this process as the running Shatter (temp/shatter.pid)."""
    try:
        (temp_dir / _PID_FILE).write_text(str(os.getpid()))
    except OSError as e:
        log.debug("Could not write %s: %s", _PID_FILE, e)


def _belongs_to(rest: str, saved: set[str]) -> bool:
    """rest is a saved session's own: its name, or a queue step's name_sN."""
    return any(re.fullmatch(re.escape(n) + r"(?:_s\d{1,3})?", rest) for n in saved)


def prune_scratch(temp_dir: Path, sessions_dir: Path, now: float | None = None) -> int:
    """Delete temp/'s per-run files that no saved session refers to and that
    have not changed for a week. Does nothing while another Shatter runs.
    Returns how many files were deleted."""
    if other_instance_running(temp_dir):
        log.info("Another Shatter is running: temp/ is not pruned.")
        return 0
    saved = _saved_names(sessions_dir)
    cutoff = (time.time() if now is None else now) - _MAX_AGE
    removed = 0
    try:
        entries = list(temp_dir.iterdir())
    except OSError:
        return 0
    for p in entries:
        m = _SCRATCH.match(p.name)
        if not m or not p.is_file() or p.is_symlink():
            continue
        if _belongs_to(m.group("rest"), saved):
            continue
        try:
            if p.stat().st_mtime > cutoff:
                continue
            p.unlink()
            removed += 1
        except OSError as e:
            log.debug("Could not delete %s: %s", p, e)
    if removed:
        log.info("Deleted %d finished runs' files from %s", removed, temp_dir)
    return removed
