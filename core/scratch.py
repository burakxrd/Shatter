"""core/scratch.py — Prune the per-run files a finished run leaves in temp/.

Each run writes its pasted hashes (target_*), its cracked passwords
(cracked_*), a --show list (show_*) and John's scratch files there. They are
kept while a saved session (a .restore or a queue file in sessions/) may
still need them, and for a week after their last change (a .restore kept
outside sessions/ can still find them). Older ones are deleted at startup,
unless another Shatter process is alive: its run may be using them.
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


def _saved_names(sessions_dir: Path) -> set[str]:
    names: set[str] = set()
    if sessions_dir.is_dir():
        for p in sessions_dir.iterdir():
            if p.name.endswith(_QUEUE_SUFFIX):
                names.add(p.name[:-len(_QUEUE_SUFFIX)])
            elif p.suffix == ".restore":
                names.add(p.stem)
    return names


def _is_shatter(proc) -> bool:
    """A packaged Shatter (Shatter.exe, the AppImage's binary) or a source
    run (python shatter.pyw)."""
    try:
        if Path(proc.exe() or proc.name()).name.lower() in ("shatter", "shatter.exe"):
            return True
        return any(Path(arg).name.lower() == "shatter.pyw" for arg in proc.cmdline())
    except Exception:
        return False


def other_instance_running(temp_dir: Path | None = None) -> bool:
    """True when another Shatter process is alive. Looks at the live
    processes rather than a pid file, which one exiting copy could
    overwrite or leave behind."""
    try:
        import psutil
    except ImportError:
        return True   # cannot tell: do not prune
    me = psutil.Process()
    own = {me.pid}
    try:
        own |= {p.pid for p in me.parents()}   # AppImage / launcher wrappers
        own |= {p.pid for p in me.children(recursive=True)}
    except Exception:
        pass
    for proc in psutil.process_iter():
        if proc.pid not in own and _is_shatter(proc):
            return True
    return False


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
