"""core/scratch.py — Prune the per-run files a finished run leaves in temp/.

Each run writes its pasted hashes (target_*), its cracked passwords
(cracked_*), a --show list (show_*) and John's scratch files there. They are
kept while a saved session (a .restore or a queue file in sessions/) may
still need them; the rest are deleted at startup, so cracked passwords do
not pile up on disk.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

log = logging.getLogger(__name__)

_SCRATCH = re.compile(r"^(?:cracked|target|show|jtr_list|jtr)_(?P<rest>.+)\.(?:txt|pot)$")
_QUEUE_SUFFIX = ".queue.json"


def _saved_names(sessions_dir: Path) -> set[str]:
    names: set[str] = set()
    if sessions_dir.is_dir():
        for p in sessions_dir.iterdir():
            if p.name.endswith(_QUEUE_SUFFIX):
                names.add(p.name[:-len(_QUEUE_SUFFIX)])
            elif p.suffix == ".restore":
                names.add(p.stem)
    return names


def prune_scratch(temp_dir: Path, sessions_dir: Path) -> int:
    """Delete temp/'s per-run files that no saved session refers to. Only
    call it while nothing runs. Returns how many files were deleted."""
    saved = _saved_names(sessions_dir)
    removed = 0
    try:
        entries = list(temp_dir.iterdir())
    except OSError:
        return 0
    for p in entries:
        m = _SCRATCH.match(p.name)
        if not m or not p.is_file() or p.is_symlink():
            continue
        rest = m.group("rest")
        if any(rest == n or rest.startswith(n + "_") for n in saved):
            continue
        try:
            p.unlink()
            removed += 1
        except OSError as e:
            log.debug("Could not delete %s: %s", p, e)
    if removed:
        log.info("Deleted %d finished runs' files from %s", removed, temp_dir)
    return removed
