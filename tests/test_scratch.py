"""tests/test_scratch.py — temp/ pruning at startup."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.scratch import prune_scratch


def test_prune_keeps_saved_sessions_files(tmp_path):
    sessions = tmp_path / "sessions"
    sessions.mkdir()
    (sessions / "job.restore").write_bytes(b"x")
    (sessions / "q.queue.json").write_text("{}")
    keep = ["cracked_job.txt", "target_job.txt", "cracked_q_s2.txt", "show_q.txt",
            "config.json", "speeds.json", "shatter.log", "ladders.json"]
    gone = ["cracked_old.txt", "target_old.txt", "show_old.txt", "jtr_list_x_jtr.txt",
            "jtr_x.pot", "cracked_jobless.txt"]
    for n in keep + gone:
        (tmp_path / n).write_text("x")
    assert prune_scratch(tmp_path, sessions) == len(gone)
    left = {p.name for p in tmp_path.iterdir()}
    assert set(keep) <= left and not (set(gone) & left)
    assert (sessions / "job.restore").exists()
