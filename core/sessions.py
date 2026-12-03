"""core/sessions.py — the saved checkpoints in Shatter's sessions folder.

Built from the files alone: a hashcat .restore holds the run's argv and its
position (words_cur); a queue file holds the steps and the current step.
"""

from __future__ import annotations

from pathlib import Path

from core import hc_engine
from core.attack_queue import QueueFile, step_label
from core.estimate import count_lines

# hashcat options Shatter writes that take a value (the next argument).
_VALUE_OPTS = {
    "-a", "-m", "-d", "-w", "--session", "--restore-file-path", "--hwmon-temp-abort",
    "-1", "-2", "-3", "-4", "--potfile-path", "--increment-min", "--increment-max",
    "-s", "--limit", "--outfile", "--outfile-format", "-r",
}
_QUEUE_SUFFIX = ".queue.json"
# Files bigger than this are not read through to count lines: the count is
# estimated from the average line length of the first megabyte.
_EXACT_COUNT_LIMIT = 256 * 1024 * 1024


def _lines(path: str) -> tuple[int | None, bool]:
    """(line count, estimated) of a file; (None, False) if it cannot be read."""
    import os
    try:
        size = os.stat(path).st_size
    except OSError:
        return None, False
    if size <= _EXACT_COUNT_LIMIT:
        return count_lines(path), False
    try:
        with open(path, "rb") as f:
            head = f.read(1 << 20)
    except OSError:
        return None, False
    n = head.count(b"\n")
    if not n:
        return None, False
    return max(1, round(size * n / len(head))), True


def _path_shaped(value: str) -> bool:
    return "/" in value or "\\" in value or value.lower().endswith((".txt", ".hash", ".lst"))


def parse_argv(argv: list[str]) -> dict:
    """{m_value, session, target, step} from a hashcat argv (program first).

    step holds the attack settings in the form the queue uses (attack_mode,
    wordlist, wordlist2, mask, rules, custom charsets, increment).
    """
    opts: dict[str, str] = {}
    rules: list[str] = []
    flags: set[str] = set()
    positional: list[str] = []
    i = 1
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("--") and "=" in tok:
            key, value = tok.split("=", 1)
            if key in _VALUE_OPTS:
                opts[key] = value
            i += 1
            continue
        if tok in _VALUE_OPTS and i + 1 < len(argv):
            if tok == "-r":
                rules.append(argv[i + 1])
            else:
                opts[tok] = argv[i + 1]
            i += 2
            continue
        if tok.startswith("-") and len(tok) > 1:
            flags.add(tok)
        else:
            positional.append(tok)
        i += 1

    mode = opts.get("-a", "0")
    step: dict = {"attack_mode": mode}
    rest = positional[1:]
    if mode == "3":
        names = ["mask"]
    elif mode == "1":
        names = ["wordlist", "wordlist2"]
    elif mode == "6":
        names = ["wordlist", "mask"]
    elif mode == "7":
        names = ["mask", "wordlist"]
    else:
        names = ["wordlist"]
    for name, value in zip(names, rest):
        step[name] = value
    if rules:
        step["rules"] = rules
    for n in "1234":
        if f"-{n}" in opts:
            step[f"custom_charset_{n}"] = opts[f"-{n}"]
    if "--increment" in flags:
        step["increment"] = True
        for key in ("min", "max"):
            if f"--increment-{key}" in opts:
                step[f"increment_{key}"] = opts[f"--increment-{key}"]
    return {"m_value": opts.get("-m"), "session": opts.get("--session"),
            "target": positional[0] if positional else None, "step": step}


def _progress(step: dict, words_cur: int) -> tuple[float | None, bool]:
    """(share of the work done, estimated) for attacks whose position counts
    wordlist words; (None, False) for the others."""
    if (step.get("attack_mode") or "0") not in ("0", "1", "6", "9") or not step.get("wordlist"):
        return None, False
    total, approx = _lines(step["wordlist"])
    if not total:
        return None, False
    return round(min(100.0, 100.0 * words_cur / total), 1), approx


def _restore_info(path: Path) -> tuple[dict, int] | None:
    info = hc_engine.HashcatEngine.read_restore_file(path)
    if info is None:
        return None
    return parse_argv(info["argv"]), info["words_cur"]


def _run_row(path: Path) -> dict:
    name = path.stem
    row = _base_row(name, "run", path)
    try:
        parsed = _restore_info(path)
    except Exception:
        parsed = None
    if parsed is None:
        return {**row, "damaged": True, "problem": "Not a hashcat restore file."}
    p, words_cur = parsed
    target = Path(p["target"]) if p["target"] else None
    problem = None
    if target is not None and target.is_file():
        target_name, hashes = target.name, _lines(str(target))[0]
    elif target is not None and _path_shaped(p["target"]):
        # Shatter always gives hashcat a file: the list was moved or deleted.
        target_name, hashes = target.name, None
        problem = f"The hash file {target.name} is missing: Resume will fail."
    elif target is not None:
        target_name, hashes = "hash on the command line", 1
    else:
        target_name, hashes = None, None
    progress, approx = _progress(p["step"], words_cur)
    row.update(mode=p["m_value"], attack=step_label(p["step"]), target=target_name,
               hashes=hashes, progress=progress, progress_approx=approx, problem=problem)
    return row


def _queue_row(path: Path) -> dict:
    name = path.name[:-len(_QUEUE_SUFFIX)]
    row = _base_row(name, "queue", path)
    try:
        q = QueueFile.load(path)
        step = q.steps[q.current]
        if not isinstance(step, dict) or not isinstance(q.settings, dict) \
                or not isinstance(q.hash_value, str) \
                or not isinstance(q.settings.get("hash_file_path") or "", str):
            raise ValueError("bad shape")
        attack = step_label(step)
    except Exception:   # a hand-edited or damaged file: one damaged row, not a broken list
        return {**row, "damaged": True, "problem": "Not a Shatter queue file."}
    progress, approx = None, False
    restore = path.with_name(f"{name}.restore")
    if restore.is_file() and (parsed := _restore_info(restore)) is not None:
        progress, approx = _progress(step, parsed[1])
    list_file = q.settings.get("hash_file_path")
    problem = None
    if list_file:
        target, hashes = Path(list_file).name, _lines(list_file)[0]
        if not Path(list_file).is_file():
            problem = f"The hash file {target} is missing: Resume will fail."
    else:
        target = "pasted"
        hashes = sum(1 for line in q.hash_value.splitlines() if line.strip())
    row.update(mode=q.m_value, attack=attack, target=target, hashes=hashes,
               progress=progress, progress_approx=approx, step=q.current + 1,
               steps=len(q.steps), problem=problem)
    return row


def _base_row(name: str, kind: str, path: Path) -> dict:
    try:
        saved = path.stat().st_mtime
    except OSError:
        saved = 0.0
    from core.sanitizer import validate_cli_arg
    deletable, _ = validate_cli_arg("session_name", name)
    return {"name": name, "kind": kind, "path": str(path), "saved": saved,
            "damaged": False, "problem": None, "mode": None, "attack": None,
            "target": None, "hashes": None, "progress": None, "progress_approx": False,
            "step": None, "steps": None, "deletable": deletable}


def list_sessions() -> list[dict]:
    """Saved checkpoints, newest first. A queue's own .restore is part of its row."""
    folder = hc_engine.SESSIONS_DIR
    if not folder.is_dir():
        return []
    rows = []
    queues = {p.name[:-len(_QUEUE_SUFFIX)] for p in folder.glob(f"*{_QUEUE_SUFFIX}")}
    for p in folder.iterdir():
        try:
            if not p.is_file():
                continue
            if p.name.endswith(_QUEUE_SUFFIX):
                rows.append(_queue_row(p))
            elif p.suffix == ".restore" and p.stem not in queues:
                rows.append(_run_row(p))
        except OSError:
            continue
    rows.sort(key=lambda r: r["saved"], reverse=True)
    return rows


def session_files(name: str) -> list[Path]:
    """The files of a checkpoint that Delete removes (never results)."""
    folder = hc_engine.SESSIONS_DIR
    files = [folder / f"{name}.restore", folder / f"{name}{_QUEUE_SUFFIX}",
             hc_engine.TEMP_DIR / f"target_{name}.txt"]
    queue = folder / f"{name}{_QUEUE_SUFFIX}"
    try:
        pot = QueueFile.load(queue).potfile if queue.is_file() else None
    except Exception:
        pot = None
    # Only this name's own potfile: a copied queue file still names the
    # original queue's potfile, which that queue needs.
    if isinstance(pot, str) and Path(pot) == folder / f"{name}.pot":
        files.append(Path(pot))
    return files


def delete_session(name: str) -> list[str]:
    """Delete a checkpoint's files; the removed paths. ValueError if there is none."""
    from core.sanitizer import require
    require("session_name", name)
    folder = hc_engine.SESSIONS_DIR
    if not ((folder / f"{name}.restore").is_file()
            or (folder / f"{name}{_QUEUE_SUFFIX}").is_file()):
        raise ValueError(f'No saved session "{name}".')
    removed = []
    for f in session_files(name):
        if f.is_file():
            f.unlink()
            removed.append(str(f))
    return removed
