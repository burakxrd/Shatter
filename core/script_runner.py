"""Run a John *2john Python script with Shatter's own Python.

The built app has no python.exe to hand office2john.py to, and most Windows
machines have none on PATH. The extractor starts the app itself instead,
`Shatter.exe --run-2john <script> <args>`, and the entry point hands the rest
to run_2john_script before any window is created. Only *2john.py scripts are
run: this is not a general Python launcher.
"""

import io
import os
import runpy
import sys
from pathlib import Path

RUN_FLAG = "--run-2john"


def _ensure_stream(name: str, fd: int) -> None:
    """A windowed (no console) build may start with sys.stdout None even when
    the parent gave it a pipe: write to the inherited handle directly."""
    if getattr(sys, name) is not None:
        return
    try:
        if sys.platform == "win32":
            import msvcrt
            import ctypes
            handle = ctypes.windll.kernel32.GetStdHandle(-11 if fd == 1 else -12)
            if not handle or handle == -1:
                return
            fd = msvcrt.open_osfhandle(handle, os.O_WRONLY)
        stream = io.TextIOWrapper(io.FileIO(fd, "w", closefd=False),
                                  encoding="utf-8", errors="replace", line_buffering=True)
        setattr(sys, name, stream)
    except (OSError, ValueError):
        pass


def run_2john_script(argv: list[str]) -> int:
    """Run argv[0] (a *2john.py script) as __main__ with argv[1:] as its
    arguments; return its exit code, 2 when it is not one to run."""
    _ensure_stream("stdout", 1)
    _ensure_stream("stderr", 2)
    if not argv:
        print("usage: --run-2john <name>2john.py [args...]", file=sys.stderr)
        return 2
    script = Path(argv[0])
    if not (script.name.endswith("2john.py") and script.is_file()):
        print(f"Not a *2john.py script: {script}", file=sys.stderr)
        return 2
    sys.argv = [str(script), *argv[1:]]
    sys.path.insert(0, str(script.parent))
    code = 0
    try:
        runpy.run_path(str(script), run_name="__main__")
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        if not isinstance(e.code, int) and e.code is not None:
            print(e.code, file=sys.stderr)
    finally:
        for s in (sys.stdout, sys.stderr):
            try:
                s.flush()
            except Exception:
                pass
    return code
