"""tests/test_tool_paths.py — tool discovery and validation (Windows test findings)."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.tool_paths as tp


def _fake_validate(directory):
    d = Path(directory)
    for name in ("hashcat.exe", "hashcat"):
        if (d / name).is_file():
            return d / name
    return None


# ── Finding 49: the app's own downloads must be auto-discovered ──

def test_find_hashcat_looks_inside_versioned_download_folder(tmp_path, monkeypatch):
    # download_hashcat() extracts to <APP_ROOT>/hashcat/hashcat-<version>/
    exe = tmp_path / "hashcat" / "hashcat-8.1.0" / "hashcat.exe"
    exe.parent.mkdir(parents=True)
    exe.write_text("")
    monkeypatch.setattr(tp, "_HASHCAT_SEARCH", [tmp_path / "hashcat"])
    monkeypatch.setattr(tp, "validate_hashcat", _fake_validate)
    monkeypatch.setattr(tp.shutil, "which", lambda name: None)
    assert tp.find_hashcat() == exe


def test_find_hashcat_prefers_newest_versioned_folder(tmp_path, monkeypatch):
    for ver in ("hashcat-7.1.2", "hashcat-8.1.0"):
        d = tmp_path / "hashcat" / ver
        d.mkdir(parents=True)
        (d / "hashcat.exe").write_text("")
    monkeypatch.setattr(tp, "_HASHCAT_SEARCH", [tmp_path / "hashcat"])
    monkeypatch.setattr(tp, "validate_hashcat", _fake_validate)
    monkeypatch.setattr(tp.shutil, "which", lambda name: None)
    assert tp.find_hashcat().parent.name == "hashcat-8.1.0"


def test_find_jtr_looks_inside_download_folder(tmp_path, monkeypatch):
    # download_jtr() extracts to <APP_ROOT>/johntheripper/<archive dir>/run/
    run = tmp_path / "johntheripper" / "JtR" / "run"
    run.mkdir(parents=True)
    (run / "zip2john.exe").write_text("")
    monkeypatch.setattr(tp, "_JTR_SEARCH", [tmp_path / "johntheripper" / "run"])
    monkeypatch.setattr(tp, "_JTR_DOWNLOAD_ROOTS", [tmp_path / "johntheripper"])
    monkeypatch.setattr(tp.shutil, "which", lambda name: None)
    assert tp.find_jtr() == run


# ── Finding 50: hashcat 8 needs ~30 s on its first run (module cache) ──

def test_validate_hashcat_allows_slow_first_run(tmp_path, monkeypatch):
    (tmp_path / "hashcat.exe").write_text("")

    def first_run(cmd, **kw):
        # hashcat 8.x builds cache/module_options.dll.cache on its first run,
        # which took ~30 s on Windows. Killing it earlier means the cache is
        # never written and every later validation times out as well.
        if kw.get("timeout", 0) < 45:
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        return subprocess.CompletedProcess(cmd, 0, stdout="v8.1.0\n", stderr="")

    monkeypatch.setattr(tp.subprocess, "run", first_run)
    assert tp.validate_hashcat(tmp_path) == tmp_path / "hashcat.exe"
