"""tests/test_data_root.py — where a packaged Shatter keeps user data."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import data_root


def test_development_uses_the_project_root():
    root = data_root(False, "linux", "/usr/bin/python3", {})
    assert (root / "core" / "__init__.py").is_file()


def test_windows_build_is_portable(tmp_path):
    exe = tmp_path / "Shatter" / "Shatter.exe"
    assert data_root(True, "win32", str(exe), {}) == exe.parent.resolve()


def test_linux_build_uses_xdg_data_home(tmp_path):
    env = {"XDG_DATA_HOME": str(tmp_path / "data"), "HOME": str(tmp_path)}
    assert data_root(True, "linux", "/tmp/.mount_x/Shatter", env) == tmp_path / "data" / "shatter"


def test_relative_xdg_data_home_is_ignored(tmp_path):
    env = {"XDG_DATA_HOME": "data", "HOME": str(tmp_path)}
    assert data_root(True, "linux", "/opt/Shatter/Shatter", env) == tmp_path / ".local" / "share" / "shatter"


def test_linux_build_falls_back_to_home(tmp_path):
    env = {"HOME": str(tmp_path)}
    assert data_root(True, "linux", "/opt/Shatter/Shatter", env) == tmp_path / ".local" / "share" / "shatter"
