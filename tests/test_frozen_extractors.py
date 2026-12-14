"""tests/test_frozen_extractors.py — the built exe runs .py *2john tools
with its own Python (ROADMAP item 17): a system Python is not needed."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import core.extractor as ex
from core.script_runner import RUN_FLAG, run_2john_script


def test_source_run_uses_this_python(tmp_path):
    (tmp_path / "office2john.py").write_text("")
    cmd = ex.resolve_tool(tmp_path, "office2john", ".py")
    assert cmd == [sys.executable, str(tmp_path / "office2john.py")]


def test_frozen_run_uses_the_exe_itself(tmp_path, monkeypatch):
    (tmp_path / "office2john.py").write_text("")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", r"C:\app\Shatter.exe")
    monkeypatch.setattr("shutil.which", lambda name: None)   # no system Python
    cmd = ex.resolve_tool(tmp_path, "office2john", ".py")
    assert cmd == [r"C:\app\Shatter.exe", RUN_FLAG, str(tmp_path / "office2john.py")]


SCRIPT = ("import sys\n"
          "print('args', sys.argv[1:])\n"
          "print('main', __name__)\n"
          "sys.exit(3)\n")


def test_runner_runs_a_2john_script_as_main(tmp_path):
    script = tmp_path / "demo2john.py"
    script.write_text(SCRIPT)
    r = subprocess.run([sys.executable, "-c",
                        "import sys; from core.script_runner import run_2john_script; "
                        "sys.exit(run_2john_script(sys.argv[1:]))", str(script), "a b.docx"],
                       capture_output=True, text=True, cwd=Path(__file__).resolve().parent.parent)
    assert r.returncode == 3
    assert "args ['a b.docx']" in r.stdout and "main __main__" in r.stdout


@pytest.mark.parametrize("name", ["evil.py", "demo2john.pl", "demo2john.txt"])
def test_runner_refuses_other_scripts(tmp_path, name):
    script = tmp_path / name
    script.write_text(SCRIPT)
    assert run_2john_script([str(script)]) == 2


def test_runner_refuses_a_missing_script(tmp_path):
    assert run_2john_script([str(tmp_path / "gone2john.py")]) == 2
    assert run_2john_script([]) == 2


def test_entry_point_handles_the_flag_before_the_gui():
    src = (Path(__file__).resolve().parent.parent / "shatter.pyw").read_text(encoding="utf-8")
    assert src.index("RUN_FLAG") < src.index("import webview")
