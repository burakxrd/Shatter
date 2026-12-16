"""pfx2john.py needs the asn1crypto package, which Shatter does not ship.

Without it the script tells the user to `pip install` it, which does nothing
for the packaged app. The extraction error and the Settings tip say what is
missing and what to do instead (ROADMAP §1, item 17).
"""

import subprocess
from pathlib import Path

from core import extractor

ROOT = Path(__file__).resolve().parent.parent


def _fake_run(stderr: str):
    def run(cmd, **kwargs):
        return subprocess.CompletedProcess(cmd, 255, stdout="", stderr=stderr)
    return run


def test_missing_asn1crypto_is_explained(tmp_path, monkeypatch):
    pfx = tmp_path / "cert.pfx"
    pfx.write_bytes(b"\x30\x82")
    monkeypatch.setattr(extractor, "resolve_tool", lambda *a: ["python3", "pfx2john.py"])
    monkeypatch.setattr(extractor.subprocess, "run", _fake_run(
        "asn1crypto python package is missing, please install it using "
        "'pip install --user asn1crypto' command.\n"))
    res = extractor.extract_hash_from_file(str(pfx), tmp_path)
    assert not res.ok
    assert "asn1crypto" in res.error
    assert "Shatter" in res.error and "paste" in res.error.lower()
    assert "pip install --user" not in res.error


def test_module_not_found_form_is_explained_too(tmp_path, monkeypatch):
    pfx = tmp_path / "cert2.pfx"
    pfx.write_bytes(b"\x30\x82")
    monkeypatch.setattr(extractor, "resolve_tool", lambda *a: ["python3", "pfx2john.py"])
    monkeypatch.setattr(extractor.subprocess, "run", _fake_run(
        "Traceback (most recent call last):\n"
        "ModuleNotFoundError: No module named 'asn1crypto'\n"))
    res = extractor.extract_hash_from_file(str(pfx), tmp_path)
    assert not res.ok and "asn1crypto" in res.error and "Traceback" not in res.error


def test_other_tool_errors_are_passed_through(tmp_path, monkeypatch):
    z = tmp_path / "a.zip"
    z.write_bytes(b"PK")
    monkeypatch.setattr(extractor, "resolve_tool", lambda *a: ["zip2john"])
    monkeypatch.setattr(extractor.subprocess, "run", _fake_run("not a zip file\n"))
    res = extractor.extract_hash_from_file(str(z), tmp_path)
    tool = extractor.HASH_EXTRACTORS[".zip"][0]  # zip2john, zip2john.exe on Windows
    assert res.error == f"{tool} error: not a zip file"


def test_settings_tip_names_asn1crypto_for_pfx():
    html = (ROOT / "ui" / "web" / "index.html").read_text(encoding="utf-8")
    tip = next(line for line in html.splitlines() if 'data-tip="Holds john' in line)
    assert "Perl" in tip and "asn1crypto" in tip and ".pfx" in tip
