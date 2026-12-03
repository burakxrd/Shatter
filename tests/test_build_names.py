"""tests/test_build_names.py — package file names keep the full version."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build


def test_zip_and_tar_names_keep_the_version(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "DIST_DIR", tmp_path)
    monkeypatch.setattr(build, "version", lambda: "1.0.0")
    app = tmp_path / "Shatter"
    app.mkdir()
    (app / "a.txt").write_text("x")
    z = build.pack_zip(app)
    t = build.pack_tar(app)
    assert z.name == "Shatter-1.0.0-windows-x64.zip" and z.is_file()
    assert t.name == "Shatter-1.0.0-linux-x86_64.tar.gz" and t.is_file()
    sums = build.write_checksums([z, t]).read_bytes()
    assert b"\r" not in sums and sums.count(b"\n") == 2
