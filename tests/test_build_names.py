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


def _setup(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "DIST_DIR", tmp_path)
    temp = tmp_path / "Shatter" / "temp"
    (temp / "sessions").mkdir(parents=True)
    (temp / "config.json").write_text('{"hc_path": "C:/hc"}')
    return temp


def test_rebuild_keeps_temp_and_packages_leave_it_out(tmp_path, monkeypatch):
    import tarfile
    temp = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(build, "version", lambda: "1.0.0")
    with build.keep_user_data():
        # PyInstaller replaces the folder; the Windows build adds an empty temp.
        import shutil
        shutil.rmtree(tmp_path / "Shatter")
        (tmp_path / "Shatter" / "temp").mkdir(parents=True)
        tar = build.pack_tar(tmp_path / "Shatter")
    assert (temp / "config.json").read_text() == '{"hc_path": "C:/hc"}'
    assert (temp / "sessions").is_dir()
    assert not (tmp_path / ".shatter-temp-kept").exists()
    with tarfile.open(tar) as t:
        assert "Shatter/temp/config.json" not in t.getnames()


def test_failed_build_still_puts_temp_back(tmp_path, monkeypatch):
    temp = _setup(tmp_path, monkeypatch)
    try:
        with build.keep_user_data():
            raise SystemExit("[!] Build failed!")
    except SystemExit:
        pass
    assert (temp / "config.json").is_file()


def test_leftover_from_a_crashed_run_is_not_overwritten(tmp_path, monkeypatch):
    monkeypatch.setattr(build, "DIST_DIR", tmp_path)
    kept = tmp_path / ".shatter-temp-kept"
    kept.mkdir()
    (kept / "config.json").write_text("mine")
    (tmp_path / "Shatter" / "temp").mkdir(parents=True)
    (tmp_path / "Shatter" / "temp" / "shatter.log").write_text("new")
    with build.keep_user_data():
        pass
    assert (tmp_path / "Shatter" / "temp" / "config.json").read_text() == "mine"
