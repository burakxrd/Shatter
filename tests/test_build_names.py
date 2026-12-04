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
    hc = tmp_path / "Shatter" / "hashcat" / "hashcat-7.1.2"
    hc.mkdir(parents=True)
    (hc / "hashcat.exe").write_text("x")
    return temp


def _rebuild(tmp_path):
    """What PyInstaller and the Windows build do to dist/Shatter."""
    import shutil
    shutil.rmtree(tmp_path / "Shatter")
    (tmp_path / "Shatter" / "temp").mkdir(parents=True)


def test_rebuild_keeps_user_data_and_packages_leave_it_out(tmp_path, monkeypatch):
    import tarfile
    temp = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(build, "version", lambda: "1.0.0")
    with build.keep_user_data():
        _rebuild(tmp_path)
        tar = build.pack_tar(tmp_path / "Shatter")
    assert (temp / "config.json").read_text() == '{"hc_path": "C:/hc"}'
    assert (temp / "sessions").is_dir()
    assert (tmp_path / "Shatter" / "hashcat" / "hashcat-7.1.2" / "hashcat.exe").is_file()
    assert not (tmp_path / ".shatter-kept").exists()
    with tarfile.open(tar) as t:
        names = t.getnames()
    assert "Shatter/temp/config.json" not in names
    assert not any("hashcat-7.1.2" in n for n in names)


def test_failed_build_still_puts_data_back_and_keeps_its_error(tmp_path, monkeypatch):
    import pytest
    temp = _setup(tmp_path, monkeypatch)
    with pytest.raises(SystemExit, match="Build failed"):
        with build.keep_user_data():
            raise SystemExit("[!] Build failed!")
    assert (temp / "config.json").is_file()


def test_missing_output_leaves_data_kept_with_a_message(tmp_path, monkeypatch, capsys):
    import pytest, shutil
    _setup(tmp_path, monkeypatch)
    with pytest.raises(SystemExit):
        with build.keep_user_data():
            shutil.rmtree(tmp_path / "Shatter")
            raise SystemExit("[!] Build failed!")
    assert (tmp_path / ".shatter-kept" / "temp" / "config.json").is_file()
    assert "Could not restore temp" in capsys.readouterr().out


def test_nothing_is_deleted_when_the_target_has_data(tmp_path, monkeypatch, capsys):
    _setup(tmp_path, monkeypatch)
    with build.keep_user_data():
        _rebuild(tmp_path)
        (tmp_path / "Shatter" / "temp" / "shatter.log").write_text("new")
    assert (tmp_path / "Shatter" / "temp" / "shatter.log").read_text() == "new"
    assert (tmp_path / ".shatter-kept" / "temp" / "config.json").is_file()
    assert "Could not restore temp" in capsys.readouterr().out


def test_leftover_from_an_interrupted_build_stops_the_build(tmp_path, monkeypatch):
    import pytest
    _setup(tmp_path, monkeypatch)
    (tmp_path / ".shatter-kept" / "temp").mkdir(parents=True)
    with pytest.raises(SystemExit, match="interrupted build"):
        with build.keep_user_data():
            raise AssertionError("must not build")
    assert (tmp_path / "Shatter" / "temp" / "config.json").is_file()
