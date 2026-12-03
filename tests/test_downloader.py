"""tests/test_downloader.py — archive extraction stays inside the destination."""

import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.downloader as dl


def test_zip_sibling_prefix_blocked(tmp_path):
    dest = tmp_path / "hashcat"
    dest.mkdir()
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("../hashcat_evil/x.txt", "pwned")
    with pytest.raises(ValueError, match="path traversal"):
        dl._safe_extract_zip(archive, dest)
    assert not (tmp_path / "hashcat_evil").exists()


def _can_symlink(tmp_path) -> bool:
    # Windows needs Developer Mode or admin rights to create symlinks.
    try:
        (tmp_path / "_probe_link").symlink_to(tmp_path)
    except OSError:
        return False
    (tmp_path / "_probe_link").unlink()
    return True


def test_7z_traversal_blocked(tmp_path, monkeypatch):
    if not _can_symlink(tmp_path):
        pytest.skip("symlinks need Developer Mode or admin rights on Windows")
    dest = tmp_path / "hashcat"
    dest.mkdir()

    def fake_7z_extract(archive, target):
        # Simulates an archive member that escapes via a symlink-like path.
        (target / "ok.txt").write_text("fine")
        outside = target.parent / "escaped.txt"
        outside.write_text("pwned")
        (target / "link").symlink_to(outside)

    monkeypatch.setattr(dl, "_extract_7z_raw", fake_7z_extract)
    with pytest.raises(ValueError, match="path traversal"):
        dl._extract_7z(tmp_path / "a.7z", dest)
    assert not (dest / "ok.txt").exists()
    assert not (dest / ".extract_tmp").exists()


def test_7z_clean_archive_moves_into_dest(tmp_path, monkeypatch):
    dest = tmp_path / "hashcat"
    dest.mkdir()
    monkeypatch.setattr(dl, "_extract_7z_raw",
                        lambda a, t: ((t / "hashcat-8").mkdir(), (t / "hashcat-8" / "hashcat").write_text("x")))
    dl._extract_7z(tmp_path / "a.7z", dest)
    assert (dest / "hashcat-8" / "hashcat").read_text() == "x"
    assert not (dest / ".extract_tmp").exists()
