"""tests/test_download_verify.py — downloads are checked against GitHub's published SHA-256."""

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.downloader import published_sha256, verify_download


def _asset(data: bytes, ok=True):
    h = hashlib.sha256(data if ok else b"other").hexdigest()
    return {"name": "x.7z", "digest": f"sha256:{h}"}


def test_published_sha256():
    assert published_sha256({"digest": "sha256:" + "A" * 64}) == "a" * 64
    assert published_sha256({"digest": None}) is None
    assert published_sha256({}) is None
    assert published_sha256({"digest": "md5:abc"}) is None
    assert published_sha256({"digest": "sha256:zz"}) is None


def test_match_keeps_the_file(tmp_path):
    f = tmp_path / "x.7z"
    f.write_bytes(b"payload")
    verify_download(f, _asset(b"payload"))
    assert f.exists()


def test_mismatch_deletes_and_raises(tmp_path):
    f = tmp_path / "x.7z"
    f.write_bytes(b"payload")
    with pytest.raises(ValueError, match="checksum"):
        verify_download(f, _asset(b"payload", ok=False))
    assert not f.exists()


def test_no_checksum_fails_closed(tmp_path):
    f = tmp_path / "x.zip"
    f.write_bytes(b"payload")
    with pytest.raises(ValueError, match="no SHA-256"):
        verify_download(f, {"name": "x.zip", "digest": None})
    assert not f.exists()


def test_pins_are_complete():
    from core.downloader import PINNED
    for tool, a in PINNED.items():
        assert published_sha256(a), tool
        assert a["browser_download_url"].startswith("https://github.com/")
        assert a["browser_download_url"].endswith("/" + a["name"])
        assert a["version"] in a["browser_download_url"]


def test_oversized_download_is_cut_off(tmp_path, monkeypatch):
    import io
    from core import downloader

    class Resp(io.BytesIO):
        headers = {"Content-Length": "0"}
        def __enter__(self): return self
        def __exit__(self, *a): self.close()
    monkeypatch.setattr(downloader, "urlopen", lambda *a, **k: Resp(b"x" * 200_000))
    dest = tmp_path / "a.zip"
    with pytest.raises(ValueError, match="larger than the pinned"):
        downloader._download_file("https://example.invalid/a.zip", dest, max_bytes=1000)
    assert not dest.exists()
