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


def test_no_published_checksum_is_logged_not_fatal(tmp_path, caplog):
    f = tmp_path / "x.zip"
    f.write_bytes(b"payload")
    verify_download(f, {"name": "x.zip", "digest": None})
    assert f.exists() and "not verified" in caplog.text
