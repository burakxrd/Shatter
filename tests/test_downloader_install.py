"""tests/test_downloader_install.py — the tool install flow in core/downloader.py.

Download (faked, no network), checksum, extraction and the merge into an
existing tool folder. The point of each test: an archive that is not the
pinned one, a cancelled or broken download, or an unsafe archive leaves
nothing installed and no archive behind; a good one replaces the tool's own
files and keeps the user's.
"""

import hashlib
import io
import os
import sys
import zipfile
from pathlib import Path
from urllib.error import HTTPError, URLError

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import downloader


def _zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def _asset(payload: bytes, name="tool.zip", digest_of: bytes | None = None) -> dict:
    h = hashlib.sha256(payload if digest_of is None else digest_of).hexdigest()
    return {"name": name, "browser_download_url": "https://example.invalid/" + name,
            "digest": f"sha256:{h}", "size": len(payload)}


class _Resp(io.BytesIO):
    def __init__(self, data: bytes, fail_after: int | None = None):
        super().__init__(data)
        self.headers = {"Content-Length": str(len(data))}
        self._fail_after = fail_after

    def read(self, n=-1):
        if self._fail_after is not None and self.tell() >= self._fail_after:
            raise URLError("connection reset")
        return super().read(n)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _serve(monkeypatch, data: bytes, fail_after: int | None = None):
    seen = []

    def fake_urlopen(req, timeout=None):
        seen.append(req.full_url)
        return _Resp(data, fail_after)
    monkeypatch.setattr(downloader, "urlopen", fake_urlopen)
    return seen


def _files(root: Path) -> set[str]:
    return {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}


# ── _fetch_and_extract ──────────────────────────────────────────────────

def test_good_archive_is_unpacked_and_deleted(tmp_path, monkeypatch):
    payload = _zip({"hashcat-8.1.0/hashcat.exe": b"MZ", "hashcat-8.1.0/rules/best64.rule": b":"})
    seen = _serve(monkeypatch, payload)
    progress = []
    downloader._fetch_and_extract(_asset(payload), tmp_path, lambda d, t: progress.append((d, t)), None)
    assert _files(tmp_path) == {"hashcat-8.1.0/hashcat.exe", "hashcat-8.1.0/rules/best64.rule"}
    assert not (tmp_path / "tool.zip").exists()
    assert seen == ["https://example.invalid/tool.zip"]
    assert progress[-1] == (len(payload), len(payload))


def test_archive_that_is_not_the_pinned_one_installs_nothing(tmp_path, monkeypatch):
    payload = _zip({"hashcat.exe": b"MZ evil"})
    _serve(monkeypatch, payload)
    with pytest.raises(ValueError, match="does not match its pinned checksum"):
        downloader._fetch_and_extract(_asset(payload, digest_of=b"the real one"), tmp_path, None, None)
    assert _files(tmp_path) == set()


def test_asset_without_a_checksum_installs_nothing(tmp_path, monkeypatch):
    payload = _zip({"hashcat.exe": b"MZ"})
    _serve(monkeypatch, payload)
    asset = _asset(payload)
    asset["digest"] = None
    with pytest.raises(ValueError, match="no SHA-256"):
        downloader._fetch_and_extract(asset, tmp_path, None, None)
    assert _files(tmp_path) == set()


def test_connection_lost_mid_download_leaves_no_partial_file(tmp_path, monkeypatch):
    payload = os.urandom(300_000)
    _serve(monkeypatch, payload, fail_after=128 * 1024)
    with pytest.raises(ConnectionError, match="Could not reach GitHub"):
        downloader._fetch_and_extract(_asset(payload), tmp_path, None, None)
    assert _files(tmp_path) == set()


def test_http_error_names_the_status(tmp_path, monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise HTTPError(req.full_url, 404, "Not Found", {}, None)
    monkeypatch.setattr(downloader, "urlopen", fake_urlopen)
    with pytest.raises(ConnectionError, match="HTTP 404"):
        downloader._fetch_and_extract(_asset(b"x"), tmp_path, None, None)
    assert _files(tmp_path) == set()


def test_cancel_stops_and_deletes_the_partial_file(tmp_path, monkeypatch):
    payload = os.urandom(300_000)
    _serve(monkeypatch, payload)
    calls = {"n": 0}

    def cancelled():
        calls["n"] += 1
        return calls["n"] > 2
    with pytest.raises(InterruptedError):
        downloader._fetch_and_extract(_asset(payload), tmp_path, None, cancelled)
    assert _files(tmp_path) == set()


def test_verified_archive_with_path_traversal_is_refused(tmp_path, monkeypatch):
    """The checksum only says the file is the pinned one; the archive's
    paths are still checked, and the archive is deleted either way."""
    dest = tmp_path / "tools"
    payload = _zip({"ok.txt": b"1", "../escaped.txt": b"2"})
    _serve(monkeypatch, payload)
    with pytest.raises(ValueError, match="path traversal"):
        downloader._fetch_and_extract(_asset(payload), dest, None, None)
    assert not (tmp_path / "escaped.txt").exists()
    assert _files(dest) == set()


# ── _merge_into ─────────────────────────────────────────────────────────

def test_merge_replaces_shipped_files_and_keeps_the_users(tmp_path):
    dst = tmp_path / "hashcat"
    (dst / "rules").mkdir(parents=True)
    (dst / "hashcat.exe").write_bytes(b"old")
    (dst / "hashcat.potfile").write_text("hash:found\n")
    (dst / "rules" / "mine.rule").write_text("$1\n")
    (dst / "rules" / "best64.rule").write_text("old")
    src = tmp_path / "new"
    (src / "rules").mkdir(parents=True)
    (src / "hashcat.exe").write_bytes(b"new")
    (src / "rules" / "best64.rule").write_text("new")

    downloader._merge_into(src, dst)

    assert (dst / "hashcat.exe").read_bytes() == b"new"
    assert (dst / "rules" / "best64.rule").read_text() == "new"
    assert (dst / "hashcat.potfile").read_text() == "hash:found\n"
    assert (dst / "rules" / "mine.rule").read_text() == "$1\n"


def test_merge_replaces_a_file_with_a_folder_and_back(tmp_path):
    dst = tmp_path / "dst"
    (dst / "OpenCL").parent.mkdir(parents=True)
    (dst / "OpenCL").write_text("a file where the archive has a folder")
    (dst / "charsets").mkdir()
    (dst / "charsets" / "old.hcchr").write_text("x")
    src = tmp_path / "src"
    (src / "OpenCL").mkdir(parents=True)
    (src / "OpenCL" / "inc_types.h").write_text("//")
    (src / "charsets").write_text("now a file")

    downloader._merge_into(src, dst)

    assert (dst / "OpenCL" / "inc_types.h").read_text() == "//"
    assert (dst / "charsets").read_text() == "now a file"


def test_merge_does_not_write_through_a_link_in_the_tool_folder(tmp_path):
    """A link in the existing tool folder is replaced, not followed: the
    folder it points to keeps its files."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep")
    dst = tmp_path / "dst"
    dst.mkdir()
    try:
        os.symlink(outside, dst / "rules", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symlinks here")
    src = tmp_path / "src"
    (src / "rules").mkdir(parents=True)
    (src / "rules" / "best64.rule").write_text("new")

    downloader._merge_into(src, dst)

    assert (outside / "keep.txt").read_text() == "keep"
    assert not (outside / "best64.rule").exists()
    assert not (dst / "rules").is_symlink()
    assert (dst / "rules" / "best64.rule").read_text() == "new"


# ── download_hashcat / download_jtr ─────────────────────────────────────

def test_linux_points_to_the_package_manager(tmp_path, monkeypatch):
    monkeypatch.setattr(downloader.sys, "platform", "linux")
    with pytest.raises(RuntimeError, match="package manager"):
        downloader.download_hashcat(tmp_path)
    with pytest.raises(RuntimeError, match="package manager"):
        downloader.download_jtr(tmp_path)


def _fake_install(monkeypatch, files: dict[str, bytes]):
    def fake_fetch(asset, dest_dir, on_progress, is_cancelled):
        assert asset in downloader.PINNED.values()
        for name, data in files.items():
            p = dest_dir / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
    monkeypatch.setattr(downloader.sys, "platform", "win32")
    monkeypatch.setattr(downloader, "_fetch_and_extract", fake_fetch)


def test_hashcat_folder_is_found_after_install(tmp_path, monkeypatch):
    _fake_install(monkeypatch, {"hashcat-8.1.0/hashcat.exe": b"MZ"})
    assert downloader.download_hashcat(tmp_path) == tmp_path / "hashcat-8.1.0"


def test_hashcat_missing_after_install_is_an_error(tmp_path, monkeypatch):
    _fake_install(monkeypatch, {"hashcat-8.1.0/readme.txt": b"no exe"})
    with pytest.raises(FileNotFoundError, match="hashcat.exe"):
        downloader.download_hashcat(tmp_path)


def test_john_run_folder_is_found_after_install(tmp_path, monkeypatch):
    _fake_install(monkeypatch, {"john-1.9.1-ce/doc/run/readme": b"not this one",
                                "john-1.9.1-ce/run/zip2john.exe": b"MZ"})
    assert downloader.download_jtr(tmp_path) == tmp_path / "john-1.9.1-ce" / "run"


def test_john_without_a_run_folder_is_an_error(tmp_path, monkeypatch):
    _fake_install(monkeypatch, {"john-1.9.1-ce/doc/readme": b""})
    with pytest.raises(FileNotFoundError, match="run directory"):
        downloader.download_jtr(tmp_path)
