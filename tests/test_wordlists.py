"""tests/test_wordlists.py — SecLists wordlist downloads (no network)."""

import hashlib
import io
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import core.wordlists as wl


def _fake_download(payload: bytes, seen: list | None = None):
    def fetch(url, dest, on_progress=None, is_cancelled=None):
        if seen is not None:
            seen.append(url)
        if is_cancelled and is_cancelled():
            raise InterruptedError("Download cancelled by user.")
        dest.write_bytes(payload)
        return hashlib.sha256(payload).hexdigest()
    return fetch


def _tar_gz(members: dict[str, bytes], symlink: str | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if symlink:
            info = tarfile.TarInfo(symlink)
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tar.addfile(info)
    return buf.getvalue()


def _pin(monkeypatch, list_id, payload, final=None):
    entry = dict(wl.CATALOG[list_id], sha256=hashlib.sha256(payload).hexdigest(),
                 final_bytes=len(final if final is not None else payload))
    monkeypatch.setitem(wl.CATALOG, list_id, entry)


def test_plain_list_is_saved_from_the_pinned_commit(tmp_path, monkeypatch):
    payload = b"123456\npassword\n"
    _pin(monkeypatch, "darkweb-10k", payload)
    seen = []
    monkeypatch.setattr(wl, "_download_file", _fake_download(payload, seen))
    p = wl.download_wordlist("darkweb-10k", tmp_path)
    assert p.read_bytes() == payload
    assert wl.SECLISTS_COMMIT in seen[0] and seen[0].startswith("https://raw.githubusercontent.com/")
    assert sorted(x.name for x in tmp_path.iterdir()) == [p.name]


def test_checksum_mismatch_keeps_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(wl, "_download_file", _fake_download(b"tampered\n"))
    with pytest.raises(ValueError, match="checksum"):
        wl.download_wordlist("ncsc-100k", tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_rockyou_member_is_streamed_out_under_a_fixed_name(tmp_path, monkeypatch):
    payload = _tar_gz({"../evil.txt": b"x", "./rockyou.txt": b"iloveyou\nprincess\n"})
    _pin(monkeypatch, "rockyou", payload, final=b"iloveyou\nprincess\n")
    monkeypatch.setattr(wl, "_download_file", _fake_download(payload))
    p = wl.download_wordlist("rockyou", tmp_path)
    assert p == tmp_path / "rockyou.txt" and p.read_bytes() == b"iloveyou\nprincess\n"
    assert sorted(x.name for x in tmp_path.iterdir()) == ["rockyou.txt"]
    assert not (tmp_path.parent / "evil.txt").exists()


def test_rockyou_member_must_be_a_regular_file(tmp_path, monkeypatch):
    payload = _tar_gz({}, symlink="rockyou.txt")
    _pin(monkeypatch, "rockyou", payload)
    monkeypatch.setattr(wl, "_download_file", _fake_download(payload))
    with pytest.raises(ValueError, match="regular file"):
        wl.download_wordlist("rockyou", tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_cancel_and_unknown_id(tmp_path, monkeypatch):
    monkeypatch.setattr(wl, "_download_file", _fake_download(b"x"))
    with pytest.raises(InterruptedError):
        wl.download_wordlist("darkweb-10k", tmp_path, is_cancelled=lambda: True)
    with pytest.raises(ValueError, match="Unknown"):
        wl.download_wordlist("nope", tmp_path)


def test_missing_member_is_explained(tmp_path, monkeypatch):
    payload = _tar_gz({"other.txt": b"x"})
    _pin(monkeypatch, "rockyou", payload)
    monkeypatch.setattr(wl, "_download_file", _fake_download(payload))
    with pytest.raises(ValueError, match="has no rockyou.txt"):
        wl.download_wordlist("rockyou", tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_list_marks_installed_only_at_the_verified_size(tmp_path, monkeypatch):
    monkeypatch.setitem(wl.CATALOG, "rockyou", dict(wl.CATALOG["rockyou"], final_bytes=1))
    (tmp_path / "rockyou.txt").write_text("x")
    (tmp_path / "darkweb2017_top-10000.txt").write_text("")   # truncated
    rows = {r["id"]: r for r in wl.list_wordlists(tmp_path)}
    assert rows["rockyou"]["path"] == str(tmp_path / "rockyou.txt")
    assert rows["darkweb-10k"]["path"] is None
    assert rows["xato-1m"]["path"] is None
    assert set(rows) == set(wl.CATALOG)


def test_every_pin_is_a_sha256():
    for e in wl.CATALOG.values():
        assert len(e["sha256"]) == 64 and int(e["sha256"], 16) >= 0


def test_remove_partial(tmp_path):
    (tmp_path / "rockyou.txt.tar.gz.part").write_text("x")
    (tmp_path / "keep.txt").write_text("x")
    wl.remove_partial(tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["keep.txt"]


def test_listing_keeps_the_part_of_a_running_download(tmp_path, monkeypatch):
    import ui.api_download as apid
    monkeypatch.setattr(apid, "APP_ROOT", tmp_path)
    (tmp_path / "wordlists").mkdir()
    part = tmp_path / "wordlists" / "rockyou.txt.tar.gz.part"
    part.write_text("x")
    api = apid.DownloadMixin()
    api._downloading.add("wordlist")
    api._wordlist_id = "rockyou"
    assert api.list_wordlists()["data"]["downloading"] == "rockyou"
    assert part.exists()
    api._downloading.discard("wordlist")
    assert api.list_wordlists()["data"]["downloading"] is None
    assert not part.exists()
