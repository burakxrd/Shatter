"""tests/test_detect_target.py — candidates for one hash, and detection for lists."""

import sys
import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.detector import candidates, detect_target

MD5 = "5f4dcc3b5aa765d61d8327deb882cf99"
SHA1 = "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
PW = "admin:500:aad3b435b51404eeaad3b435b51404ee:8846F7EAEE8FB117AD06BDD830B7586C:::"


def test_candidates_of_one_hash():
    c = candidates(MD5)
    modes = [x["mode"] for x in c]
    assert modes[0] == "0" and "1000" in modes and "900" in modes
    assert all(x["name"] for x in c)
    assert candidates("") == [] and candidates("not a hash at all !!") == []


def test_single_line_is_detected_as_before():
    r = detect_target(MD5, "auto")
    assert r["source"] == "hash" and r["m_value"] == "0" and not r["mixed"]
    assert [x["mode"] for x in r["candidates"]][:1] == ["0"]


def test_list_detected_from_hash_parts():
    text = "\n".join(f"user{i}:{MD5}" for i in range(30))
    r = detect_target(text, "auto")
    assert r["source"] == "list" and r["m_value"] == "0" and r["sampled"] == 20
    assert not r["mixed"]


def test_mixed_list_asks_instead_of_guessing():
    r = detect_target(f"{MD5}\n{SHA1}\n", "auto")
    assert r["mixed"] and r["m_value"] is None and r["candidates"] == []


def test_pwdump_prefers_ntlm():
    r = detect_target(f"{PW}\n{PW.replace('admin', 'bob')}", "auto")
    assert r["m_value"] == "1000"
    assert [x["mode"] for x in r["candidates"]][:2] == ["1000", "3000"]


def test_unknown_list_needs_a_mode():
    r = detect_target("zzz\nyyy\n", "auto")
    assert r["m_value"] is None and r["candidates"] == [] and not r["mixed"]


def test_empty():
    r = detect_target("  \n ", "auto")
    assert r["m_value"] is None and r["candidates"] == []


from core import detector as det


@pytest.fixture(autouse=True)
def _choices(tmp_path, monkeypatch):
    monkeypatch.setattr(det, "CHOICES_FILE", tmp_path / "choices.json")


def test_remembered_choice_goes_first():
    det.remember_choice("hex32", "1000")
    r = detect_target(MD5, "auto", det.load_choices())
    assert r["m_value"] == "1000" and r["remembered"] and r["candidates"][0]["mode"] == "1000"
    assert r["signature"] == "hex32"


def test_remembered_choice_outside_candidates_is_ignored():
    det.remember_choice("hex32", "1800")
    r = detect_target(MD5, "auto", det.load_choices())
    assert r["m_value"] == "0" and not r["remembered"]


def test_remember_refuses_junk():
    with pytest.raises(ValueError):
        det.remember_choice("hex32", "abc")
    with pytest.raises(ValueError):
        det.remember_choice("", "0")


def test_signature():
    assert det.signature(MD5) == "hex32"
    assert det.signature("$6$salt$abc") == "$6$"
    assert det.signature("plain words") is None


def test_list_head_reads_only_the_start(tmp_path):
    f = tmp_path / "l.txt"
    f.write_text("\n".join([""] * 3 + [MD5] * 100))
    assert det.read_list_head(str(f)).count(MD5) == 20


def test_describe_keeps_the_old_fields():
    d = det.describe(detect_target(MD5, "auto"))
    assert d["algo"].startswith("MD5 (m=0)") and not d["needs_manual_selection"]
    d = det.describe(detect_target(f"{MD5}\n{SHA1}", "auto"))
    assert d["algo"] == "Mixed hash types" and d["needs_manual_selection"]


def test_one_candidate_per_mode():
    c = candidates("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
    modes = [x["mode"] for x in c]
    assert modes == sorted(set(modes), key=modes.index) and modes[0] == "3200"


def test_pwdump_choice_does_not_touch_plain_hashes():
    r = detect_target(f"{PW}\n{PW.replace('admin', 'bob')}", "auto")
    assert r["signature"] == "pwdump"
    det.remember_choice(r["signature"], "3000")
    r = detect_target(f"{PW}\n{PW.replace('admin', 'bob')}", "auto", det.load_choices())
    assert r["m_value"] == "3000"
    assert detect_target(MD5, "auto", det.load_choices())["m_value"] == "0"


def test_mixed_stops_early(monkeypatch):
    calls = []
    real = det.candidates
    monkeypatch.setattr(det, "candidates", lambda h: calls.append(h) or real(h))
    lines = [MD5, SHA1] + [f"{i:032x}" for i in range(18)]
    assert detect_target("\n".join(lines), "auto")["mixed"]
    assert len(calls) == 2


def test_list_head_drops_a_bom(tmp_path):
    f = tmp_path / "bom.txt"
    f.write_bytes(("\ufeff" + MD5 + "\n" + MD5 + "\n").encode("utf-8"))
    r = detect_target(det.read_list_head(str(f)), "auto")
    assert r["m_value"] == "0" and not r["mixed"]
