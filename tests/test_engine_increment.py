"""tests/test_engine_increment.py — --increment for mask and hybrid attacks."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
import core.hc_engine as hc
from core.hc_engine import HashcatEngine


@pytest.fixture
def eng(tmp_path, monkeypatch):
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path / "s")
    return HashcatEngine(hashcat_exe=tmp_path / "hashcat", hashcat_dir=tmp_path)


def _cmd(eng, tmp_path, **kw):
    s = {"attack_mode": "3", "mask": "?a?a?a?a?a?a", "device": "1"}
    s.update(kw)
    return eng._build_hashcat_cmd("0", s, tmp_path / "h.txt")


def test_increment_flags_for_mask(eng, tmp_path):
    cmd = _cmd(eng, tmp_path, increment=True, increment_min="1", increment_max="6")
    i = cmd.index("--increment")
    assert cmd[i:i + 5] == ["--increment", "--increment-min", "1", "--increment-max", "6"]
    assert cmd.index(str(tmp_path / "h.txt")) < cmd.index("?a?a?a?a?a?a")


def test_increment_ignored_for_wordlist(eng, tmp_path):
    cmd = _cmd(eng, tmp_path, attack_mode="0", wordlist="w.txt", increment=True)
    assert "--increment" not in cmd


def test_increment_for_hybrid(eng, tmp_path):
    cmd = _cmd(eng, tmp_path, attack_mode="6", wordlist="w.txt", mask="?d?d",
               increment=True, increment_max="2")
    assert "--increment" in cmd and "--increment-min" not in cmd


def test_increment_empty_bounds_omitted(eng, tmp_path):
    cmd = _cmd(eng, tmp_path, increment=True, increment_min="", increment_max="")
    assert "--increment" in cmd
    assert "--increment-min" not in cmd and "--increment-max" not in cmd


def test_increment_bad_bound_rejected(eng, tmp_path):
    with pytest.raises(ValueError):
        _cmd(eng, tmp_path, increment=True, increment_max="x")
