"""tests/test_engine.py — Unit tests for engine command building."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from core.hc_engine import HashcatEngine


class TestBuildHashcatCmd:
    """Tests for HashcatEngine._build_hashcat_cmd()."""

    def _base_settings(self, **overrides) -> dict:
        defaults = {
            "device": "1",
            "attack_mode": "0",
            "workload_profile": "2",
            "optimized_kernel": False,
            "session_name": "",
            "hwmon_temp_abort": "90",
            "disable_potfile": False,
            "skip": "",
            "limit": "",
            "wordlist": "C:/wordlists/rockyou.txt",
            "mask": "",
            "rules": [],
        }
        defaults.update(overrides)
        return defaults

    def test_basic_wordlist(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(), Path("dummy.txt"))
        assert "-a" in cmd
        assert "0" in cmd[cmd.index("-a") + 1]
        assert "-m" in cmd
        assert "C:/wordlists/rockyou.txt" in cmd

    def test_mask_mode(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(
            attack_mode="3", mask="?a?a?a?a", wordlist=""
        ), Path("dummy.txt"))
        assert "-a" in cmd and cmd[cmd.index("-a") + 1] == "3"
        assert "?a?a?a?a" in cmd

    def test_hybrid_mode6(self, engine):
        cmd = engine._build_hashcat_cmd("1000", self._base_settings(
            attack_mode="6", mask="?d?d?d"
        ), Path("dummy.txt"))
        assert "-a" in cmd and cmd[cmd.index("-a") + 1] == "6"
        # Mode 6: wordlist first, then mask
        wl_idx = cmd.index("C:/wordlists/rockyou.txt")
        mask_idx = cmd.index("?d?d?d")
        assert wl_idx < mask_idx

    def test_hybrid_mode7(self, engine):
        cmd = engine._build_hashcat_cmd("1000", self._base_settings(
            attack_mode="7", mask="?d?d?d"
        ), Path("dummy.txt"))
        # Mode 7: mask first, then wordlist
        wl_idx = cmd.index("C:/wordlists/rockyou.txt")
        mask_idx = cmd.index("?d?d?d")
        assert mask_idx < wl_idx

    def test_multi_rule(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(
            rules=["best64.rule", "toggles.rule"]
        ), Path("dummy.txt"))
        r_indices = [i for i, x in enumerate(cmd) if x == "-r"]
        assert len(r_indices) == 2
        assert cmd[r_indices[0] + 1] == "best64.rule"
        assert cmd[r_indices[1] + 1] == "toggles.rule"

    def test_single_rule_backward_compat(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(rule="old.rule"), Path("dummy.txt"))
        assert "-r" in cmd
        assert "old.rule" in cmd

    def test_optimized_kernel(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(optimized_kernel=True), Path("dummy.txt"))
        assert "-O" in cmd

    def test_session(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(session_name="test_session"), Path("dummy.txt"))
        assert "--session" in cmd
        assert "test_session" in cmd

    def test_disable_potfile(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(disable_potfile=True), Path("dummy.txt"))
        assert "--potfile-disable" in cmd

    def test_status_timer(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(), Path("dummy.txt"))
        assert "--status" in cmd
        assert "--status-timer=2" in cmd

    def test_hash_file_path(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(), Path("C:/hashes/dump.txt"))
        assert "C:\\hashes\\dump.txt" in cmd or "C:/hashes/dump.txt" in cmd

    def test_custom_charset(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(
            custom_charset_1="?l?d"
        ), Path("dummy.txt"))
        assert "-1" in cmd
        assert "?l?d" in cmd

    def test_skip_and_limit(self, engine):
        cmd = engine._build_hashcat_cmd("0", self._base_settings(skip="100", limit="500"), Path("dummy.txt"))
        assert "-s" in cmd and "100" in cmd
        assert "--limit" in cmd and "500" in cmd

    def test_combination_mode_strips_rules(self, engine):
        """Combination attack (mode 1) does NOT support -r/--rules-file.
        Hashcat exits with code -1 (unsigned 4294967295) if rules are passed."""
        cmd = engine._build_hashcat_cmd("0", self._base_settings(
            attack_mode="1", rules=["best64.rule", "toggles.rule"]
        ), Path("dummy.txt"))
        assert "-a" in cmd and cmd[cmd.index("-a") + 1] == "1"
        assert "-r" not in cmd
        assert "best64.rule" not in cmd
        # Left wordlist should still be present
        assert "C:/wordlists/rockyou.txt" in cmd

    def test_combination_mode_two_wordlists(self, engine):
        """Combinator mode appends left wordlist then right wordlist."""
        cmd = engine._build_hashcat_cmd("0", self._base_settings(
            attack_mode="1", wordlist2="C:/wordlists/custom.txt"
        ), Path("dummy.txt"))
        assert "C:/wordlists/rockyou.txt" in cmd
        assert "C:/wordlists/custom.txt" in cmd
        left_idx = cmd.index("C:/wordlists/rockyou.txt")
        right_idx = cmd.index("C:/wordlists/custom.txt")
        assert left_idx < right_idx

    def test_combination_mode_ignores_mask(self, engine):
        """Combinator mode should not include a mask in the command."""
        cmd = engine._build_hashcat_cmd("0", self._base_settings(
            attack_mode="1", mask="?a?a?a?a"
        ), Path("dummy.txt"))
        assert "?a?a?a?a" not in cmd


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


class TestOutfile:
    """Cracked plains are read from a per-session hashcat outfile."""

    def test_cmd_has_outfile_format_hash_plain(self, engine, tmp_path, monkeypatch):
        import core.hc_engine as hc
        monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
        cmd = engine._build_hashcat_cmd("0", {"attack_mode": "0", "wordlist": "w.txt"}, Path("h.txt"))
        # No session name: the outfile uses the reserved unnamed id
        assert cmd[cmd.index("--outfile") + 1] == str(HashcatEngine.outfile_path(HashcatEngine.UNNAMED_ID))
        # 1,2 = hash:plain (format 3 is hex_plain in hashcat 8)
        assert cmd[cmd.index("--outfile-format") + 1] == "1,2"

    def test_outfile_reports_all_plains(self, tmp_path, monkeypatch):
        import core.hc_engine as hc
        monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
        HashcatEngine.outfile_path("shatter").write_text(
            "password\n$HEX[70613a7373]\npassword\n", encoding="utf-8")
        assert HashcatEngine.read_outfile("shatter") == ["password", "pa:ss"]


def test_cmd_potfile_path(engine, tmp_path, monkeypatch):
    import core.hc_engine as hc
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    pot = str(tmp_path / "test.potfile")
    cmd = engine._build_hashcat_cmd("0", {"attack_mode": "0", "potfile_path": pot}, Path("h.txt"))
    assert cmd[cmd.index("--potfile-path") + 1] == pot


def test_show_uses_potfile_path(engine, tmp_path):
    from unittest.mock import MagicMock
    engine.process.run_quiet = MagicMock(return_value=MagicMock(stdout=""))
    engine.check_potfile("abc", "0", {"potfile_path": str(tmp_path / "p.pot")})
    cmd = engine.process.run_quiet.call_args.args[0]
    assert cmd[cmd.index("--potfile-path") + 1] == str(tmp_path / "p.pot")
