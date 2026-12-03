"""tests/test_engine_restore.py — Unit tests for HashcatEngine restore & session tracking.

Verifies:
- run_restore builds the correct command and sets _last_session / _last_restore_file
- _run_hashcat updates tracking fields
- _hashcat_exit_message maps exit codes correctly
- disable_self_test flag appears in commands
- session dedup numbering (shatter → shatter1 → shatter2)
"""

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch, call

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from core.hc_engine import HashcatEngine, SESSIONS_DIR


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def engine(tmp_path) -> HashcatEngine:
    """HashcatEngine with mock paths; no real hashcat needed."""
    e = HashcatEngine(
        hashcat_exe=tmp_path / "hashcat.exe",
        hashcat_dir=tmp_path,
    )
    return e


def _base_settings(**kw):
    defaults = {
        "device": "1",
        "attack_mode": "0",
        "workload_profile": "2",
        "optimized_kernel": False,
        "session_name": "",
        "hwmon_temp_abort": "90",
        "disable_potfile": False,
        "disable_self_test": False,
        "skip": "",
        "limit": "",
        "wordlist": "C:/wordlists/rockyou.txt",
        "mask": "",
        "rules": [],
    }
    defaults.update(kw)
    return defaults


# ---------------------------------------------------------------------------
# _hashcat_exit_message
# ---------------------------------------------------------------------------

class TestHashcatExitMessage:

    def test_rc0_returns_none(self, engine):
        assert engine._hashcat_exit_message(0) is None

    def test_rc1_exhausted(self, engine):
        msg = engine._hashcat_exit_message(1)
        assert msg is not None
        assert "EXHAUSTED" in msg

    def test_rc2_aborted(self, engine):
        msg = engine._hashcat_exit_message(2)
        assert msg is not None
        assert "abort" in msg.lower() or "checkpoint" in msg.lower()

    def test_unknown_rc(self, engine):
        msg = engine._hashcat_exit_message(255)
        assert msg is not None
        assert "255" in msg


# ---------------------------------------------------------------------------
# _build_hashcat_cmd — new flags added during this session
# ---------------------------------------------------------------------------

class TestNewFlags:

    def test_disable_self_test(self, engine):
        cmd = engine._build_hashcat_cmd("0", _base_settings(disable_self_test=True), Path("dummy.txt"))
        assert "--self-test-disable" in cmd

    def test_disable_self_test_off_by_default(self, engine):
        cmd = engine._build_hashcat_cmd("0", _base_settings(disable_self_test=False), Path("dummy.txt"))
        assert "--self-test-disable" not in cmd

    def test_restore_file_path_in_cmd(self, engine):
        cmd = engine._build_hashcat_cmd("0", _base_settings(session_name="mycrack"), Path("dummy.txt"))
        assert "--restore-file-path" in cmd

    def test_session_arg_in_cmd(self, engine):
        cmd = engine._build_hashcat_cmd("0", _base_settings(session_name="mycrack"), Path("dummy.txt"))
        assert "--session" in cmd
        assert "mycrack" in cmd


# ---------------------------------------------------------------------------
# Session deduplication logic
# ---------------------------------------------------------------------------

class TestSessionDedup:
    """Verify that default 'shatter' sessions are numbered correctly."""

    def test_first_shatter_no_suffix(self, engine, tmp_path, monkeypatch):
        """If sessions dir is clean, first session is 'shatter.restore'."""
        monkeypatch.setattr("core.hc_engine.SESSIONS_DIR", tmp_path)
        cmd = engine._build_hashcat_cmd("0", _base_settings(session_name="shatter"), Path("dummy.txt"))
        restore_arg = cmd[cmd.index("--restore-file-path") + 1]
        assert restore_arg.endswith("shatter.restore")

    def test_custom_name_no_suffix(self, engine, tmp_path, monkeypatch):
        """Custom session names never get numbered suffixes."""
        monkeypatch.setattr("core.hc_engine.SESSIONS_DIR", tmp_path)
        cmd = engine._build_hashcat_cmd("0", _base_settings(session_name="mycrack"), Path("dummy.txt"))
        restore_arg = cmd[cmd.index("--restore-file-path") + 1]
        assert restore_arg.endswith("mycrack.restore")

    def test_existing_checkpoint_survives_new_run(self, engine, tmp_path, monkeypatch):
        """A saved default checkpoint is kept; the new run takes the next free name."""
        monkeypatch.setattr("core.hc_engine.SESSIONS_DIR", tmp_path)
        (tmp_path / "shatter.restore").write_text("saved")
        cmd = engine._build_hashcat_cmd("0", _base_settings(session_name="shatter"), Path("dummy.txt"))
        assert (tmp_path / "shatter.restore").read_text() == "saved"
        assert cmd[cmd.index("--session") + 1] == "shatter1"
        assert cmd[cmd.index("--restore-file-path") + 1] == str(tmp_path / "shatter1.restore")

    def test_custom_session_with_checkpoint_raises(self, engine, tmp_path, monkeypatch):
        """A custom name that already has a checkpoint is refused, not overwritten."""
        monkeypatch.setattr("core.hc_engine.SESSIONS_DIR", tmp_path)
        (tmp_path / "mycrack.restore").write_text("saved")
        with pytest.raises(ValueError, match="already has a saved checkpoint"):
            engine._build_hashcat_cmd("0", _base_settings(session_name="mycrack"), Path("dummy.txt"))
        assert (tmp_path / "mycrack.restore").read_text() == "saved"

    def test_last_session_tracked_after_build(self, engine, tmp_path, monkeypatch):
        """_last_session and _last_restore_file are set after _build_hashcat_cmd."""
        monkeypatch.setattr("core.hc_engine.SESSIONS_DIR", tmp_path)
        engine._build_hashcat_cmd("0", _base_settings(session_name="tracker"), Path("dummy.txt"))
        assert engine._last_session == "tracker"
        assert engine._last_restore_file is not None
        assert "tracker" in str(engine._last_restore_file)


# ---------------------------------------------------------------------------
# _run_hashcat — session tracking
# ---------------------------------------------------------------------------

class TestRunHashcat:

    def test_updates_last_session(self, engine):
        """_run_hashcat sets _last_session even without a real process."""
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 0

        engine.set_callbacks(lambda l: None, lambda: None)
        engine._run_hashcat(["fake_cmd"], session_name="s1", restore_file=Path("s1.restore"))

        assert engine._last_session == "s1"
        assert engine._last_restore_file == Path("s1.restore")

    def test_updates_last_restore_file(self, engine):
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 0
        rf = Path("custom.restore")

        engine.set_callbacks(lambda l: None, lambda: None)
        engine._run_hashcat(["fake_cmd"], session_name="custom", restore_file=rf)

        assert engine._last_restore_file == rf

    def test_returns_exit_code(self, engine):
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 1  # EXHAUSTED

        engine.set_callbacks(lambda l: None, lambda: None)
        rc = engine._run_hashcat(["fake_cmd"], session_name="s", restore_file=Path("s.restore"))
        assert rc == 1

    def test_create_new_process_group_flag_on_windows(self, engine):
        """On Windows, CREATE_NEW_PROCESS_GROUP must be passed."""
        import subprocess, sys as _sys
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 0

        with patch.object(_sys, "platform", "win32"):
            engine._run_hashcat(["fake_cmd"], lambda l: None)

        _, kwargs = engine.process.stream_process.call_args
        expected_flag = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        assert kwargs.get("creation_flags") == expected_flag


# ---------------------------------------------------------------------------
# run_restore — command construction
# ---------------------------------------------------------------------------

class TestRunRestoreCommand:

    @pytest.fixture(autouse=True)
    def _restore_file(self, monkeypatch):
        # These tests use made-up paths; pretend each is a valid restore file.
        monkeypatch.setattr(HashcatEngine, "read_restore_file", staticmethod(
            lambda p: {"words_cur": 0, "argv": ["hashcat.exe", "-a", "0", "-m", "0"]}))

    def _captured_cmd(self, engine, session_name="shatter1",
                       restore_file_path="C:/sessions/shatter1.restore"):
        """Run run_restore with mocked stream_process; return built command."""
        captured = {}

        def fake_stream(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            return 0

        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.side_effect = fake_stream

        output_lines = []
        engine.set_callbacks(output_lines.append, lambda: None)
        engine.run_restore(
            session_name,
            restore_file_path,
        )
        return captured.get("cmd", []), output_lines

    def test_restore_position_flag_present(self, engine):
        # hashcat 8: --restore only prints the resume command (Windows test 11)
        cmd, _ = self._captured_cmd(engine)
        assert "--restore-position" in cmd
        assert "--restore" not in cmd

    def test_restore_file_path_flag(self, engine):
        cmd, _ = self._captured_cmd(engine,
                                     restore_file_path="C:/sessions/shatter1.restore")
        assert "--restore-file-path" in cmd
        assert "C:/sessions/shatter1.restore" in cmd

    def test_session_flag(self, engine):
        cmd, _ = self._captured_cmd(engine, session_name="shatter1")
        assert "--session" in cmd
        assert "shatter1" in cmd

    def test_status_timer_present(self, engine):
        cmd, _ = self._captured_cmd(engine)
        assert "--status" in cmd
        assert "--status-timer=2" in cmd

    def test_tracking_set_after_run(self, engine):
        """_last_session and _last_restore_file should be set after run_restore."""
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 0

        engine.set_callbacks(lambda l: None, lambda: None)
        engine.run_restore(
            "mycrack",
            "C:/sessions/mycrack.restore",
        )
        assert engine._last_session == "mycrack"
        assert engine._last_restore_file == Path("C:/sessions/mycrack.restore")

    def test_exhausted_message_in_output(self, engine):
        """rc==1 should produce an EXHAUSTED line in on_output."""
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 1

        lines = []
        engine.set_callbacks(lines.append, lambda: None)
        engine.run_restore("s", "C:/s.restore")

        combined = "\n".join(lines)
        assert "EXHAUSTED" in combined

    def test_rc2_checkpoint_message(self, engine):
        """rc==2 should produce a checkpoint/abort message."""
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 2

        lines = []
        engine.set_callbacks(lines.append, lambda: None)
        engine.run_restore("s", "C:/s.restore")

        combined = "\n".join(lines).lower()
        assert "checkpoint" in combined or "abort" in combined

    def test_invalid_session_name_rejected(self, engine):
        """Sanitizer should reject dangerous session names."""
        from core.sanitizer import validate_cli_arg
        bad_names = ["../evil", "rm -rf /", "session;drop", "name\x00null"]
        for name in bad_names:
            valid, _ = validate_cli_arg("session_name", name)
            assert not valid, f"Expected '{name}' to be rejected"


# ---------------------------------------------------------------------------
# Restore: on_done called even on failure
# ---------------------------------------------------------------------------

class TestRunRestoreOnDone:

    def test_on_done_called_after_stream(self, engine):
        engine.process = MagicMock()
        engine.process.stop_requested = False
        engine.process.stream_process.return_value = 0
        done_called = []

        engine.set_callbacks(lambda l: None, lambda: done_called.append(True))
        engine.run_restore("s", "C:/s.restore")

        assert done_called == [True]

    def test_on_done_called_on_invalid_session(self, engine):
        """Even if session_name is invalid, on_done must be called."""
        done_called = []
        engine.set_callbacks(lambda l: None, lambda: done_called.append(True))
        engine.run_restore("bad name!!", "C:/s.restore")
        assert done_called == [True]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


class TestMoreExitCodes:

    def test_rc3_checkpoint_message(self, engine):
        assert engine._hashcat_exit_message(3) == "[*] Hashcat stopped at checkpoint.\n"

    def test_rc4_runtime_limit_message(self, engine):
        assert engine._hashcat_exit_message(4) == "[*] Hashcat reached its runtime limit.\n"

    def test_stop_flag_gives_stopped_message(self, engine):
        assert engine._hashcat_exit_message(-9, stopped=True) == "[*] Hashcat was stopped.\n"


class TestQuickBenchmark:
    """The speed test benchmarks a short fixed mode list, one -b run per mode."""

    def _capture(self, engine, stop_after=None):
        from unittest.mock import MagicMock
        cmds = []
        def fake_run(cmd, *a, **k):
            cmds.append(cmd)
            if stop_after is not None and len(cmds) == stop_after:
                engine.process.stop()
            return 0
        engine._run_hashcat = fake_run
        engine.set_callbacks(MagicMock(), MagicMock())
        engine.process.arm()
        engine.run_benchmark("1")
        return cmds

    def test_runs_quick_mode_set(self, engine):
        cmds = self._capture(engine)
        assert [c[c.index("-m") + 1] for c in cmds] == ["0", "100", "1000", "1400"]
        assert all("-b" in c and c[c.index("-d") + 1] == "1" for c in cmds)

    def test_stop_ends_benchmark_early(self, engine):
        assert len(self._capture(engine, stop_after=1)) == 1


class TestMeasureSpeed:
    """measure_speed benchmarks one hash mode and reads the machine-readable H/s."""

    def _run(self, engine, lines, rc=0, pure=False):
        from unittest.mock import MagicMock
        cmds = []

        def fake_run(cmd, *a, **k):
            cmds.append(cmd)
            for line in lines:
                engine._on_output(line + "\n")
            return rc
        engine._run_hashcat = fake_run
        out, done = MagicMock(), MagicMock()
        engine.set_callbacks(out, done)
        engine.process.arm()
        hps = engine.measure_speed("1000", "2", pure=pure)
        return cmds, hps, out, done

    def test_command_and_result(self, engine):
        cmds, hps, out, done = self._run(engine, ["# option: x", "2:1000:1:1:9.5:123456"])
        c = cmds[0]
        assert c[1:] == ["-b", "-m", "1000", "-d", "2", "--machine-readable"]
        assert hps == 123456.0 and engine.last_speed == 123456.0
        done.assert_not_called()   # the manager ends the probe

    def test_pure_uses_benchmark_pure(self, engine):
        cmds, hps, out, done = self._run(engine, ["1:0:1:1:9.5:7"], pure=True)
        assert cmds[0][1] == "-B" and hps == 7.0
        assert not any("2:1000" in str(a) for a in out.call_args_list)

    def test_failure_gives_none_and_shows_output(self, engine):
        cmds, hps, out, done = self._run(engine, ["clGetPlatformIDs(): error"], rc=255)
        assert hps is None and engine.last_speed is None
        assert any("clGetPlatformIDs" in str(a) for a in out.call_args_list)

    def test_invalid_mode_refused(self, engine):
        import pytest
        from unittest.mock import MagicMock
        engine.set_callbacks(MagicMock(), MagicMock())
        with pytest.raises(ValueError):
            engine.measure_speed("0; rm", "1")
