"""tests/test_api_crack.py — Unit tests for CrackMixin callbacks.

Tests the shared _make_output_callback / _make_done_callback helpers and the
public API methods (run_crack, run_restore, checkpoint_crack) using mocks —
no real hashcat process is spawned.
"""

import os
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch, PropertyMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from ui.api_crack import CrackMixin
from ui.envelope import _ok, _err


# ---------------------------------------------------------------------------
# Minimal concrete class that satisfies CrackMixin dependencies
# ---------------------------------------------------------------------------

class FakeCrackMixin(CrackMixin):
    """Thin wrapper that wires up the mixin without a real UI manager."""

    def __init__(self, crack_manager):
        self._crack_manager = crack_manager
        self.emitted: list[dict] = []

    def _emit_event(self, ev: dict) -> None:
        self.emitted.append(ev)


def _make_manager(*, is_running=False, session_name="shatter1", restore_path=None):
    """Build a mock CrackManager with sensible defaults."""
    mgr = MagicMock()
    mgr.is_running = is_running
    mgr.running_engine_name = "hashcat"
    # Explicit engine choices pass through, as in the real manager
    mgr.resolve_engine = lambda settings, m_value: settings.get("engine") or "hashcat"
    # _starting attribute (used by the debug string)
    mgr._starting = False
    # last_session_info returns (name, path)
    mgr.last_session_info = (session_name, restore_path)
    # Engines for debug string
    mgr.hc_engine = MagicMock()
    mgr.hc_engine.is_running = False
    mgr.jtr_engine = MagicMock()
    mgr.jtr_engine.is_running = False
    return mgr


# ---------------------------------------------------------------------------
# _make_done_callback
# ---------------------------------------------------------------------------

class TestMakeDoneCallback:

    def test_emits_stopped_always(self, tmp_path):
        """_done always emits Status: Stopped regardless of restore file."""
        mgr = _make_manager(restore_path=None)
        mixin = FakeCrackMixin(mgr)
        done = mixin._make_done_callback()
        done()

        types = [e["type"] for e in mixin.emitted]
        assert "status" in types
        stopped = next(e for e in mixin.emitted if e["type"] == "status")
        assert stopped["data"]["status"] == "Stopped"

    def test_no_session_saved_when_no_restore_file(self):
        """If restore_path is None, no 'Session saved' event is emitted."""
        mgr = _make_manager(restore_path=None)
        mixin = FakeCrackMixin(mgr)
        done = mixin._make_done_callback()
        done()

        assert not any(e["type"] == "success" for e in mixin.emitted)

    def test_no_session_saved_when_file_missing(self, tmp_path):
        """If restore_path points to a non-existent file, no success event."""
        missing = tmp_path / "ghost.restore"
        mgr = _make_manager(restore_path=str(missing))
        mixin = FakeCrackMixin(mgr)
        done = mixin._make_done_callback()
        done()

        assert not any(e["type"] == "success" for e in mixin.emitted)

    def test_session_saved_when_file_exists(self, tmp_path):
        """If restore_path exists on disk, a success 'Session saved' event fires."""
        restore = tmp_path / "shatter1.restore"
        restore.write_text("dummy")  # simulate hashcat writing the file
        mgr = _make_manager(session_name="shatter1", restore_path=str(restore))
        mixin = FakeCrackMixin(mgr)
        done = mixin._make_done_callback()
        done()

        success_events = [e for e in mixin.emitted if e["type"] == "success"]
        assert len(success_events) == 1
        assert "shatter1" in success_events[0]["data"]["message"]
        assert str(restore) in success_events[0]["data"]["message"]

    def test_session_saved_before_stopped(self, tmp_path):
        """'Session saved' must be emitted BEFORE 'Status: Stopped'."""
        restore = tmp_path / "shatter2.restore"
        restore.write_text("dummy")
        mgr = _make_manager(session_name="shatter2", restore_path=str(restore))
        mixin = FakeCrackMixin(mgr)
        done = mixin._make_done_callback()
        done()

        types = [e["type"] for e in mixin.emitted]
        assert types.index("success") < types.index("status")


# ---------------------------------------------------------------------------
# _make_output_callback
# ---------------------------------------------------------------------------

class TestMakeOutputCallback:

    def test_hashcat_line_parsed(self):
        """HC output lines are passed through hc_event_parser."""
        mgr = _make_manager()
        mgr.running_engine_name = "hashcat"
        mixin = FakeCrackMixin(mgr)
        out = mixin._make_output_callback("hashcat")

        # A status line that hc_event_parser recognises
        out("Status..........: Running\n")
        status_events = [e for e in mixin.emitted if e.get("type") == "status"]
        assert any(e["data"]["status"] == "Running" for e in status_events)

    def test_none_event_not_emitted(self):
        """Lines the parser returns None for should not produce events."""
        mgr = _make_manager()
        mixin = FakeCrackMixin(mgr)
        out = mixin._make_output_callback("hashcat")

        before = len(mixin.emitted)
        out("   \n")          # blank line → parser returns None
        out("* Device #1\n")  # noise line → parser returns None
        assert len(mixin.emitted) == before


# ---------------------------------------------------------------------------
# run_restore — public API
# ---------------------------------------------------------------------------

class TestRunRestore:

    def test_returns_error_when_running(self):
        mgr = _make_manager(is_running=True)
        mixin = FakeCrackMixin(mgr)
        result = mixin.run_restore("C:/some/file.restore")
        assert result["success"] is False

    def test_returns_error_when_file_missing(self):
        mgr = _make_manager()
        mixin = FakeCrackMixin(mgr)
        result = mixin.run_restore("C:/nonexistent/ghost.restore")
        assert result["success"] is False

    def test_emits_separator_and_session_start(self, tmp_path):
        """run_restore emits separator + session_start before starting thread."""
        restore = tmp_path / "shatter1.restore"
        restore.write_text("dummy")
        mgr = _make_manager()

        # Make run_restore block synchronously by making the thread target return immediately
        mgr.run_restore = MagicMock()

        mixin = FakeCrackMixin(mgr)
        result = mixin.run_restore(str(restore))

        # Wait briefly for daemon thread
        import time; time.sleep(0.05)

        assert result["success"] is True
        types = [e["type"] for e in mixin.emitted]
        assert "separator" in types
        assert "session_start" in types

    def test_session_name_derived_from_file_stem(self, tmp_path):
        """Session name is the file stem of the restore path."""
        restore = tmp_path / "my_session.restore"
        restore.write_text("dummy")
        mgr = _make_manager()
        mgr.run_restore = MagicMock()
        mixin = FakeCrackMixin(mgr)
        mixin.run_restore(str(restore))

        import time; time.sleep(0.05)

        # run_restore on the manager should be called with the derived session name
        if mgr.run_restore.called:
            args = mgr.run_restore.call_args[0]
            assert args[0] == "my_session"


# ---------------------------------------------------------------------------
# run_crack — public API
# ---------------------------------------------------------------------------

class TestRunCrack:

    def _settings(self, **kw):
        base = {"engine": "hashcat", "wordlist": "C:/rockyou.txt",
                "attack_mode": "0", "device": "1"}
        base.update(kw)
        return base

    def test_returns_error_when_running(self):
        mgr = _make_manager(is_running=True)
        mixin = FakeCrackMixin(mgr)
        result = mixin.run_crack("hash", "0", self._settings())
        assert result["success"] is False

    def test_emits_separator_and_session_start(self):
        mgr = _make_manager()
        mgr.run_crack = MagicMock()
        mixin = FakeCrackMixin(mgr)
        mixin.run_crack("hash", "0", self._settings(engine="hashcat"))

        import time; time.sleep(0.05)

        types = [e["type"] for e in mixin.emitted]
        assert "separator" in types
        assert "session_start" in types
        assert any(
            e.get("data", {}).get("version", "") == "Hashcat"
            for e in mixin.emitted if e["type"] == "session_start"
        )

    def test_engine_label_in_session_start(self):
        """session_start version reflects the chosen engine."""
        mgr = _make_manager()
        mgr.run_crack = MagicMock()
        mixin = FakeCrackMixin(mgr)
        mixin.run_crack("hash", "0", self._settings(engine="jtr"))

        import time; time.sleep(0.05)

        se = next((e for e in mixin.emitted if e["type"] == "session_start"), None)
        assert se is not None
        assert se["data"]["version"] == "John the Ripper"


# ---------------------------------------------------------------------------
# checkpoint_crack
# ---------------------------------------------------------------------------

class TestCheckpointCrack:

    def test_checkpoint_called_on_manager(self):
        restore = Path("C:/sessions/shatter1.restore")
        mgr = _make_manager(session_name="shatter1", restore_path=str(restore))
        mixin = FakeCrackMixin(mgr)
        mixin.checkpoint_crack()
        mgr.checkpoint.assert_called_once()

    def test_emits_info_with_path_when_restore_path_known(self):
        restore = Path("C:/sessions/shatter1.restore")
        mgr = _make_manager(session_name="shatter1", restore_path=str(restore))
        mixin = FakeCrackMixin(mgr)
        mixin.checkpoint_crack()

        info_events = [e for e in mixin.emitted if e["type"] == "info"]
        assert len(info_events) == 1
        assert str(restore) in info_events[0]["data"]["message"]

    def test_emits_generic_info_when_no_restore_path(self):
        mgr = _make_manager(restore_path=None)
        mixin = FakeCrackMixin(mgr)
        mixin.checkpoint_crack()

        info_events = [e for e in mixin.emitted if e["type"] == "info"]
        assert len(info_events) == 1
        assert "Checkpoint" in info_events[0]["data"]["message"]

    def test_returns_ok(self):
        mgr = _make_manager(restore_path=None)
        mixin = FakeCrackMixin(mgr)
        result = mixin.checkpoint_crack()
        assert result["success"] is True

    def test_run_without_session_name_is_not_ended(self):
        # hashcat runs with --restore-disable then: Save & exit would end the
        # run and keep nothing (Windows test 2, finding 61).
        mgr = _make_manager(restore_path=None)
        mgr.checkpoint_age.return_value = "off"
        mgr.active_process_alive = True
        mixin = FakeCrackMixin(mgr)
        result = mixin.checkpoint_crack()
        mgr.checkpoint.assert_not_called()
        assert result["data"]["requested"] is False
        warnings = [e["data"]["message"] for e in mixin.emitted if e["type"] == "warning"]
        assert warnings and "session name" in warnings[0]
        assert "session name" in result["data"]["reason"]   # the page shows it as a toast


# ---------------------------------------------------------------------------
# _engine_running_error helper
# ---------------------------------------------------------------------------

class TestEngineRunningError:

    def test_returns_err_dict(self):
        mgr = _make_manager(is_running=True)
        mixin = FakeCrackMixin(mgr)
        result = mixin._engine_running_error()
        assert result["success"] is False
        assert "running" in result.get("error", "").lower()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


# ---------------------------------------------------------------------------
# Worker exceptions must not leave the manager stuck in "starting"
# ---------------------------------------------------------------------------

class TestWorkerExceptions:

    def _failing_api(self):
        from core.crack_manager import CrackManager
        mgr = CrackManager()
        mgr.run_crack = MagicMock(side_effect=FileNotFoundError("Hashcat not configured"))
        return FakeCrackMixin(mgr), mgr

    def _join_workers(self):
        for t in threading.enumerate():
            if t is not threading.current_thread() and t.daemon:
                t.join(timeout=5)

    def test_exception_emits_error_and_stopped(self):
        api, _ = self._failing_api()
        api.run_crack("5f4dcc3b5aa765d61d8327deb882cf99", "0", {})
        self._join_workers()
        errors = [e for e in api.emitted if e["type"] == "error"]
        assert any("Hashcat not configured" in e["data"]["message"] for e in errors)
        assert {"type": "status", "data": {"status": "Stopped", "outcome": "failed"}} in api.emitted

    def test_start_after_engine_exception_is_allowed(self):
        api, mgr = self._failing_api()
        api.run_crack("5f4dcc3b5aa765d61d8327deb882cf99", "0", {})
        self._join_workers()
        assert mgr.is_running is False
        assert api.run_crack("5f4dcc3b5aa765d61d8327deb882cf99", "0", {})["success"] is True
        self._join_workers()


class TestParserSelection:

    def test_jtr_run_after_hashcat_uses_jtr_parser(self):
        from core.crack_manager import CrackManager
        mgr = CrackManager()            # active engine defaults to hashcat
        mgr.run_crack = MagicMock()
        api = FakeCrackMixin(mgr)
        api.run_crack("hash", "0", {"engine": "jtr"})
        for t in threading.enumerate():
            if t is not threading.current_thread() and t.daemon:
                t.join(timeout=5)
        on_output = mgr.run_crack.call_args.args[3]
        on_output("password123      (admin)\n")
        cracked = [e for e in api.emitted if e["type"] == "hash_cracked"]
        assert cracked and cracked[0]["data"]["password"] == "password123"
