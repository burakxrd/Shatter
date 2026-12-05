"""tests/test_integration_api.py — Integration tests for the full Shatter stack.

Requires a real Hashcat installation.  Skipped automatically if hashcat is not
found via tool_paths.find_hashcat().

Tests the full pipeline:
  API → CrackManager → HashcatEngine → OS subprocess → stdout parser → JS events
"""

import json
import time
import threading
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from core.tool_paths import find_hashcat
from ui.api import Api


# Skip the entire module if Hashcat is not available
pytestmark = pytest.mark.skipif(
    find_hashcat() is None,
    reason="Integration tests require real Hashcat to be installed and available.",
)


# ---------------------------------------------------------------------------
#  Shared helpers
# ---------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _isolate_user_files(tmp_path, monkeypatch):
    """Keep sessions, outfiles and potfiles of these runs away from the user's.

    Engines write restore files and per-session temp files; potfile helpers
    point at the real hashcat/john potfiles. Redirect all of them to tmp_path.
    """
    import core.hc_engine as hc
    import core.jtr_engine as jtr
    import core.tool_paths as tp
    monkeypatch.setattr(hc, "SESSIONS_DIR", tmp_path)
    monkeypatch.setattr(hc, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(jtr, "TEMP_DIR", tmp_path)
    monkeypatch.setattr(tp, "active_hashcat_potfile", lambda: tmp_path / "hashcat.potfile")
    monkeypatch.setattr(tp, "active_jtr_potfile", lambda: tmp_path / "john.pot")


def _make_api_with_capture():
    """Create an Api instance with a mocked pywebview window that captures
    all events pushed via evaluate_js.

    Returns (api, mock_window, captured_events_list).
    """
    import core.tool_paths as tool_paths

    # Reset conftest's mock paths to prevent FileNotFoundError during Api.__init__
    _saved_hc_dir = tool_paths.hashcat_dir
    _saved_hc_exe = tool_paths.hashcat_exe
    _saved_jtr = tool_paths.jtr_dir

    hc_exe = find_hashcat()
    if hc_exe:
        tool_paths.hashcat_exe = hc_exe
        tool_paths.hashcat_dir = hc_exe.parent
    else:
        tool_paths.hashcat_exe = None
        tool_paths.hashcat_dir = None
    tool_paths.jtr_dir = None

    api = Api()

    mock_window = MagicMock()
    api._set_window(mock_window)

    captured_events: list[dict] = []

    def capture_js(js_code: str):
        # JS looks like:
        #   if (window.onHashcatEvent) { [...].forEach(e => window.onHashcatEvent(e)); }
        if "window.onHashcatEvent) {" in js_code:
            start = js_code.find("[{")
            end = js_code.find("}].forEach")
            if start != -1 and end != -1:
                json_str = js_code[start : end + 2]
                try:
                    captured_events.extend(json.loads(json_str))
                except json.JSONDecodeError:
                    pass

    mock_window.evaluate_js.side_effect = capture_js
    return api, mock_window, captured_events


def _wait_until_stopped(api, *, timeout: float = 30.0, poll: float = 0.1):
    """Block until the crack manager reports not running, or timeout."""
    deadline = time.monotonic() + timeout
    while api._crack_manager.is_running:
        if time.monotonic() > deadline:
            pytest.fail(
                f"Engine did not stop within {timeout}s.  "
                f"hc={api._crack_manager.hc_engine.is_running} "
                f"jtr={api._crack_manager.jtr_engine.is_running} "
                f"starting={api._crack_manager._starting}"
            )
        time.sleep(poll)
    # Give the event flusher one more flush cycle
    time.sleep(0.3)


def _event_types(events: list[dict]) -> list[str]:
    return [e.get("type") for e in events]


# ---------------------------------------------------------------------------
#  End-to-end MD5 crack
# ---------------------------------------------------------------------------

class TestEndToEndCrack:

    @pytest.fixture
    def dummy_wordlist(self, tmp_path):
        wl = tmp_path / "test_wordlist.txt"
        wl.write_text("wrong1\nwrong2\npassword\nwrong3\n")
        return wl

    def test_md5_crack_full_flow(self, dummy_wordlist):
        """Full crack: API -> engine -> parse -> events -> password found."""
        api, _, events = _make_api_with_capture()

        test_hash = "5f4dcc3b5aa765d61d8327deb882cf99"  # MD5("password")

        settings = {
            "hash": test_hash,
            "m_value": "0",
            "attack_mode": "0",
            "wordlist": str(dummy_wordlist),
            "device": "1",
            "disable_potfile": True,      # avoid potfile interference
            "disable_self_test": True,    # speed up
        }


        response = api.start_crack(settings)
        assert response["success"] is True

        _wait_until_stopped(api)

        types = _event_types(events)

        # Must have separator -> session_start -> status(Stopped)
        assert "separator" in types, f"Missing separator event.  Got: {types}"
        assert "session_start" in types, f"Missing session_start event.  Got: {types}"
        assert "status" in types, f"Missing status event.  Got: {types}"

        # The final status should be "Stopped"
        status_events = [e for e in events if e["type"] == "status"]
        final_status = status_events[-1]["data"]["status"]
        assert final_status == "Stopped", f"Expected final status 'Stopped', got '{final_status}'"

    def test_md5_crack_emits_result_row(self, dummy_wordlist):
        """Verify the cracked password surfaces in the event stream."""
        api, _, events = _make_api_with_capture()

        test_hash = "5f4dcc3b5aa765d61d8327deb882cf99"

        settings = {
            "hash": test_hash,
            "m_value": "0",
            "attack_mode": "0",
            "wordlist": str(dummy_wordlist),
            "device": "1",
            "disable_potfile": True,
            "disable_self_test": True,
        }

        api.start_crack(settings)
        _wait_until_stopped(api)

        rows = [r for e in events if e["type"] == "result_rows" for r in e["data"]["rows"]]
        assert [r["password"] for r in rows] == ["password"], (
            f"Password not found in result rows.  Event types: {_event_types(events)}"
        )

    def test_event_ordering(self, dummy_wordlist):
        """separator must come before session_start, which must come before Stopped."""
        api, _, events = _make_api_with_capture()

        settings = {
            "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
            "m_value": "0",
            "attack_mode": "0",
            "wordlist": str(dummy_wordlist),
            "device": "1",
            "disable_potfile": True,
            "disable_self_test": True,
        }

        api.start_crack(settings)
        _wait_until_stopped(api)

        types = _event_types(events)
        sep_idx = types.index("separator")
        ss_idx = types.index("session_start")
        stopped_idx = next(
            i for i, e in enumerate(events)
            if e.get("type") == "status" and e.get("data", {}).get("status") == "Stopped"
        )
        assert sep_idx < ss_idx < stopped_idx, (
            f"Event ordering violated: separator={sep_idx}, "
            f"session_start={ss_idx}, stopped={stopped_idx}"
        )


# ---------------------------------------------------------------------------
#  Stop / Cancel crack
# ---------------------------------------------------------------------------

class TestStopCrack:

    @pytest.fixture
    def large_wordlist(self, tmp_path):
        """A wordlist big enough to keep hashcat busy so we can stop it."""
        wl = tmp_path / "big_wordlist.txt"
        # Lots of wrong passwords - should keep it busy for several seconds
        lines = [f"wrongpassword{i:06d}" for i in range(100_000)]
        wl.write_text("\n".join(lines))
        return wl

    def test_stop_kills_running_crack(self, large_wordlist):
        """Calling stop_crack() while a crack is running should terminate it."""
        api, _, events = _make_api_with_capture()

        settings = {
            "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
            "m_value": "0",
            # Brute force over a 9-char keyspace: runs far longer than the test,
            # even on a fast GPU (a 100k wordlist finishes in under a second).
            "attack_mode": "3",
            "mask": "?a?a?a?a?a?a?a?a?a",
            "device": "1",
            "disable_potfile": True,
            "disable_self_test": True,
        }

        api.start_crack(settings)

        # Give hashcat a moment to start
        time.sleep(1.0)

        # It should be running
        assert api._crack_manager.is_running or api._crack_manager._starting

        # Stop it
        result = api.stop_crack()
        assert result["success"] is True

        _wait_until_stopped(api, timeout=15)

        # Engine should no longer be running
        assert not api._crack_manager.is_running


# ---------------------------------------------------------------------------
#  Benchmark (Speed Test)
# ---------------------------------------------------------------------------

class TestBenchmark:

    def test_benchmark_emits_clean_results(self):
        """Benchmark should emit benchmark_result events, not raw info spam."""
        api, _, events = _make_api_with_capture()

        response = api.run_benchmark("1")
        assert response["success"] is True

        _wait_until_stopped(api, timeout=120)  # benchmark can take a while

        types = _event_types(events)

        # Should have at least one benchmark_result
        bench_results = [e for e in events if e["type"] == "benchmark_result"]
        assert len(bench_results) > 0, (
            f"No benchmark_result events found.  Got: {types}"
        )

        # Each benchmark_result must have mode, name, speed
        for br in bench_results:
            d = br["data"]
            assert "mode" in d, f"benchmark_result missing 'mode': {d}"
            assert "name" in d, f"benchmark_result missing 'name': {d}"
            assert "speed" in d, f"benchmark_result missing 'speed': {d}"
            # Speed should be a non-empty string
            assert len(d["speed"]) > 0, f"Empty speed value: {d}"

        # Should NOT have a flood of info events (the old behaviour).
        # Allow a few info events (e.g. "Speed Test - Device #1") but not
        # hundreds of raw hashcat lines.
        info_events = [e for e in events if e["type"] == "info"]
        assert len(info_events) < 10, (
            f"Too many info events ({len(info_events)}) - "
            f"benchmark output is not being filtered properly."
        )

        # Must end with success "Benchmark complete."
        success_events = [e for e in events if e["type"] == "success"]
        assert any(
            "benchmark complete" in e["data"].get("message", "").lower()
            for e in success_events
        ), f"Missing 'Benchmark complete' success event.  Got: {[e['data'] for e in success_events]}"

        # Must end with Stopped status
        status_events = [e for e in events if e["type"] == "status"]
        assert any(
            e["data"]["status"] == "Stopped" for e in status_events
        ), "Missing 'Stopped' status event after benchmark."

    def test_benchmark_result_contains_known_modes(self):
        """The benchmark should include well-known hash modes like MD5 and SHA1."""
        api, _, events = _make_api_with_capture()

        api.run_benchmark("1")
        _wait_until_stopped(api, timeout=120)

        bench_results = [e for e in events if e["type"] == "benchmark_result"]
        mode_names = [br["data"]["name"] for br in bench_results]

        # At minimum hashcat should benchmark MD5 (mode 0)
        assert any("MD5" in name for name in mode_names), (
            f"MD5 not found in benchmark results.  Modes: {mode_names}"
        )

    def test_benchmark_can_be_stopped(self):
        """A running benchmark should be stoppable via stop_crack()."""
        api, _, events = _make_api_with_capture()

        api.run_benchmark("1")

        # Give it a moment to start
        time.sleep(2.0)

        # It should be running
        assert api._crack_manager.is_running

        # Stop it
        result = api.stop_crack()
        assert result["success"] is True

        _wait_until_stopped(api, timeout=15)

        assert not api._crack_manager.is_running

    def test_benchmark_blocks_concurrent_crack(self):
        """While benchmark is running, start_crack should return an error."""
        api, _, events = _make_api_with_capture()

        api.run_benchmark("1")
        time.sleep(1.0)

        # Try to start a crack while benchmark is running
        settings = {
            "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
            "m_value": "0",
            "attack_mode": "0",
            "wordlist": "C:/nonexistent.txt",
            "device": "1",
        }
        response = api.start_crack(settings)
        assert response["success"] is False, (
            "start_crack should fail when benchmark is running"
        )

        # Clean up: stop the benchmark
        api.stop_crack()
        _wait_until_stopped(api, timeout=15)


# ---------------------------------------------------------------------------
#  App close cleanup
# ---------------------------------------------------------------------------

class TestAppCloseCleanup:

    @pytest.fixture
    def large_wordlist(self, tmp_path):
        wl = tmp_path / "big_wordlist.txt"
        lines = [f"wrongpassword{i:06d}" for i in range(100_000)]
        wl.write_text("\n".join(lines))
        return wl

    def test_close_kills_running_process(self, large_wordlist):
        """Closing the window (api._on_closing) kills any running hashcat process."""
        api, mock_window, events = _make_api_with_capture()

        settings = {
            "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
            "m_value": "0",
            # Brute force over a 9-char keyspace: runs far longer than the test,
            # even on a fast GPU (a 100k wordlist finishes in under a second).
            "attack_mode": "3",
            "mask": "?a?a?a?a?a?a?a?a?a",
            "device": "1",
            "disable_potfile": True,
            "disable_self_test": True,
        }

        api.start_crack(settings)
        time.sleep(1.0)

        # Should be running
        assert api._crack_manager.is_running or api._crack_manager._starting

        # Simulate closing the app
        api._on_closing()

        # Give it a moment to die
        time.sleep(1.0)

        # Process should be dead
        proc = api._crack_manager.hc_engine.process._active_proc
        if proc is not None:
            assert proc.poll() is not None, "Process is still running after close()"


# ---------------------------------------------------------------------------
#  Engine running guard
# ---------------------------------------------------------------------------

class TestEngineGuard:

    @pytest.fixture
    def large_wordlist(self, tmp_path):
        wl = tmp_path / "big_wordlist.txt"
        lines = [f"wrongpassword{i:06d}" for i in range(100_000)]
        wl.write_text("\n".join(lines))
        return wl

    def test_double_crack_blocked(self, large_wordlist):
        """Starting a second crack while one is running should return error."""
        api, _, events = _make_api_with_capture()

        settings = {
            "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
            "m_value": "0",
            # Brute force over a 9-char keyspace: runs far longer than the test,
            # even on a fast GPU (a 100k wordlist finishes in under a second).
            "attack_mode": "3",
            "mask": "?a?a?a?a?a?a?a?a?a",
            "device": "1",
            "disable_potfile": True,
        }

        first = api.start_crack(settings)
        assert first["success"] is True
        time.sleep(0.5)

        second = api.start_crack(settings)
        assert second["success"] is False, "Second concurrent crack should be rejected"

        # Clean up
        api.stop_crack()
        _wait_until_stopped(api, timeout=15)


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])


# ---------------------------------------------------------------------------
#  Results table for hash lists (real hashcat / john)
# ---------------------------------------------------------------------------

NT_PASSWORD = "8846f7eaee8fb117ad06bdd830b7586c"   # NTLM("password")
NT_EMPTY = "31d6cfe0d16ae931b73c59d7e0c089c0"      # NTLM("")
PWDUMP = (f"admin:500:aad3b435b51404eeaad3b435b51404ee:{NT_PASSWORD}:::\n"
          f"bob:1001:aad3b435b51404eeaad3b435b51404ee:{NT_PASSWORD}:::\n"
          f"eve:1002:aad3b435b51404eeaad3b435b51404ee:{NT_EMPTY}:::\n")


def _rows(events):
    return [r for e in events if e["type"] == "result_rows" for r in e["data"]["rows"]]


def _last_count(events):
    ev = [e for e in events if e["type"] == "result_rows"]
    return (ev[-1]["data"]["cracked"], ev[-1]["data"]["total"]) if ev else None


class TestResultsTable:

    @pytest.fixture
    def wordlist(self, tmp_path):
        wl = tmp_path / "wl.txt"
        wl.write_text("wrong\npassword\n\n")   # the empty line cracks the empty password
        return wl

    @pytest.fixture
    def dump(self, tmp_path):
        f = tmp_path / "dump file.txt"
        f.write_text(PWDUMP)
        return f

    def _settings(self, wordlist, tmp_path, **kw):
        s = {
            "hash": "", "m_value": "1000", "attack_mode": "0",
            "wordlist": str(wordlist), "device": "1", "disable_self_test": True,
            "potfile_path": str(tmp_path / "test.potfile"),
        }
        s.update(kw)
        return s

    def test_pwdump_list_rows_with_accounts(self, wordlist, dump, tmp_path):
        api, _, events = _make_api_with_capture()
        api.start_crack(self._settings(wordlist, tmp_path, hash_file_path=str(dump)))
        _wait_until_stopped(api)
        got = sorted((r["account"], r["password"], r["source"]) for r in _rows(events))
        assert got == [("admin", "password", "run"), ("bob", "password", "run"),
                       ("eve", "", "run")], _event_types(events)
        assert _last_count(events) == (3, 3)
        assert all(e["data"]["accounts"] for e in events if e["type"] == "result_rows")

    def test_user_hash_list_md5(self, wordlist, tmp_path):
        api, _, events = _make_api_with_capture()
        api.start_crack(self._settings(wordlist, tmp_path, m_value="0",
                        hash="alice:5f4dcc3b5aa765d61d8327deb882cf99"))
        _wait_until_stopped(api)
        assert [(r["account"], r["password"]) for r in _rows(events)] == [("alice", "password")]

    def test_second_run_reports_potfile_rows(self, wordlist, dump, tmp_path):
        settings = self._settings(wordlist, tmp_path, hash_file_path=str(dump))
        api, _, events = _make_api_with_capture()
        api.start_crack(settings)
        _wait_until_stopped(api)
        api2, _, events2 = _make_api_with_capture()
        api2.start_crack(settings)
        _wait_until_stopped(api2)
        got = sorted((r["account"], r["source"]) for r in _rows(events2))
        assert got == [("admin", "potfile"), ("bob", "potfile"), ("eve", "potfile")]
        messages = [e.get("data", {}).get("message", "") for e in events2]
        assert any("All 3 already cracked" in m for m in messages), _event_types(events2)
        assert api2._crack_manager.hc_engine.last_outfile is None  # hashcat never ran

    def test_disabled_potfile_cracks_again(self, wordlist, dump, tmp_path):
        settings = self._settings(wordlist, tmp_path, hash_file_path=str(dump))
        api, _, _ = _make_api_with_capture()
        api.start_crack(settings)
        _wait_until_stopped(api)
        api2, _, events2 = _make_api_with_capture()
        api2.start_crack({**settings, "disable_potfile": True})
        _wait_until_stopped(api2)
        assert sorted(r["source"] for r in _rows(events2)) == ["run", "run", "run"]

    def test_pasted_list_reports_each_hash(self, wordlist, tmp_path):
        api, _, events = _make_api_with_capture()
        api.start_crack(self._settings(wordlist, tmp_path, m_value="0",
                        hash="5f4dcc3b5aa765d61d8327deb882cf99\n098f6bcd4621d373cade4e832627b4f6"))
        _wait_until_stopped(api)
        assert [r["hash"] for r in _rows(events)] == ["5f4dcc3b5aa765d61d8327deb882cf99"]
        assert _last_count(events) == (1, 2)


@pytest.mark.skipif(__import__("shutil").which("john") is None, reason="john not installed")
def test_john_plain_list_rows_have_hashes(tmp_path, monkeypatch):
    # A distro john keeps john.log and session files in ~/.john: use a temp HOME.
    monkeypatch.setenv("HOME", str(tmp_path))
    api, _, events = _make_api_with_capture()
    john = Path(__import__("shutil").which("john"))
    api._crack_manager.jtr_engine.jtr_dir = None
    api._crack_manager.jtr_engine.jtr_exe = john
    wl = tmp_path / "wl.txt"
    wl.write_text("password\ntest\n")
    api.start_crack({
        "hash": "5f4dcc3b5aa765d61d8327deb882cf99\n098f6bcd4621d373cade4e832627b4f6",
        "m_value": "", "engine": "jtr", "jtr_format": "raw-md5", "attack_mode": "0",
        "wordlist": str(wl), "disable_potfile": True,
    })
    _wait_until_stopped(api, timeout=60)
    got = sorted((r["hash"], r["password"]) for r in _rows(events))
    assert got == [("098f6bcd4621d373cade4e832627b4f6", "test"),
                   ("5f4dcc3b5aa765d61d8327deb882cf99", "password")], _event_types(events)


@pytest.mark.skipif(__import__("shutil").which("john") is None, reason="john not installed")
def test_john_password_with_colon_and_space(tmp_path, monkeypatch):
    import hashlib
    monkeypatch.setenv("HOME", str(tmp_path))
    api, _, events = _make_api_with_capture()
    api._crack_manager.jtr_engine.jtr_dir = None
    api._crack_manager.jtr_engine.jtr_exe = Path(__import__("shutil").which("john"))
    wl = tmp_path / "wl.txt"
    wl.write_text("pa:ss\n lead\n")
    md5 = lambda p: hashlib.md5(p.encode()).hexdigest()
    api.start_crack({
        "hash": f"bob:{md5('pa:ss')}\neve:{md5(' lead')}",
        "m_value": "", "engine": "jtr", "jtr_format": "raw-md5", "attack_mode": "0",
        "wordlist": str(wl), "disable_potfile": True,
    })
    _wait_until_stopped(api, timeout=60)
    final = {}
    for r in _rows(events):
        final[r["key"]] = (r["account"], r["password"])
    assert sorted(final.values()) == [("bob", "pa:ss"), ("eve", " lead")], _rows(events)


# ---------------------------------------------------------------------------
#  Attack queue (real hashcat)
# ---------------------------------------------------------------------------

class TestAttackQueue:
    MD5_PW = "5f4dcc3b5aa765d61d8327deb882cf99"     # password
    MD5_PIN = "81dc9bdb52d04dc20036dbd8313ed055"    # 1234

    @pytest.fixture
    def sessions(self, tmp_path, monkeypatch):
        import core.hc_engine as hc
        d = tmp_path / "sessions"
        d.mkdir()
        monkeypatch.setattr(hc, "SESSIONS_DIR", d)
        return d

    def _run(self, tmp_path, steps, **kw):
        api, _, events = _make_api_with_capture()
        settings = {"hash": f"{self.MD5_PW}\n{self.MD5_PIN}", "m_value": "0", "device": "1",
                    "disable_self_test": True, "session_name": "qtest",
                    "potfile_path": str(tmp_path / "test.potfile")}
        settings.update(kw)
        assert api.start_queue(settings, steps)["success"]
        _wait_until_stopped(api, timeout=120)
        return events

    def _steps(self, tmp_path):
        wl = tmp_path / "wl.txt"
        wl.write_text("wrong\npassword\n")
        return [{"attack_mode": "0", "wordlist": str(wl)},
                {"attack_mode": "3", "mask": "?d?d?d?d"}]

    def test_queue_two_steps_real(self, tmp_path, sessions):
        events = self._run(tmp_path, self._steps(tmp_path))
        rows = sorted((r["hash"], r["password"], r["step"]) for r in _rows(events))
        assert rows == [(self.MD5_PW, "password", 1), (self.MD5_PIN, "1234", 2)], _event_types(events)
        assert _last_count(events) == (2, 2)
        states = [(e["data"]["index"], e["data"]["state"]) for e in events if e["type"] == "queue_step"]
        assert (0, "done") in states and (1, "done") in states
        assert not list(sessions.glob("qtest*"))

    def test_queue_potfile_off_real(self, tmp_path, sessions):
        user_pot = tmp_path / "test.potfile"
        user_pot.write_text("")
        events = self._run(tmp_path, self._steps(tmp_path), disable_potfile=True)
        assert len(_rows(events)) == 2
        assert user_pot.read_text() == ""
        assert not list(sessions.glob("qtest*"))

    def test_queue_missing_wordlist_real(self, tmp_path, sessions):
        steps = self._steps(tmp_path)
        Path(steps[0]["wordlist"]).unlink()
        events = self._run(tmp_path, steps)
        states = [(e["data"]["index"], e["data"]["state"]) for e in events if e["type"] == "queue_step"]
        assert (0, "failed") in states
        assert all(i == 0 for i, _ in states), states
