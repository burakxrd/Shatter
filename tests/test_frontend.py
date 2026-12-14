"""tests/test_frontend.py — page script behaviour, run in Node against a fake DOM.

Skipped when Node is not installed. Scenarios live in tests/js/run_app.mjs.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

NODE = shutil.which("node")
RUNNER = Path(__file__).resolve().parent / "js" / "run_app.mjs"

pytestmark = pytest.mark.skipif(NODE is None, reason="node not installed")


@pytest.mark.parametrize("scenario", [
    "download_marks_tool_available",
    "pause_shows_zero_speed",
    "speed_test_ends_after_a_stopped_run",
    "refused_checkpoint_shows_toast",
    "refused_download_resets_button",
    "cancel_visible_right_after_click",
    "cancel_names_the_tool",
    "download_complete_says_installing",
    "john_suggests_hashcat",
    "stale_tool_path_is_flagged",
    "command_copy_is_current",
    "potfile_ignored_when_disabled",
    "result_rows_render_table",
    "single_row_uses_reveal",
    "empty_password_reveal",
    "filter_hides_rows",
    "hash_field_grows_on_paste",
    "password_html_is_not_parsed",
    "big_list_renders_capped",
    "events_coalesce_into_one_render",
    "corrected_row_replaces",
    "increment_in_settings",
    "add_to_queue_appends_step",
    "start_button_says_start_queue",
    "empty_queue_starts_single_run",
    "queue_step_events_update_states",
    "load_ladder_replaces_and_toasts",
    "step_problem_shown",
    "queue_locked_while_running",
    "result_row_shows_step",
    "queue_exhausted_step_keeps_running",
    "profiles_show_estimates",
    "profiles_speed_unknown_offers_measure",
    "profiles_need_hashcat",
    "profile_use_loads_queue",
    "measure_speed_flow",
    "measure_speed_can_stop",
    "stale_estimates_dropped",
    "limited_and_approx_notes",
    "queue_steps_show_estimates",
    "command_preview_renders",
    "command_error_shown",
    "command_copy",
    "command_hidden_skips_preview",
    "command_refreshes_after_run",
    "sessions_render",
    "sessions_empty",
    "session_resume",
    "session_delete_two_clicks",
    "session_delete_failure_resets",
    "session_rows_flags",
    "candidates_render_and_pick",
    "candidates_single_hides_chips",
    "candidates_mixed_list_asks",
    "candidates_keep_saved_mode",
    "hash_file_detected_from_first_lines",
    "stale_paste_detection_is_dropped",
    "empty_mode_label_asks",
    "paste_label_has_no_list_suffix",
    "stop_shows_toast",
    "progress_shows_last_saved",
    "save_exit_shows_saving_only_when_requested",
    "tool_banner_reasons",
    "elapsed_clock_runs_with_the_run",
    "potfile_delete_two_clicks",
    "payload_flags_unreadable_files",
    "active_profile_marked",
    "toasts_capped",
    "wordlists_render_and_use",
    "result_keeps_start",
    "exhausted_run_shows_not_found",
    "result_shows_hash_caption",
    "saved_queue_menu",
    "profiles_disabled_for_john",
    "potfile_filter",
])
def test_app_js(scenario):
    r = subprocess.run([NODE, str(RUNNER), scenario],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "OK" in r.stdout, r.stderr or r.stdout
