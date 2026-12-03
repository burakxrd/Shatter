"""tests/test_frontend.py — app.js behaviour, run in Node against a fake DOM.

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
    "refused_download_resets_button",
    "cancel_visible_right_after_click",
    "cancel_names_the_tool",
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
    "stop_shows_toast",
])
def test_app_js(scenario):
    r = subprocess.run([NODE, str(RUNNER), scenario],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "OK" in r.stdout, r.stderr or r.stdout
