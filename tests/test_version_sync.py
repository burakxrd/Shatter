"""The package version and the changelog's newest release must agree.

The release workflow builds from a tag that has to match pyproject.toml; a
changelog whose top entry names another version means one of them was missed.
"""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _pyproject_version() -> str:
    with open(ROOT / "pyproject.toml", "rb") as f:
        return tomllib.load(f)["project"]["version"]


def _top_changelog_version() -> str:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    m = re.search(r"^## \[(\d+\.\d+\.\d+)\]", text, re.MULTILINE)
    assert m, "CHANGELOG.md has no '## [x.y.z]' release heading"
    return m.group(1)


def test_changelog_has_no_unreleased_section_above_the_top_release():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    first = re.search(r"^## \[([^\]]+)\]", text, re.MULTILINE)
    assert first and first.group(1) != "Unreleased", (
        "the newest changelog section is still [Unreleased]; give it the version")


def test_pyproject_version_matches_newest_changelog_release():
    assert _pyproject_version() == _top_changelog_version()
