"""tests/test_window_theme.py — the native title bar is themed to the app background."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ui import window_theme as wt


def test_colorref_is_bgr():
    assert wt.colorref((0x0C, 0x0B, 0x0A)) == 0x000A0B0C


def test_ink_matches_the_css_background():
    css = (Path(__file__).resolve().parent.parent / "ui" / "web" / "shatter.css").read_text()
    assert "--bg: #0c0b0a" in css
    assert wt.INK == (0x0C, 0x0B, 0x0A)


def test_apply_never_raises(monkeypatch):
    monkeypatch.setattr(wt.sys, "platform", "win32")
    wt.apply_dark_title_bar(object(), "Shatter")   # no windll off Windows: logged, not raised


def test_prefer_dark_gtk_pins_gtk3(monkeypatch):
    """Never load an unpinned Gtk (GTK 4 would block pywebview's GTK 3)."""
    import types
    calls = []
    fake_gi = types.SimpleNamespace(require_version=lambda ns, v: calls.append((ns, v)))
    monkeypatch.setitem(sys.modules, "gi", fake_gi)
    monkeypatch.setitem(sys.modules, "gi.repository", types.SimpleNamespace())
    wt.prefer_dark_gtk()   # the Gtk import then fails: logged, not raised
    assert calls == [("Gtk", "3.0")]


def test_no_custom_title_bar_or_resize_handles():
    html = (Path(__file__).resolve().parent.parent / "ui" / "web" / "index.html").read_text()
    assert "titlebar" not in html and "resize-handle" not in html
