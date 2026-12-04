"""ui.window_theme — a dark native title bar to match Shatter's window.

Shatter uses the platform's own window frame (resize from every edge,
Windows 11 Snap Layouts). These helpers make that frame dark:

- Windows: DWM attributes on the top-level window (immersive dark mode, and
  on Windows 11 a caption colour equal to the app background).
- Linux: GTK's "prefer dark theme" setting, which themes with a dark variant
  (Adwaita, Yaru, Breeze...) apply to client-side title bars.

Both are best effort: a failure is logged and the window keeps the system's
own title bar.
"""

import logging
import os
import sys

log = logging.getLogger(__name__)

# The app background (--bg, "Ink" in DESIGN.md) as a Windows COLORREF (0x00BBGGRR).
INK = (0x0C, 0x0B, 0x0A)

DWMWA_USE_IMMERSIVE_DARK_MODE = 20
DWMWA_USE_IMMERSIVE_DARK_MODE_OLD = 19   # Windows 10 1809-1909
DWMWA_CAPTION_COLOR = 35
DWMWA_SYSTEMBACKDROP_TYPE = 38
DWMSBT_NONE = 1


def colorref(rgb: tuple[int, int, int]) -> int:
    r, g, b = rgb
    return (b << 16) | (g << 8) | r


def prefer_dark_gtk() -> bool:
    """Linux: ask GTK for the dark variant of the theme. Needs an open
    display (Gtk.Settings.get_default() is None before one); runs on the
    GTK thread. Returns False so it can be a one-shot GLib.idle_add."""
    try:
        import gi
        gi.require_version("Gtk", "3.0")   # pywebview's GTK backend is GTK 3
        from gi.repository import Gtk
        settings = Gtk.Settings.get_default()
        if settings is None:
            log.warning("No GTK display yet: the title bar keeps the system theme.")
        else:
            settings.set_property("gtk-application-prefer-dark-theme", True)
    except Exception as e:
        log.debug("Could not ask GTK for a dark theme: %s", e)
    return False


def _window_handles(window, title: str) -> list[int]:
    """The window's own HWND (pywebview's WinForms form), or, if that is not
    reachable, this process's visible top-level windows named title."""
    try:
        return [int(window.native.Handle.ToInt64())]
    except Exception:
        pass
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.windll.user32
    pid = os.getpid()
    found: list[int] = []

    @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    def visit(hwnd, _):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            buf = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, buf, 256)
            if buf.value == title:
                found.append(hwnd)
        return True

    user32.EnumWindows(visit, 0)
    return found


def dark_title_bar_windows(window, title: str) -> None:
    """Windows: a dark title bar on the app window, repainted at once."""
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        dwm = ctypes.windll.dwmapi

        def set_attr(hwnd, attr, value) -> bool:
            v = ctypes.c_int(value)
            hr = dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), attr, ctypes.byref(v), ctypes.sizeof(v))
            return hr == 0   # S_OK; older Windows rejects attributes it lacks

        handles = _window_handles(window, title)
        for hwnd in handles:
            if not set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, 1):
                set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_OLD, 1)
            set_attr(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_NONE)   # a solid caption, no Mica
            set_attr(hwnd, DWMWA_CAPTION_COLOR, colorref(INK))       # Windows 11
            # The frame was painted before the attributes changed: redraw it
            # now, not at the next focus change.
            SWP_NOSIZE, SWP_NOMOVE, SWP_NOZORDER, SWP_NOACTIVATE, SWP_FRAMECHANGED = 0x1, 0x2, 0x4, 0x10, 0x20
            user32.SetWindowPos(wintypes.HWND(hwnd), None, 0, 0, 0, 0,
                                SWP_NOSIZE | SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED)
        if not handles:
            log.warning("No window to theme: the title bar keeps the system colours.")
    except Exception as e:
        log.warning("Could not theme the title bar: %s", e)


def apply_dark_title_bar(window, title: str) -> None:
    """Theme the native title bar for this platform. Call it from the
    window's shown event, when the display and the window exist."""
    if sys.platform == "win32":
        dark_title_bar_windows(window, title)
    elif sys.platform.startswith("linux"):
        try:
            from gi.repository import GLib
            GLib.idle_add(prefer_dark_gtk)   # GTK settings belong to the GTK thread
        except Exception as e:
            log.debug("Could not schedule the GTK dark theme: %s", e)
