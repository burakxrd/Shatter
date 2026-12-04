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
DWMWA_CAPTION_COLOR = 35
DWMWA_SYSTEMBACKDROP_TYPE = 38
DWMSBT_NONE = 1


def colorref(rgb: tuple[int, int, int]) -> int:
    r, g, b = rgb
    return (b << 16) | (g << 8) | r


def prefer_dark_gtk() -> None:
    """Linux: ask GTK for the dark variant of the theme (after GTK starts)."""
    try:
        from gi.repository import Gtk
        settings = Gtk.Settings.get_default()
        if settings is not None:
            settings.set_property("gtk-application-prefer-dark-theme", True)
    except Exception as e:
        log.debug("Could not ask GTK for a dark theme: %s", e)


def dark_title_bar_windows(title: str) -> None:
    """Windows: dark title bar on this process's visible windows named title."""
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        dwm = ctypes.windll.dwmapi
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

        def set_attr(hwnd, attr, value):
            v = ctypes.c_int(value)
            # Returns an HRESULT; older Windows ignores attributes it lacks.
            dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), attr, ctypes.byref(v), ctypes.sizeof(v))

        for hwnd in found:
            set_attr(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, 1)
            set_attr(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_NONE)   # a solid caption, no Mica
            set_attr(hwnd, DWMWA_CAPTION_COLOR, colorref(INK))       # Windows 11
        if not found:
            log.debug("No window titled %r to theme", title)
    except Exception as e:
        log.debug("Could not theme the title bar: %s", e)


def apply_dark_title_bar(title: str) -> None:
    """Theme the native title bar for this platform (call once it is shown)."""
    if sys.platform == "win32":
        dark_title_bar_windows(title)
