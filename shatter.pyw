"""
Shatter — Advanced Hash Cracker
Main application entry point.
"""

import atexit
import logging
import os
import sys
from pathlib import Path


def _use_host_gtk() -> None:
    """Linux build: use the system's GTK and WebKitGTK as installed.

    PyInstaller's runtime hooks point GTK, GIO, gdk-pixbuf and GObject
    introspection at copies inside the bundle; the build leaves those out on
    purpose (see shatter.spec), so undo the redirections. LD_LIBRARY_PATH is
    restored for child processes (WebKit's web process, hashcat, john): they
    must load the host's libraries, not the bundle's.
    """
    if not (getattr(sys, "frozen", False) and sys.platform.startswith("linux")):
        return
    for var in ("GI_TYPELIB_PATH", "GIO_MODULE_DIR", "GDK_PIXBUF_MODULE_FILE",
                "GTK_DATA_PREFIX", "GTK_EXE_PREFIX", "GTK_PATH",
                "PANGO_LIBDIR", "PANGO_SYSCONFDIR"):
        os.environ.pop(var, None)
    bundled = os.path.join(sys._MEIPASS, "share")
    dirs = [d for d in os.environ.get("XDG_DATA_DIRS", "").split(os.pathsep) if d and d != bundled]
    os.environ["XDG_DATA_DIRS"] = os.pathsep.join(dirs or ["/usr/local/share", "/usr/share"])
    orig = os.environ.pop("LD_LIBRARY_PATH_ORIG", None)
    if orig is not None:
        os.environ["LD_LIBRARY_PATH"] = orig
    else:
        os.environ.pop("LD_LIBRARY_PATH", None)


def _set_program_name() -> None:
    """Linux: name the program "shatter" before GTK starts, so the window's
    WM class matches the .desktop file (StartupWMClass) and docks show
    Shatter's icon. GDK reads the name once, when it initialises."""
    if not sys.platform.startswith("linux"):
        return
    try:
        from gi.repository import GLib
        GLib.set_prgname("shatter")
        GLib.set_application_name("Shatter")
    except Exception:
        pass


# The built app runs John's .py extractors with its own Python
# (core/script_runner.py): handled before any GUI module is loaded.
from core.script_runner import RUN_FLAG  # noqa: E402

if sys.argv[1:2] == [RUN_FLAG]:
    from core.script_runner import run_2john_script
    sys.exit(run_2john_script(sys.argv[2:]))

_use_host_gtk()
_set_program_name()

import webview  # noqa: E402  (after the environment is set up)

from core import BUNDLE_DIR
from core.log_config import setup_logging
from ui.api import Api
from ui.window_theme import apply_dark_title_bar

log = logging.getLogger(__name__)

def main() -> None:
    setup_logging(debug="--debug" in sys.argv)
    log.info("Shatter starting…")

    # Drop week-old files of finished runs (their hashes and cracked
    # passwords) that no saved session needs; skipped if another Shatter runs.
    try:
        from core import TEMP_DIR
        from core.hc_engine import SESSIONS_DIR
        from core.scratch import prune_scratch
        prune_scratch(TEMP_DIR, SESSIONS_DIR)
    except Exception:
        log.exception("Could not prune temp/")

    # API Bridge
    api = Api()

    # Ensure running engine processes are killed on exit (covers all exit paths:
    # in-app close button, OS window close, Alt+F4, interpreter shutdown, etc.)
    def _cleanup():
        try:
            api._crack_manager.stop()
        except Exception:
            pass

    atexit.register(_cleanup)

    # The platform's own window frame: resize from every edge, Snap Layouts
    # on Windows 11, native maximize. Its title bar is themed dark below.
    html_path = str(BUNDLE_DIR / "ui" / "web" / "index.html")
    
    width = 1100
    height = 750
    x, y = None, None
    
    try:
        screens = webview.screens
        if screens:
            screen = screens[0]
            x = int((screen.width - width) / 2)
            y = int((screen.height - height) / 2)
    except Exception as e:
        log.debug("Could not center window: %s", e)
    
    window = webview.create_window(
        title="Shatter",
        url=html_path,
        js_api=api,
        width=width,
        height=height,
        x=x,
        y=y,
        min_size=(900, 650),
        background_color="#0c0b0a",   # Ink: no white flash before the page loads
    )
    window.events.shown += lambda: apply_dark_title_bar(window, "Shatter")
    # The native close button: stop hashcat / John before the window goes.
    window.events.closing += api._on_closing
    
    api._set_window(window)

    icon = BUNDLE_DIR / "assets" / "Shatter.png"

    # Start webview loop (blocks until closed). The PNG icon is for the GTK
    # window only: on Windows pywebview opens it as System.Drawing.Icon,
    # which rejects a PNG and ends the app; there the window takes the
    # icon embedded in Shatter.exe.
    use_icon = sys.platform.startswith("linux") and icon.is_file()
    webview.start(debug="--debug" in sys.argv,
                  icon=str(icon) if use_icon else None)

if __name__ == "__main__":
    main()
