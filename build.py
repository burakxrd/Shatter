"""build.py — Build Shatter's release packages.

Usage:
    python build.py                 Build the one-folder app (dist/Shatter/)
    python build.py --package       ... and pack it for this platform:
                                      Windows: Shatter-<ver>-windows-x64.zip
                                      Linux:   Shatter-<ver>-linux-x86_64.tar.gz
    python build.py --appimage      (Linux) ... and Shatter-<ver>-x86_64.AppImage
                                    (needs appimagetool on PATH or in $APPIMAGETOOL)

Every package gets a line in dist/SHA256SUMS.

Requires:
    pip install pyinstaller
    Linux also: PyGObject and WebKitGTK 4.1 (the app uses the system's).
"""

import hashlib
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tomllib
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).parent
DIST_DIR = ROOT / "dist"
APP_NAME = "Shatter"
IS_WIN = sys.platform == "win32"


def version() -> str:
    with open(ROOT / "pyproject.toml", "rb") as f:
        return tomllib.load(f)["project"]["version"]


def build() -> Path:
    """Run PyInstaller with the spec file; the one-folder app."""
    print("[*] Building Shatter...")
    cmd = [sys.executable, "-m", "PyInstaller", str(ROOT / "shatter.spec"),
           "--noconfirm", "--clean"]
    if subprocess.run(cmd, cwd=str(ROOT)).returncode != 0:
        sys.exit("[!] Build failed!")

    app_dir = DIST_DIR / APP_NAME
    if not app_dir.is_dir():
        sys.exit(f"[!] Expected output not found: {app_dir}")
    for name in ("LICENSE", "README.md"):
        shutil.copy2(ROOT / name, app_dir / name)
    if IS_WIN:
        # The Windows build is portable: user data lives next to Shatter.exe.
        (app_dir / "temp").mkdir(exist_ok=True)
    print(f"[+] Build complete: {app_dir}")
    return app_dir


def pack_zip(app_dir: Path) -> Path:
    base = DIST_DIR / f"{APP_NAME}-{version()}-windows-x64"
    # make_archive returns the file it wrote; with_suffix would cut "1.0.0" at its last dot.
    return Path(shutil.make_archive(str(base), "zip", str(DIST_DIR), app_dir.name))


def pack_tar(app_dir: Path) -> Path:
    out = DIST_DIR / f"{APP_NAME}-{version()}-linux-x86_64.tar.gz"
    with tarfile.open(out, "w:gz") as tar:
        tar.add(app_dir, arcname=app_dir.name)
    return out


APPRUN = """#!/bin/sh
# AppImage entry point: run the bundled one-folder app.
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/Shatter/Shatter" "$@"
"""


def make_appdir(app_dir: Path) -> Path:
    """An AppDir around the one-folder app, with the icon and .desktop entry."""
    appdir = DIST_DIR / "Shatter.AppDir"
    shutil.rmtree(appdir, ignore_errors=True)
    shutil.copytree(app_dir, appdir / APP_NAME, symlinks=True)
    apprun = appdir / "AppRun"
    apprun.write_text(APPRUN)
    apprun.chmod(apprun.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    shutil.copy2(ROOT / "assets" / "linux" / "shatter.desktop", appdir / "shatter.desktop")
    shutil.copy2(ROOT / "assets" / "Shatter.png", appdir / "shatter.png")
    # Desktop integration tools read these standard paths too.
    apps = appdir / "usr" / "share" / "applications"
    icons = appdir / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    apps.mkdir(parents=True)
    icons.mkdir(parents=True)
    shutil.copy2(ROOT / "assets" / "linux" / "shatter.desktop", apps / "shatter.desktop")
    shutil.copy2(ROOT / "assets" / "Shatter.png", icons / "shatter.png")
    (appdir / ".DirIcon").symlink_to("shatter.png")
    return appdir


def pack_appimage(app_dir: Path) -> Path:
    # $APPIMAGETOOL may carry arguments, e.g. "appimagetool --appimage-extract-and-run"
    # where FUSE is not available (CI).
    tool = shlex.split(os.environ.get("APPIMAGETOOL", "")) or (
        [shutil.which("appimagetool")] if shutil.which("appimagetool") else [])
    if not tool:
        sys.exit("[!] appimagetool not found: put it on PATH or set APPIMAGETOOL.")
    appdir = make_appdir(app_dir)
    out = DIST_DIR / f"{APP_NAME}-{version()}-x86_64.AppImage"
    env = {**os.environ, "ARCH": "x86_64"}
    cmd = [*tool, "--no-appstream", str(appdir), str(out)]
    if subprocess.run(cmd, env=env).returncode != 0:
        sys.exit("[!] appimagetool failed.")
    return out


def write_checksums(files: list[Path]) -> Path:
    """dist/SHA256SUMS in the format `sha256sum -c` reads."""
    sums = DIST_DIR / "SHA256SUMS"
    lines = []
    for f in files:
        h = hashlib.sha256()
        with open(f, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {f.name}\n")
    sums.write_bytes("".join(lines).encode())   # LF on every platform
    return sums


# What a test install keeps next to Shatter.exe (portable build): settings,
# sessions and logs, and the tools Download puts there.
USER_DATA = ("temp", "hashcat", "johntheripper", "john", "wordlists")
KEPT_DIR_NAME = ".shatter-kept"


@contextmanager
def keep_user_data():
    """A rebuild must not wipe the user data in dist/Shatter/ (PyInstaller
    deletes the output folder). Each USER_DATA folder is renamed aside for
    the build and packing, so no package carries it, and renamed back
    afterwards, even when the build fails. Renames are atomic: a locked
    file makes one fail cleanly, and nothing is ever deleted."""
    app = DIST_DIR / APP_NAME
    kept = DIST_DIR / KEPT_DIR_NAME
    if kept.exists():
        sys.exit(f"[!] {kept} holds user data from an interrupted build. Move its "
                 f"folders back into {app} (or delete them), then build again.")
    moved: list[str] = []
    try:
        for name in USER_DATA:
            src = app / name
            if src.is_dir() and any(src.iterdir()):
                kept.mkdir(exist_ok=True)
                os.rename(src, kept / name)
                moved.append(name)
                print(f"[*] Keeping {src} for after the build")
        yield
    finally:
        _restore_user_data(app, kept, moved)


def _restore_user_data(app: Path, kept: Path, moved: list[str]) -> None:
    """Rename kept folders back; never raises, so a build error stays the
    error shown. Anything that cannot go back stays in `kept`, with a message."""
    left = []
    for name in moved:
        dst = app / name
        try:
            if dst.is_dir() and not any(dst.iterdir()):
                dst.rmdir()          # the build's own empty folder (temp on Windows)
            if dst.exists() or not app.is_dir():
                raise OSError(f"{dst} exists" if dst.exists() else f"{app} is missing")
            os.rename(kept / name, dst)
            print(f"[+] Restored {dst}")
        except OSError as e:
            left.append(name)
            print(f"[!] Could not restore {name} ({e}); it is in {kept / name}")
    if not left:
        try:
            kept.rmdir()
        except OSError:
            pass


def check_tag() -> None:
    """In a tag build (GitHub Actions), the tag must name pyproject's version,
    or the release would carry files with another version in their names."""
    if os.environ.get("GITHUB_REF_TYPE") == "tag":
        tag = os.environ.get("GITHUB_REF_NAME", "")
        if tag != f"v{version()}":
            sys.exit(f"[!] Tag {tag} does not match pyproject.toml version {version()}.")


def parse_args(argv: list[str]):
    """Unknown arguments are an error, and --help builds nothing."""
    import argparse
    p = argparse.ArgumentParser(
        prog="build.py", description="Build Shatter's one-folder app (dist/Shatter/).",
        epilog="Every package gets a line in dist/SHA256SUMS.")
    p.add_argument("--package", action="store_true",
                   help="also pack it: Windows zip, or Linux tar.gz")
    p.add_argument("--appimage", action="store_true",
                   help="(Linux) also pack the tar.gz and an AppImage (needs appimagetool)")
    return p.parse_args(argv)


def main() -> None:
    args = parse_args(sys.argv[1:])
    if args.appimage and IS_WIN:
        sys.exit("[!] --appimage is for Linux builds.")
    check_tag()
    packages: list[Path] = []
    with keep_user_data():
        app_dir = build()
        if args.package or args.appimage:
            packages.append(pack_zip(app_dir) if IS_WIN else pack_tar(app_dir))
        if args.appimage:
            packages.append(pack_appimage(app_dir))
    for p in packages:
        print(f"[+] {p.name}")
    if packages:
        print(f"[+] {write_checksums(packages).name}")


if __name__ == "__main__":
    main()
