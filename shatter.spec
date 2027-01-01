# -*- mode: python ; coding: utf-8 -*-
"""
Shatter — PyInstaller spec for the one-folder build (Windows and Linux).

Usage:
    python build.py            (preferred: also packs the archives)
    pyinstaller shatter.spec --noconfirm

Output:
    dist/Shatter/  — Shatter.exe (Windows) or Shatter (Linux) and its files.

Linux: the GTK / WebKitGTK stack is NOT bundled. pywebview drives the
system's WebKitGTK through PyGObject, and WebKitGTK starts helper processes
from its own install path, so a bundled copy would mix with the host's and
crash. The host provides it (webkit2gtk-4.1), as Windows provides WebView2.
"""

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path('.').resolve()
IS_WIN = sys.platform == 'win32'

hiddenimports = [
    'name_that_hash',
    'name_that_hash.runner',
    'name_that_hash.hashes',
    'psutil',
    # py7zr (hashcat .7z extraction)
    'py7zr',
    'py7zr.archiveinfo',
    'py7zr.compressor',
    'py7zr.properties',
    'multivolumefile',
    'inflate64',
    'bcj',          # the pybcj package
    'pyppmd',
    'texttable',
    'Cryptodome',
    'Cryptodome.Cipher',
    'Cryptodome.Cipher.AES',
    'Cryptodome.Hash',
    # Standard modules John's .py *2john tools import (office2john, ssh2john):
    # the app runs them with its own Python (core/script_runner.py).
    'array',
    'base64',
    'binascii',
    'datetime',
    'runpy',
    'struct',
    'traceback',
    'xml.etree.ElementTree',
]
if IS_WIN:
    # pywebview EdgeChromium backend
    hiddenimports += ['webview.platforms.edgechromium', 'clr_loader', 'pythonnet']
else:
    # pywebview GTK backend; gi.repository modules are loaded by name at runtime.
    hiddenimports += [
        'webview.platforms.gtk',
        'gi',
        'gi.repository.GLib',
        'gi.repository.GObject',
        'gi.repository.Gio',
        'gi.repository.Gtk',
        'gi.repository.Gdk',
        'gi.repository.WebKit2',
    ]

a = Analysis(
    ['shatter.pyw'],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[
        # Web UI (HTML, CSS, scripts, fonts)
        (str(ROOT / 'ui' / 'web'), 'ui/web'),
        # Window icon
        (str(ROOT / 'assets' / 'Shatter.png'), 'assets'),
    ],
    hiddenimports=hiddenimports,
    excludes=[
        'tkinter',
        'matplotlib',
        'PIL',
        'numpy',
        'pandas',
        'scipy',
        'IPython',
        'notebook',
        'pytest',
    ],
    noarchive=False,
)

if not IS_WIN:
    # Keep only the libraries Python itself and its extension modules need.
    # Everything else PyInstaller found comes from the GTK/WebKitGTK stack
    # (see the docstring) and must be the host's own: drop it, with the GTK
    # data (icon themes, translations, typelibs, GIO and pixbuf modules) that
    # only matches the dropped libraries. Packages from wheels keep their
    # own libraries in <package>.libs/, which this does not touch.
    _KEEP_LIBS = re.compile(
        r'^lib('
        r'python3|ffi|ssl|crypto|z|bz2|lzma|zstd|expat|mpdec|uuid|sqlite3'
        r'|readline|ncursesw|tinfo|crypt|b2|gdbm|nsl|tirpc'
        r'|girepository-[12]\.0|brotli(common|dec|enc)'
        r')[.-]'
    )
    _HOST_DATA = ('share/', 'etc/', 'gi_typelibs/', 'gio_modules/', 'lib/gdk-pixbuf/')

    def _keep_binary(dest):
        if '/' in dest or not dest.startswith('lib'):
            return True     # extension modules and wheel-bundled libraries
        return bool(_KEEP_LIBS.match(dest))

    a.binaries = [b for b in a.binaries
                  if _keep_binary(b[0]) and not b[0].startswith(_HOST_DATA)]
    a.datas = [d for d in a.datas if not d[0].startswith(_HOST_DATA)]

pyz = PYZ(a.pure, a.zipped_data)

version_info = None
if IS_WIN:
    # Product name, publisher and version in Shatter.exe's Properties >
    # Details. An exe with none of these looks more suspicious to antivirus
    # heuristics, and code signing services expect them to be set.
    from PyInstaller.utils.win32.versioninfo import (
        FixedFileInfo, StringFileInfo, StringStruct, StringTable,
        VarFileInfo, VarStruct, VSVersionInfo,
    )
    with open(ROOT / 'pyproject.toml', 'rb') as _f:
        _version = tomllib.load(_f)['project']['version']
    _nums = tuple(int(n) for n in re.findall(r'\d+', _version)[:3])
    _nums = (_nums + (0, 0, 0, 0))[:4]
    version_info = VSVersionInfo(
        ffi=FixedFileInfo(filevers=_nums, prodvers=_nums),
        kids=[
            StringFileInfo([StringTable('040904B0', [
                StringStruct('CompanyName', 'burakxrd'),
                StringStruct('FileDescription', 'Shatter - GUI for Hashcat and John the Ripper'),
                StringStruct('FileVersion', _version),
                StringStruct('InternalName', 'Shatter'),
                StringStruct('LegalCopyright', 'Copyright (c) 2026 burakxrd. MIT License.'),
                StringStruct('OriginalFilename', 'Shatter.exe'),
                StringStruct('ProductName', 'Shatter'),
                StringStruct('ProductVersion', _version),
            ])]),
            VarFileInfo([VarStruct('Translation', [0x0409, 1200])]),
        ],
    )

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,  # one-folder mode
    name='Shatter',
    debug=False,
    strip=False,
    upx=False,              # UPX-packed DLLs trip antivirus heuristics
    console=False,          # GUI app, no console window
    icon=str(ROOT / 'assets' / 'Shatter.ico') if IS_WIN else None,
    version=version_info,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='Shatter',
)
