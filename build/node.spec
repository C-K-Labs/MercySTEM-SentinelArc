# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for CyberReporting_Node
# Mercy University STEM Ready SRI 2026
#
# Build command (run from project root):
#   pyinstaller build/node.spec --distpath dist --workpath build/work --noconfirm
#
# Before building on Windows, place npcap-installer.exe in build/ to bundle
# the Npcap driver. If omitted, the launcher will warn on first run.

from pathlib import Path
import os

_ROOT = str(Path(SPECPATH).parent)

datas = [
    (str(Path(_ROOT) / 'detection'),              'detection'),
    (str(Path(_ROOT) / 'c2'),                     'c2'),
    (str(Path(_ROOT) / 'detection' / 'config.json'), 'detection'),
]

_npcap = Path(_ROOT) / 'build' / 'npcap-installer.exe'
if _npcap.exists():
    datas.append((str(_npcap), 'npcap'))

a = Analysis(
    [str(Path(_ROOT) / 'launcher_node.py')],
    pathex=[_ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=[
        'scapy',
        'scapy.all',
        'scapy.volatile',
        'scapy.layers.inet',
        'scapy.layers.l2',
        'flask',
        'flask_cors',
        'ctypes',
        'ctypes.wintypes',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='CyberReporting_Node',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    onefile=True,
    uac_admin=True,
)
