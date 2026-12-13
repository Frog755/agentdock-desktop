# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building AgentDock Desktop on Windows & Linux."""

from PyInstaller.utils.hooks import collect_submodules

hidden = collect_submodules("uvicorn") + collect_submodules("starlette") + [
    "agent_rules",
    "memory_store",
    "trash_core",
    "fastmcp",
    "send2trash",
]

a = Analysis(
    ["agentdock_desktop/__main__.py"],
    pathex=[".", "scripts"],
    binaries=[],
    datas=[
        ("agentdock_desktop/ui/index.html", "agentdock_desktop/ui"),
        ("scripts", "scripts"),
    ],
    hiddenimports=hidden,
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
    [],
    exclude_binaries=True,
    name="AgentDock",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="AgentDock",
)
