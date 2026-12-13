# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building AgentDock Desktop on Windows & Linux."""

from PyInstaller.utils.hooks import collect_submodules
import sys

_ICON = "agentdock_desktop/assets/agentdock.ico" if sys.platform == "win32" else None

hidden = (
    collect_submodules("uvicorn")
    + collect_submodules("starlette")
    + collect_submodules("fastmcp", filter=lambda name: not name.startswith("fastmcp.cli"))
    + collect_submodules("mcp", filter=lambda name: not name.startswith("mcp.cli"))
    + collect_submodules("pydantic")
    + collect_submodules("anyio")
    + collect_submodules("sse_starlette")
    + [
        "agent_rules",
        "memory_store",
        "trash_core",
        "send2trash",
        "platformdirs",
        "yaml",
    ]
)

a = Analysis(
    ["agentdock_desktop/__main__.py"],
    pathex=[".", "scripts"],
    binaries=[],
    datas=[
        ("agentdock_desktop/ui/index.html", "agentdock_desktop/ui"),
        ("agentdock_desktop/assets", "agentdock_desktop/assets"),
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
    icon=_ICON,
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
