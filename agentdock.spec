# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building AgentDock Desktop on Windows & Linux."""

from PyInstaller.utils.hooks import collect_submodules, copy_metadata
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
    + (collect_submodules("jeepney") if sys.platform.startswith("linux") else [])
    + [
        "server",
        "agent_rules",
        "code_diag",
        "memory_store",
        "privacy_mask",
        "sensitive_paths",
        "trash_core",
        "work_receipts",
        "connector_grants",
        "sqlite3",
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
        ("agentdock_desktop/docs", "agentdock_desktop/docs"),
        ("scripts/server.py", "scripts"),
        ("scripts/trash_shim.py", "scripts"),
        ("scripts/trash_shim.bash", "scripts"),
        ("scripts/shim_bin", "scripts/shim_bin"),
        *copy_metadata("fastmcp"),
        *copy_metadata("mcp"),
    ],
    hiddenimports=hidden,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # Native Win32 ctypes & Linux D-Bus SNI trays replace Qt completely.
    # Also exclude heavy dev/scientific/GUI libs so local builds on developer machines stay minimal.
    excludes=[
        "PySide6", "PyQt5", "PyQt6", "PySide2", "PIL", "pystray",
        "tkinter", "_tkinter", "matplotlib", "IPython", "jupyter", "traitlets",
        "numpy", "scipy", "pandas", "playwright", "pytest", "gi", "gtk",
    ],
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
