# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building AgentDock Desktop on Windows & Linux."""

from PyInstaller.utils.hooks import collect_submodules, copy_metadata, get_package_paths
import os
import pathlib
import sys


def _linux_qt_runtime_binaries() -> list[tuple[str, str]]:
    """Bundle Linux X11 Qt6 runtime libs (e.g. libxcb-cursor0) missing from Ubuntu 22.04+ defaults."""
    if not sys.platform.startswith("linux"):
        return []
    search_dirs: list[pathlib.Path] = []
    extra = os.environ.get("AGENTDOCK_EXTRA_LIB_DIR", "").strip()
    if extra:
        search_dirs.append(pathlib.Path(extra))
    search_dirs.extend(
        [
            pathlib.Path("/lib/x86_64-linux-gnu"),
            pathlib.Path("/usr/lib/x86_64-linux-gnu"),
            pathlib.Path("/lib/aarch64-linux-gnu"),
            pathlib.Path("/usr/lib/aarch64-linux-gnu"),
            pathlib.Path("/lib64"),
            pathlib.Path("/usr/lib64"),
        ]
    )
    found: list[tuple[str, str]] = []
    seen_names: set[str] = set()
    for d in search_dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("libxcb-cursor.so.0*")):
            if p.is_file() and p.name not in seen_names:
                found.append((str(p), "."))
                seen_names.add(p.name)
    # Collection by the Qt hook can be empty even with PySide6-Essentials installed.
    plugins = pathlib.Path(get_package_paths("PySide6")[1]) / "Qt" / "plugins"
    for name in ("libqxcb.so", "libqoffscreen.so", "libqwayland.so"):
        plugin = plugins / "platforms" / name
        if plugin.exists():
            found.append((str(plugin), "PySide6/Qt/plugins/platforms"))
    for group in ("imageformats", "platforminputcontexts", "xcbglintegrations",
                  "wayland-shell-integration", "wayland-decoration-client", "wayland-graphics-integration-client"):
        for plugin in (plugins / group).glob("*.so"):
            # These optional plugins require Qt Addons, absent in Essentials.
            if plugin.name not in {"libqpdf.so", "libqtvirtualkeyboardplugin.so"}:
                found.append((str(plugin), f"PySide6/Qt/plugins/{group}"))
    return found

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
        "server",
        "agent_rules",
        "memory_store",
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
    binaries=_linux_qt_runtime_binaries(),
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
    # The frozen app ships PySide6 only; tray.py's PyQt5 path is a source-run fallback. Excluding the other
    # bindings lets builds succeed on machines that also have system PyQt5 (PyInstaller aborts on two bindings).
    excludes=["PyQt5", "PyQt6", "PySide2"],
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
