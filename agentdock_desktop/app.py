"""Desktop application entrypoint: single-instance check, control HTTP server, and tray."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import runpy
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import uvicorn

from .config import load_config
from .platform_compat import (
    IS_LINUX,
    IS_WINDOWS,
    get_data_dir,
    install_windows_shortcuts,
    is_autostart_enabled,
    repo_root,
    set_autostart,
)
from .supervisor import AgentDockSupervisor, _find_free_port, is_port_in_use
from .tray import TrayController, detect_tray_backend, open_dashboard_window, send_desktop_notification
from .updater import UpdateManager
from .web_api import create_control_app


_SVG_ICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38bdf8"/>
      <stop offset="100%" stop-color="#818cf8"/>
    </linearGradient>
  </defs>
  <rect width="128" height="128" rx="28" fill="#0b1020"/>
  <rect x="8" y="8" width="112" height="112" rx="22" fill="none" stroke="url(#g)" stroke-width="6"/>
  <path d="M64 26 L94 98 H78 L72 82 H56 L50 98 H34 Z M64 52 L59 68 H69 Z" fill="url(#g)"/>
</svg>
"""


def install_linux_desktop_entry(
    python_exe: str | None = None,
    create_desktop: bool = True,
) -> pathlib.Path:
    """Install AgentDock Desktop launcher icon into ~/.local/share/applications/ (and ~/Desktop if present) on Linux."""
    apps_dir = pathlib.Path.home() / ".local" / "share" / "applications"
    icons_dir = pathlib.Path.home() / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps"
    png_dir = pathlib.Path.home() / ".local" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    apps_dir.mkdir(parents=True, exist_ok=True)
    icons_dir.mkdir(parents=True, exist_ok=True)
    png_dir.mkdir(parents=True, exist_ok=True)

    assets_dir = pathlib.Path(__file__).resolve().parent / "assets"
    svg_src = assets_dir / "agentdock.svg"
    png_src = assets_dir / "agentdock.png"

    icon_path = icons_dir / "agentdock.svg"
    icon_path.write_text(svg_src.read_text(encoding="utf-8") if svg_src.is_file() else _SVG_ICON, encoding="utf-8")
    if png_src.is_file():
        (png_dir / "agentdock.png").write_bytes(png_src.read_bytes())

    appimage = os.environ.get("APPIMAGE", "").strip()
    appdir = os.environ.get("APPDIR", "").strip()
    is_own_appimage = False
    if python_exe is None and getattr(sys, "frozen", False) and appimage and pathlib.Path(appimage).is_file():
        if not appdir:
            is_own_appimage = True
        else:
            try:
                is_own_appimage = pathlib.Path(sys.executable).resolve().is_relative_to(pathlib.Path(appdir).resolve())
            except Exception:
                is_own_appimage = False

    if is_own_appimage:
        exec_line = f'"{appimage}"'
        work_path = str(pathlib.Path(appimage).resolve().parent)
    elif python_exe is None and getattr(sys, "frozen", False):
        exec_line = f'"{sys.executable}"'
        work_path = str(pathlib.Path(sys.executable).resolve().parent)
    else:
        py = python_exe or sys.executable
        exec_line = f'"{py}" -m agentdock_desktop' if " " in py else f"{py} -m agentdock_desktop"
        work_path = str(repo_root())

    desktop_file = apps_dir / "agentdock-desktop.desktop"
    content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        "Name=AgentDock\n"
        "GenericName=AgentDock MCP Control Center\n"
        "Comment=Manage AgentDock MCP Server, Cloudflare Tunnel & Watchdog\n"
        f"Path={work_path}\n"
        f"Exec={exec_line}\n"
        f"Icon={icon_path}\n"
        "Terminal=false\n"
        "Categories=Development;Utility;Network;\n"
        "StartupNotify=true\n"
    )
    desktop_file.write_text(content, encoding="utf-8")
    os.chmod(desktop_file, 0o755)

    if create_desktop:
        user_desktop = pathlib.Path.home() / "Desktop"
        if user_desktop.is_dir():
            desk_copy = user_desktop / "AgentDock.desktop"
            desk_copy.write_text(content, encoding="utf-8")
            os.chmod(desk_copy, 0o755)

    return desktop_file


def install_desktop_shortcut() -> tuple[bool, str]:
    """Create Desktop & App Menu/Start Menu shortcuts on the current OS."""
    if IS_WINDOWS:
        ok, msg, _ = install_windows_shortcuts()
        return ok, msg
    if IS_LINUX:
        try:
            p = install_linux_desktop_entry(create_desktop=True)
            return True, f"已安装应用菜单与桌面快捷方式: {p}"
        except Exception as exc:
            return False, f"创建桌面图标失败: {exc}"
    return False, "当前操作系统暂不支持自动创建桌面快捷方式"


def _ensure_first_run_desktop_shortcut() -> None:
    """Create desktop shortcut once on first launch of packaged/AppImage builds."""
    if not getattr(sys, "frozen", False):
        return
    try:
        marker = get_data_dir() / ".desktop_shortcut_done"
        if marker.is_file():
            return
        ok, _ = install_desktop_shortcut()
        if ok:
            marker.write_text("1", encoding="utf-8")
    except Exception:
        pass


def _probe_existing_control_plane(port: int) -> bool:
    if not is_port_in_use(port):
        return False
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for path in ("/api/health", "/api/status?public=0&clash=0"):
        try:
            with opener.open(f"http://127.0.0.1:{port}{path}", timeout=2.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return bool(data.get("ok"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            return False
        except Exception:
            return False
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AgentDock Visual Control Center")
    parser.add_argument("--no-tray", action="store_true", help="Run headless control server without system tray")
    parser.add_argument("--no-open", action="store_true", help="Do not open dashboard window automatically on start")
    parser.add_argument("--install-desktop", action="store_true", help="Register desktop application menu entry (Linux)")
    parser.add_argument("--run-mcp-server", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--relaunch-with-system-qt", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.run_mcp_server:
        from .platform_compat import server_script_path

        srv = server_script_path()
        scripts_dir = str(srv.parent)
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        runpy.run_path(str(srv), run_name="__main__")
        return 0

    if args.install_desktop:
        ok, msg = install_desktop_shortcut()
        print(msg)
        return 0 if ok else 1

    _ensure_first_run_desktop_shortcut()

    cfg = load_config()
    ctrl_port = cfg.ctrl_port or 18322

    # Single-instance guard: if already running, bring up the dashboard and exit cleanly
    if _probe_existing_control_plane(ctrl_port):
        url = f"http://127.0.0.1:{ctrl_port}/"
        if not args.no_open:
            open_dashboard_window(url)
        return 0

    if is_port_in_use(ctrl_port):
        ctrl_port = _find_free_port(ctrl_port + 1)

    # On Linux, if current venv lacks PySide6/pystray but system python3 has PyQt5,
    # keep running in current python and optionally let TrayController handle fallback, OR notice below:
    tray_ref: list[TrayController | None] = [None]

    def _on_alert(level: str, title: str, message: str) -> None:
        if tray_ref[0] is not None:
            tray_ref[0].notify(title, message)
        else:
            send_desktop_notification(title, message)

    supervisor = AgentDockSupervisor(cfg, on_alert=_on_alert, enable_watchdog_loop=True)
    if cfg.onboarding_completed and supervisor.backend() == "managed":
        supervisor.start_all()

    updater = UpdateManager(supervisor)
    app = create_control_app(supervisor, updater=updater)
    uvi_config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=ctrl_port,
        log_level="warning",
    )
    server = uvicorn.Server(uvi_config)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()

    # Wait briefly for local HTTP control plane to bind
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not is_port_in_use(ctrl_port):
        time.sleep(0.05)

    dashboard_url = f"http://127.0.0.1:{ctrl_port}/"
    if not args.no_open:
        open_dashboard_window(dashboard_url)

    def _shutdown():
        server.should_exit = True
        supervisor.close()

    def _shutdown_for_update():
        _shutdown()
        if tray_ref[0] is not None:
            tray_ref[0].stop()

    updater.set_exit_callback(_shutdown_for_update)

    if args.no_tray or detect_tray_backend() == "none":
        print(f"AgentDock Control Center running at {dashboard_url} (headless mode)")
        try:
            while srv_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            _shutdown()
        return 0

    tray = TrayController(
        dashboard_url=dashboard_url,
        get_status=lambda: supervisor.probe_status(include_public=True, include_clash=False),
        on_action=lambda act: getattr(supervisor, act.replace("-", "_"))(),
        on_copy_endpoint=lambda which: supervisor.probe_status(include_public=False, include_clash=False)["endpoints"].get(f"{which}_mcp", ""),
        on_quit=_shutdown,
    )
    tray_ref[0] = tray
    try:
        return tray.run_blocking()
    finally:
        _shutdown()
