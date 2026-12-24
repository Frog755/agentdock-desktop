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
from .docs_bundle import ensure_installed_docs
from .platform_compat import (
    IS_LINUX,
    IS_WINDOWS,
    _own_appimage_path,
    get_data_dir,
    install_windows_shortcuts,
    is_autostart_enabled,
    repo_root,
    set_autostart,
)
from .supervisor import AgentDockSupervisor, _find_free_port, is_port_in_use
from .tray import (
    TrayController,
    open_dashboard_window,
    run_qt_probe,
    select_tray_backend,
    send_desktop_notification,
)
from .updater import UpdateManager
from .web_api import create_control_app


_SVG_ICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <rect x="8" y="8" width="240" height="240" rx="66" fill="#191c24"/>
  <rect x="54" y="54" width="68" height="68" rx="17" fill="#ffffff"/>
  <rect x="134" y="54" width="68" height="68" rx="17" fill="#7598ff"/>
  <rect x="54" y="134" width="68" height="68" rx="17" fill="#ffffff"/>
  <rect x="134" y="134" width="68" height="68" rx="17" fill="#ffffff"/>
</svg>
"""


def _linux_desktop_dir(home: pathlib.Path) -> pathlib.Path | None:
    """Locate user's Desktop directory (respecting XDG user-dirs on localized Linux)."""
    user_dirs = home / ".config" / "user-dirs.dirs"
    if user_dirs.is_file():
        try:
            for line in user_dirs.read_text(encoding="utf-8", errors="ignore").splitlines():
                s = line.strip()
                if s.startswith("XDG_DESKTOP_DIR="):
                    raw = s.split("=", 1)[1].strip().strip('"').strip("'")
                    raw = raw.replace("$HOME", str(home))
                    cand = pathlib.Path(raw).expanduser()
                    if cand.is_dir():
                        return cand
        except OSError:
            pass
    for name in ("Desktop", "桌面"):
        cand = home / name
        if cand.is_dir():
            return cand
    return None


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

    appimage = _own_appimage_path() if python_exe is None else None
    if appimage:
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
        user_desktop = _linux_desktop_dir(pathlib.Path.home())
        if user_desktop is not None and user_desktop.is_dir():
            desk_copy = user_desktop / "AgentDock.desktop"
            desk_copy.write_text(content, encoding="utf-8")
            os.chmod(desk_copy, 0o755)
            # Mark trusted on GNOME desktops when updating the real user Desktop
            if pathlib.Path.home() == pathlib.Path(os.path.expanduser("~")):
                try:
                    subprocess.run(
                        ["gio", "set", str(desk_copy), "metadata::trusted", "true"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=2.0,
                    )
                except Exception:
                    pass

    if pathlib.Path.home() == pathlib.Path(os.path.expanduser("~")):
        for cmd in (
            ["gtk-update-icon-cache", "-f", "-t", str(pathlib.Path.home() / ".local" / "share" / "icons" / "hicolor")],
            ["update-desktop-database", str(apps_dir)],
        ):
            try:
                subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3.0)
            except Exception:
                pass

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
    # Windows PyInstaller GUI apps (console=False) leave stdout/stderr as None
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    from .cli import CLI_SUBCOMMANDS, run_cli

    if raw_argv and raw_argv[0] in CLI_SUBCOMMANDS:
        return run_cli(raw_argv)

    parser = argparse.ArgumentParser(
        description="AgentDock Visual Control Center",
        epilog=(
            "CLI subcommands:\n"
            "  config show|get|set   View or modify AgentDock configuration\n"
            "  status                Inspect MCP server & tunnel status\n"
            "  service <action>      Control start/stop/restart/restart-tunnel\n"
            "  docs [--sync]         Show or refresh local Agent & Clash docs"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--no-tray", action="store_true", help="Run headless control server without system tray")
    parser.add_argument("--no-open", action="store_true", help="Do not open dashboard window automatically on start")
    parser.add_argument("--install-desktop", action="store_true", help="Register desktop application menu entry (Linux)")
    parser.add_argument("--run-mcp-server", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--probe-qt-tray", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--relaunch-with-system-qt", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(raw_argv)

    if args.probe_qt_tray:
        return run_qt_probe()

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
    ensure_installed_docs()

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
        # Open /api/events streams must not keep the process alive on quit or self-update.
        timeout_graceful_shutdown=3,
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

    if args.no_tray:
        tray_backend, tray_reason = "none", "--no-tray"
    else:
        tray_backend, tray_reason = select_tray_backend(probe_qt=True)

    if tray_backend == "none":
        if not args.no_tray and (not IS_LINUX or os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            print(
                f"[AgentDock] warning: system tray unavailable ({tray_reason}); "
                f"continuing in web-only mode at {dashboard_url}",
                file=sys.stderr,
            )
            send_desktop_notification(
                "AgentDock 控制台已启动",
                "Web 控制面板已运行，但系统托盘初始化失败（如 Ubuntu X11 缺少 libxcb-cursor0）。",
            )
        else:
            print(f"AgentDock Control Center running at {dashboard_url} (headless mode)")
        try:
            while srv_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            _shutdown()
        return 0

    tray = TrayController(
        dashboard_url=dashboard_url,
        get_status=lambda: supervisor.probe_status(
            include_public=True, include_clash=False, public_max_age=120.0, include_activity=False
        ),
        on_action=lambda act: getattr(supervisor, act.replace("-", "_"))(),
        on_copy_endpoint=lambda which: supervisor.probe_status(include_public=False, include_clash=False)["endpoints"].get(f"{which}_mcp", ""),
        on_quit=_shutdown,
    )
    tray_ref[0] = tray
    try:
        return tray.run_blocking(backend=tray_backend)
    finally:
        _shutdown()
