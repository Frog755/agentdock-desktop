"""Cross-platform OS helpers for AgentDock Desktop (Windows & Linux)."""

from __future__ import annotations

import os
import pathlib
import platform
import shutil
import signal
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

from platformdirs import user_config_dir, user_data_dir

IS_WINDOWS: bool = sys.platform == "win32"
IS_LINUX: bool = sys.platform.startswith("linux")
IS_MAC: bool = sys.platform == "darwin"

APP_NAME = "agentdock"


def repo_root() -> pathlib.Path:
    """Return repository root (or PyInstaller bundle root) containing scripts/server.py."""
    meipass = getattr(sys, "_MEIPASS", None)
    if getattr(sys, "frozen", False) and meipass:
        return pathlib.Path(meipass)
    return pathlib.Path(__file__).resolve().parent.parent


def server_script_path() -> pathlib.Path:
    """Return path to scripts/server.py (repo/PyInstaller or wheel-bundled fallback)."""
    repo_srv = repo_root() / "scripts" / "server.py"
    if repo_srv.is_file():
        return repo_srv
    pkg_srv = pathlib.Path(__file__).resolve().parent / "_server" / "server.py"
    if pkg_srv.is_file():
        return pkg_srv
    return repo_srv


def get_config_dir() -> pathlib.Path:
    """Return cross-platform config directory (~/.config/agentdock or %APPDATA%\\agentdock)."""
    override = os.environ.get("AGENTDOCK_CONFIG_DIR", "").strip()
    if override:
        p = pathlib.Path(override).expanduser()
    else:
        p = pathlib.Path(user_config_dir(APP_NAME, appauthor=False))
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_data_dir() -> pathlib.Path:
    """Return cross-platform data directory (logs, memory, backups)."""
    override = os.environ.get("AGENTDOCK_DATA_DIR", "").strip()
    if override:
        p = pathlib.Path(override).expanduser()
    else:
        p = pathlib.Path(user_data_dir(APP_NAME, appauthor=False))
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_bin_dir() -> pathlib.Path:
    """Return directory for downloaded helper binaries such as cloudflared."""
    d = get_data_dir() / "bin"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_default_workspace() -> pathlib.Path:
    """Pick a sensible initial workspace folder across Windows and Linux."""
    home = pathlib.Path.home()
    for candidate in (
        home / "ai_workspace" / "gpt_workspace",
        home / "ai_workspace",
        home / "workspace",
    ):
        if candidate.is_dir():
            return candidate.resolve()
    return home.resolve()


def subprocess_kwargs(detached: bool = False) -> dict:
    """Return cross-platform subprocess.Popen kwargs without visible console windows."""
    if IS_WINDOWS:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        if detached:
            flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        return {"creationflags": flags}
    return {"start_new_session": True}


def kill_process_tree(pid: int, force: bool = False, timeout: float = 3.0) -> None:
    """Terminate a child process tree gracefully, then force-kill if needed."""
    if pid <= 0:
        return
    if IS_WINDOWS:
        args = ["taskkill", "/T", "/PID", str(pid)]
        if force:
            args.insert(1, "/F")
        try:
            subprocess.run(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=max(2.0, timeout),
                **subprocess_kwargs(),
            )
        except Exception:
            pass
        return

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        return
    except PermissionError:
        try:
            os.kill(pid, sig)
        except OSError:
            pass
    except OSError:
        pass


def detect_shell() -> list[str]:
    """Return preferred command shell prefix for the current OS."""
    if IS_WINDOWS:
        pwsh = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
        return [pwsh, "-NoProfile", "-Command"]
    bash = shutil.which("bash") or "/bin/bash"
    return [bash, "-c"]


@dataclass(frozen=True)
class CloudflaredSpec:
    url: str
    filename: str
    archive_type: str  # "binary" | "tgz"


def cloudflared_download_spec() -> CloudflaredSpec:
    """Return official Cloudflare cloudflared release download info for current OS/arch."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "amd64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    elif machine in ("i386", "i686", "x86"):
        arch = "386"
    else:
        arch = "amd64"

    base = "https://github.com/cloudflare/cloudflared/releases/latest/download"
    if IS_WINDOWS:
        return CloudflaredSpec(
            url=f"{base}/cloudflared-windows-{arch}.exe",
            filename="cloudflared.exe",
            archive_type="binary",
        )
    if IS_MAC:
        return CloudflaredSpec(
            url=f"{base}/cloudflared-darwin-{arch}.tgz",
            filename="cloudflared",
            archive_type="tgz",
        )
    return CloudflaredSpec(
        url=f"{base}/cloudflared-linux-{arch}",
        filename="cloudflared",
        archive_type="binary",
    )


def find_cloudflared() -> Optional[pathlib.Path]:
    """Locate cloudflared binary in managed bin dir, ~/.local/bin, or PATH."""
    exe_name = "cloudflared.exe" if IS_WINDOWS else "cloudflared"
    candidates = [
        get_bin_dir() / exe_name,
        pathlib.Path.home() / ".local" / "bin" / exe_name,
    ]
    for c in candidates:
        if c.is_file():
            return c
    hit = shutil.which("cloudflared")
    return pathlib.Path(hit) if hit else None


def systemd_available() -> bool:
    """Return True on Linux when systemd --user is reachable."""
    if not IS_LINUX or not shutil.which("systemctl"):
        return False
    try:
        r = subprocess.run(
            ["systemctl", "--user", "show-environment"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        return r.returncode == 0
    except Exception:
        return False


def has_agentdock_systemd() -> bool:
    """Return True if agentdock-server.service is installed under systemd --user."""
    if not systemd_available():
        return False
    try:
        r = subprocess.run(
            ["systemctl", "--user", "cat", "agentdock-server.service"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        return r.returncode == 0
    except Exception:
        return False


def find_chromium_app_browser() -> Optional[str]:
    """Find Chrome/Edge/Chromium binary for --app independent window launch."""
    if IS_WINDOWS:
        candidates = [
            shutil.which("msedge"),
            shutil.which("chrome"),
            str(pathlib.Path(os.environ.get("PROGRAMFILES(X86)", "")) / "Microsoft/Edge/Application/msedge.exe"),
            str(pathlib.Path(os.environ.get("PROGRAMFILES", "")) / "Google/Chrome/Application/chrome.exe"),
            str(pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "Google/Chrome/Application/chrome.exe"),
        ]
    else:
        candidates = [
            shutil.which("google-chrome"),
            shutil.which("chromium"),
            shutil.which("chromium-browser"),
            shutil.which("microsoft-edge"),
        ]
    for c in candidates:
        if c and pathlib.Path(c).is_file():
            return str(c)
    return None


def autostart_entry_path() -> Optional[pathlib.Path]:
    """Return XDG autostart .desktop path on Linux (None on Windows where HKCU Run is used)."""
    if IS_LINUX:
        return pathlib.Path.home() / ".config" / "autostart" / "agentdock-desktop.desktop"
    return None


def is_autostart_enabled() -> bool:
    """Check whether AgentDock Desktop autostart is currently enabled."""
    if IS_WINDOWS:
        try:
            import winreg  # type: ignore

            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                0,
                winreg.KEY_READ,
            ) as key:
                winreg.QueryValueEx(key, "AgentDockDesktop")
                return True
        except Exception:
            return False
    p = autostart_entry_path()
    return bool(p and p.is_file())


def _own_appimage_path() -> Optional[str]:
    """Return outer AppImage path if running inside our own Linux AppImage mount."""
    if not IS_LINUX or not getattr(sys, "frozen", False):
        return None
    appimage = os.environ.get("APPIMAGE", "").strip()
    appdir = os.environ.get("APPDIR", "").strip()
    if not appimage or not pathlib.Path(appimage).is_file():
        return None
    if appdir:
        try:
            if not pathlib.Path(sys.executable).resolve().is_relative_to(pathlib.Path(appdir).resolve()):
                return None
        except Exception:
            return None
    return appimage


def _default_launch_cmd(extra_args: str = "") -> str:
    """Return OS-appropriate command to launch AgentDock Desktop (AppImage, frozen, or source)."""
    suffix = f" {extra_args.strip()}" if extra_args.strip() else ""
    appimage = _own_appimage_path()
    if appimage:
        return f'"{appimage}"{suffix}'
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"{suffix}'
    return f'"{sys.executable}" -m agentdock_desktop{suffix}'


def install_windows_shortcuts(
    target_exe: Optional[str] = None,
    create_desktop: bool = True,
    create_start_menu: bool = True,
) -> tuple[bool, str, list[str]]:
    """Create Desktop and Start Menu .lnk shortcuts on Windows via WScript.Shell."""
    if not IS_WINDOWS:
        return False, "Windows shortcuts are only supported on Windows", []

    frozen = bool(getattr(sys, "frozen", False))
    exe = target_exe or sys.executable
    if frozen:
        target_path = exe
        args = ""
        work_dir = str(pathlib.Path(exe).resolve().parent)
        icon_loc = f"{exe},0"
    else:
        pyw = pathlib.Path(exe).with_name("pythonw.exe")
        target_path = str(pyw) if pyw.is_file() else exe
        args = "-m agentdock_desktop"
        work_dir = str(repo_root())
        ico_file = pathlib.Path(__file__).resolve().parent / "assets" / "agentdock.ico"
        icon_loc = str(ico_file) if ico_file.is_file() else f"{target_path},0"

    created: list[str] = []
    targets: list[pathlib.Path] = []
    if create_desktop:
        desktop_dir = pathlib.Path(os.environ.get("USERPROFILE", str(pathlib.Path.home()))) / "Desktop"
        if desktop_dir.is_dir():
            targets.append(desktop_dir / "AgentDock.lnk")
    if create_start_menu:
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            sm_dir = pathlib.Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
            sm_dir.mkdir(parents=True, exist_ok=True)
            targets.append(sm_dir / "AgentDock.lnk")

    if not targets:
        return False, "未找到桌面或开始菜单目录", []

    def _ps_esc(val: str) -> str:
        return val.replace("'", "''")

    ps_lines = ["$ws = New-Object -ComObject WScript.Shell"]
    for lnk in targets:
        ps_lines.extend([
            f"$s = $ws.CreateShortcut('{_ps_esc(str(lnk))}')",
            f"$s.TargetPath = '{_ps_esc(target_path)}'",
            f"$s.Arguments = '{_ps_esc(args)}'",
            f"$s.WorkingDirectory = '{_ps_esc(work_dir)}'",
            f"$s.IconLocation = '{_ps_esc(icon_loc)}'",
            "$s.Description = 'AgentDock MCP Control Center'",
            "$s.Save()",
        ])
        created.append(str(lnk))

    pwsh = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
    try:
        r = subprocess.run(
            [pwsh, "-NoProfile", "-Command", "; ".join(ps_lines)],
            capture_output=True,
            text=True,
            timeout=15.0,
            **subprocess_kwargs(),
        )
        if r.returncode != 0:
            return False, (r.stderr or r.stdout or "PowerShell shortcut creation failed").strip(), []
        return True, f"已创建快捷方式: {', '.join(created)}", created
    except Exception as exc:
        return False, f"创建快捷方式失败: {exc}", []


def has_windows_desktop_shortcut() -> bool:
    if not IS_WINDOWS:
        return False
    desktop_dir = pathlib.Path(os.environ.get("USERPROFILE", str(pathlib.Path.home()))) / "Desktop"
    return (desktop_dir / "AgentDock.lnk").is_file()


def set_autostart(enabled: bool, exec_command: Optional[str] = None) -> tuple[bool, str]:
    """Enable or disable desktop login autostart across Windows and Linux."""
    if IS_WINDOWS:
        try:
            import winreg  # type: ignore

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                if enabled:
                    cmd = exec_command or _default_launch_cmd("--no-open")
                    winreg.SetValueEx(key, "AgentDockDesktop", 0, winreg.REG_SZ, cmd)
                else:
                    try:
                        winreg.DeleteValue(key, "AgentDockDesktop")
                    except FileNotFoundError:
                        pass
            return True, "updated Windows HKCU Run entry"
        except Exception as exc:
            return False, f"Windows autostart failed: {exc}"

    p = autostart_entry_path()
    if not p:
        return False, "autostart unsupported on this platform"
    if not enabled:
        if p.exists():
            p.unlink()
        return True, "removed autostart desktop entry"

    p.parent.mkdir(parents=True, exist_ok=True)
    cmd = exec_command or _default_launch_cmd("--no-open")
    content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Version=1.0\n"
        "Name=AgentDock\n"
        "Comment=AgentDock MCP & Tunnel Control Center\n"
        f"Exec={cmd}\n"
        "Terminal=false\n"
        "Categories=Utility;Development;\n"
        "X-GNOME-Autostart-enabled=true\n"
    )
    p.write_text(content, encoding="utf-8")
    return True, f"wrote {p}"
