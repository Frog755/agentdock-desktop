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
    # An installed wheel owns its server. A sibling site-packages/scripts
    # directory can belong to an unrelated distribution.
    pkg_srv = pathlib.Path(__file__).resolve().parent / "_server" / "server.py"
    if not getattr(sys, "frozen", False) and pkg_srv.is_file():
        return pkg_srv
    return repo_root() / "scripts" / "server.py"


def _app_dir(env_key: str, dir_fn) -> pathlib.Path:
    """Return (and create) the directory named by *env_key*, else the platformdirs default from *dir_fn*."""
    override = os.environ.get(env_key, "").strip()
    if override:
        p = pathlib.Path(override).expanduser()
    else:
        p = pathlib.Path(dir_fn(APP_NAME, appauthor=False))
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_config_dir() -> pathlib.Path:
    """Return cross-platform config directory (~/.config/agentdock or %APPDATA%\\agentdock)."""
    return _app_dir("AGENTDOCK_CONFIG_DIR", user_config_dir)


def get_data_dir() -> pathlib.Path:
    """Return cross-platform data directory (logs, memory, backups)."""
    return _app_dir("AGENTDOCK_DATA_DIR", user_data_dir)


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


class ChildJobHandle:
    """Windows Job Object (KILL_ON_JOB_CLOSE) lifetime guard; no-op on non-Windows."""

    def __init__(self, handle: int = 0) -> None:
        self._handle = int(handle or 0)

    @property
    def active(self) -> bool:
        return self._handle != 0

    def close(self) -> None:
        h = self._handle
        if not h:
            return
        self._handle = 0
        if IS_WINDOWS:
            try:
                import ctypes
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(h))
            except Exception:
                pass


def bind_child_job_with_error(pid: int, *, allow_breakaway: bool = False) -> tuple[ChildJobHandle, str]:
    """Bind *pid* to a Windows Job Object with KILL_ON_JOB_CLOSE; returns (handle, error_detail)."""
    if not IS_WINDOWS or pid <= 0:
        return ChildJobHandle(0), ""
    try:
        import ctypes
        from ctypes import wintypes

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = ctypes.c_void_p
        kernel32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = wintypes.BOOL

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return ChildJobHandle(0), f"CreateJobObjectW error={ctypes.get_last_error()}"

        JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
        JobObjectExtendedLimitInformation = 9
        PROCESS_TERMINATE = 0x0001
        PROCESS_SET_QUOTA = 0x0100

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if allow_breakaway:
            flags |= JOB_OBJECT_LIMIT_BREAKAWAY_OK
        info.BasicLimitInformation.LimitFlags = flags

        if not kernel32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info),
        ):
            err = ctypes.get_last_error()
            kernel32.CloseHandle(job)
            return ChildJobHandle(0), f"SetInformationJobObject error={err}"

        proc = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
        if not proc:
            err = ctypes.get_last_error()
            kernel32.CloseHandle(job)
            return ChildJobHandle(0), f"OpenProcess error={err}"
        try:
            if not kernel32.AssignProcessToJobObject(job, proc):
                err = ctypes.get_last_error()
                kernel32.CloseHandle(job)
                return ChildJobHandle(0), f"AssignProcessToJobObject error={err}"
        finally:
            kernel32.CloseHandle(proc)

        return ChildJobHandle(int(job)), ""
    except Exception as exc:
        return ChildJobHandle(0), f"{type(exc).__name__}: {exc}"


def bind_child_job(pid: int, *, allow_breakaway: bool = False) -> ChildJobHandle:
    """Bind *pid* to a Windows Job Object with KILL_ON_JOB_CLOSE so orphans cannot survive parent crashes."""
    handle, _err = bind_child_job_with_error(pid, allow_breakaway=allow_breakaway)
    return handle


def kill_single_process(pid: int, force: bool = False, timeout: float = 3.0) -> None:
    """Terminate only *pid* (without /T tree walk on Windows) so breakaway background tasks survive."""
    if pid <= 0:
        return
    if IS_WINDOWS:
        args = ["taskkill", "/PID", str(pid)]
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
        os.kill(pid, sig)
    except OSError:
        pass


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


def find_powershell() -> str:
    """Return the PowerShell executable to run helper scripts with (pwsh preferred)."""
    return shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"


def ps_quote(val: str) -> str:
    """Return *val* as a single-quoted PowerShell string literal."""
    return "'" + val.replace("'", "''") + "'"


@dataclass(frozen=True)
class CloudflaredSpec:
    url: str
    filename: str
    archive_type: str  # "binary" | "tgz"


_CLOUDFLARED_ARCH = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "i386": "386",
    "i686": "386",
    "x86": "386",
}


def cloudflared_download_spec() -> CloudflaredSpec:
    """Return official Cloudflare cloudflared release download info for current OS/arch."""
    arch = _CLOUDFLARED_ARCH.get(platform.machine().lower(), "amd64")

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


def _systemctl_ok(*args: str) -> bool:
    """Run `systemctl --user <args>` quietly; True only if it exits 0."""
    try:
        r = subprocess.run(
            ["systemctl", "--user", *args],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
        )
        return r.returncode == 0
    except Exception:
        return False


def systemd_available() -> bool:
    """Return True on Linux when systemd --user is reachable."""
    if not IS_LINUX or not shutil.which("systemctl"):
        return False
    return _systemctl_ok("show-environment")


def has_agentdock_systemd() -> bool:
    """Return True if agentdock-server.service is installed under systemd --user."""
    return systemd_available() and _systemctl_ok("cat", "agentdock-server.service")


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
    """Return outer AppImage path if running inside an AppImage mount."""
    if not getattr(sys, "frozen", False):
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


def install_windows_shortcuts(target_exe: Optional[str] = None) -> tuple[bool, str, list[str]]:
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
    desktop_dir = pathlib.Path(os.environ.get("USERPROFILE", str(pathlib.Path.home()))) / "Desktop"
    if desktop_dir.is_dir():
        targets.append(desktop_dir / "AgentDock.lnk")
    appdata = os.environ.get("APPDATA", "")
    if appdata:
        sm_dir = pathlib.Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
        sm_dir.mkdir(parents=True, exist_ok=True)
        targets.append(sm_dir / "AgentDock.lnk")

    if not targets:
        return False, "未找到桌面或开始菜单目录", []

    ps_lines = ["$ws = New-Object -ComObject WScript.Shell"]
    for lnk in targets:
        ps_lines.extend([
            f"$s = $ws.CreateShortcut({ps_quote(str(lnk))})",
            f"$s.TargetPath = {ps_quote(target_path)}",
            f"$s.Arguments = {ps_quote(args)}",
            f"$s.WorkingDirectory = {ps_quote(work_dir)}",
            f"$s.IconLocation = {ps_quote(icon_loc)}",
            "$s.Description = 'AgentDock MCP Control Center'",
            "$s.Save()",
        ])
        created.append(str(lnk))

    pwsh = find_powershell()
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


def set_autostart(enabled: bool) -> tuple[bool, str]:
    """Enable or disable desktop login autostart across Windows and Linux."""
    if IS_WINDOWS:
        try:
            import winreg  # type: ignore

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE) as key:
                if enabled:
                    cmd = _default_launch_cmd("--no-open")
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
    cmd = _default_launch_cmd("--no-open")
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
