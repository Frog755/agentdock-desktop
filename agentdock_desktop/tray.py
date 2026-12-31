"""Cross-platform native system tray & desktop notification shell for AgentDock (zero Qt)."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import threading
import webbrowser
from typing import Any, Callable, Optional

from .platform_compat import IS_LINUX, IS_WINDOWS, find_chromium_app_browser, subprocess_kwargs
from .tray_icons import STATE_COLORS as _STATE_COLORS
from .tray_linux_sni import probe_linux_sni_tray, run_linux_sni_tray, sni_available
from .tray_win32 import probe_win32_tray, run_win32_tray

_BROWSER_NAMES = ("chrome", "google-chrome", "chromium", "msedge", "firefox", "brave", "vivaldi", "opera")
# (menu label, on_action name) for the restart entries shared by all tray backends.
_RESTART_ACTIONS = (
    ("一键重启隧道", "restart-tunnel"),
    ("重启 MCP Server", "restart-server"),
    ("全部重启", "restart"),
)


def _has_running_browser() -> bool:
    """Return True if a graphical browser process is currently open on Linux or Windows."""
    if IS_LINUX:
        proc_root = pathlib.Path("/proc")
        if proc_root.is_dir():
            for entry in proc_root.iterdir():
                if not entry.name.isdigit():
                    continue
                try:
                    comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
                except OSError:
                    continue
                if any(b in comm for b in _BROWSER_NAMES):
                    return True
        return False
    if IS_WINDOWS:
        try:
            r = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=2.0,
                **subprocess_kwargs(),
            )
            out = r.stdout.lower()
            return any(f"{name}.exe" in out for name in ("chrome", "msedge", "firefox", "brave", "opera"))
        except Exception:
            return False
    return False


def open_dashboard_window(url: str) -> bool:
    """Open Control Center in a new tab of an existing browser, or launch an app window if none open."""
    if _has_running_browser():
        try:
            if webbrowser.open_new_tab(url):
                return True
        except Exception:
            pass
    browser = find_chromium_app_browser()
    if browser:
        try:
            subprocess.Popen(
                [browser, f"--app={url}", "--window-size=1140,800"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **subprocess_kwargs(detached=True),
            )
            return True
        except Exception:
            pass
    try:
        return bool(webbrowser.open_new_tab(url))
    except Exception:
        return False


def send_desktop_notification(title: str, message: str, tray_obj: Any = None) -> None:
    """Deliver desktop notification via active tray object or OS fallback."""
    if tray_obj is not None:
        try:
            if hasattr(tray_obj, "notify"):
                tray_obj.notify(message, title=title)
                return
        except Exception:
            pass
    if IS_LINUX and shutil.which("notify-send"):
        try:
            subprocess.Popen(
                ["notify-send", "-a", "AgentDock", title, message],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            pass


def select_tray_backend(probe_qt: bool = False) -> tuple[str, str]:
    """Return (backend, reason) where backend is 'win32' | 'sni' | 'pystray' | 'none'.

    *probe_qt* is kept as an ignored legacy keyword argument for backwards compatibility.
    """
    _ = probe_qt
    if IS_WINDOWS:
        return "win32", ""
    if IS_LINUX:
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return "none", "no DISPLAY or WAYLAND_DISPLAY"
        ok, sni_reason = sni_available()
        if ok:
            return "sni", ""
        try:
            import pystray  # type: ignore  # noqa: F401
            from PIL import Image  # type: ignore  # noqa: F401
            return "pystray", sni_reason
        except ImportError:
            return "none", sni_reason or "no tray backend available"
    try:
        import pystray  # type: ignore  # noqa: F401
        from PIL import Image  # type: ignore  # noqa: F401
        return "pystray", ""
    except ImportError:
        return "none", "no tray backend available"


def run_tray_probe() -> int:
    """CLI entrypoint (--probe-tray-backend) verifying native tray icons and real backend event loop."""
    from .tray_icons import render_status_argb_be, render_status_bgra_premul

    for st in _STATE_COLORS:
        if len(render_status_argb_be(st, 32)) != 32 * 32 * 4:
            return 1
        if len(render_status_bgra_premul(st, 32)) != 32 * 32 * 4:
            return 1
    backend, reason = select_tray_backend()
    if backend == "win32":
        ok, detail = probe_win32_tray()
        if sys.stdout is not None:
            print(f"TRAY_BACKEND=win32 ({detail})", flush=True)
        return 0 if ok else 1
    if backend == "sni":
        ok, detail = probe_linux_sni_tray(_RESTART_ACTIONS)
        if sys.stdout is not None:
            print(f"TRAY_BACKEND=sni ({detail})", flush=True)
        return 0 if ok else 1
    if sys.stdout is not None:
        print(f"TRAY_BACKEND={backend}" + (f" ({reason})" if reason else ""), flush=True)
    return 0


class TrayController:
    """Cross-platform native tray controller communicating with local AgentDockSupervisor."""

    def __init__(
        self,
        dashboard_url: str,
        get_status: Callable[[], dict[str, Any]],
        on_action: Callable[[str], Any],
        on_copy_endpoint: Callable[[str], str],
        on_quit: Callable[[], None],
    ) -> None:
        self.dashboard_url = dashboard_url
        self.get_status = get_status
        self.on_action = on_action
        self.on_copy_endpoint = on_copy_endpoint
        self.on_quit = on_quit
        self._tray: Any = None
        self._notify_fn: Optional[Callable[[str, str], None]] = None
        self._quit_fn: Optional[Callable[[], None]] = None
        self._stop_flag = threading.Event()

    def notify(self, title: str, message: str) -> None:
        if self._notify_fn is not None:
            try:
                self._notify_fn(title, message)
                return
            except Exception:
                pass
        send_desktop_notification(title, message, self._tray)

    def _action_slot(self, action: str) -> Callable[..., None]:
        """Menu callback running on_action(action) on a daemon thread; ignores any backend callback args."""
        def _slot(*_args: Any) -> None:
            threading.Thread(target=self.on_action, args=(action,), daemon=True).start()
        return _slot

    def run_blocking(self, backend: Optional[str] = None) -> int:
        chosen = backend or select_tray_backend()[0]
        if chosen == "win32":
            return self._run_win32()
        if chosen == "sni":
            return self._run_sni()
        if chosen == "pystray":
            return self._run_pystray()
        while not self._stop_flag.wait(1.0):
            pass
        return 0

    def stop(self) -> None:
        self._stop_flag.set()
        if self._quit_fn is not None:
            try:
                self._quit_fn()
            except Exception:
                pass

    def _run_win32(self) -> int:
        return run_win32_tray(self, _RESTART_ACTIONS, open_dashboard_window)

    def _run_sni(self) -> int:
        return run_linux_sni_tray(self, _RESTART_ACTIONS, open_dashboard_window)

    def _run_pystray(self) -> int:
        import pystray  # type: ignore
        from PIL import Image, ImageDraw  # type: ignore

        def _pil_icon(state_key: str):
            img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
            draw = ImageDraw.Draw(img)
            color = _STATE_COLORS.get(state_key, "#94a3b8")
            draw.ellipse([4, 4, 60, 60], fill="#0f172a", outline=color, width=6)
            draw.ellipse([20, 20, 44, 44], fill=color)
            return img

        def _quit(icon, _item):
            self._stop_flag.set()
            self.on_quit()
            icon.stop()

        menu = pystray.Menu(
            pystray.MenuItem("打开控制台面板", lambda *_: open_dashboard_window(self.dashboard_url), default=True),
            *(pystray.MenuItem(label, self._action_slot(action)) for label, action in _RESTART_ACTIONS),
            pystray.MenuItem("退出托盘", _quit),
        )
        icon = pystray.Icon("AgentDock", _pil_icon("setup"), "AgentDock", menu)
        self._tray = icon
        self._quit_fn = icon.stop

        def _poller():
            while not self._stop_flag.wait(10.0):
                try:
                    snap = self.get_status()
                    icon.icon = _pil_icon(snap.get("overall", "setup"))
                    icon.title = f"AgentDock — {snap.get('headline', '')}"
                except Exception:
                    pass

        threading.Thread(target=_poller, daemon=True).start()
        icon.run()
        return 0
