"""Cross-platform system tray & desktop notification shell for AgentDock."""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import threading
import time
import webbrowser
from typing import Any, Callable, Optional

from .platform_compat import IS_LINUX, IS_WINDOWS, find_chromium_app_browser, subprocess_kwargs

_STATE_COLORS = {
    "green": "#22c55e",
    "yellow": "#f59e0b",
    "red": "#ef4444",
    "stopped": "#64748b",
    "setup": "#38bdf8",
}
_BROWSER_NAMES = ("chrome", "google-chrome", "chromium", "msedge", "firefox", "brave", "vivaldi", "opera")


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
            if hasattr(tray_obj, "showMessage"):
                tray_obj.showMessage(title, message)
                return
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


def _import_qt():
    for mod in ("PySide6", "PyQt5"):
        try:
            if mod == "PySide6":
                from PySide6 import QtCore, QtGui, QtWidgets  # type: ignore
                return mod, QtCore, QtGui, QtWidgets
            from PyQt5 import QtCore, QtGui, QtWidgets  # type: ignore
            return mod, QtCore, QtGui, QtWidgets
        except ImportError:
            continue
    return None, None, None, None


def detect_tray_backend() -> str:
    """Return available tray backend: 'qt' | 'pystray' | 'none'."""
    if IS_LINUX and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return "none"
    mod, *_ = _import_qt()
    if mod is not None:
        return "qt"
    try:
        import pystray  # type: ignore  # noqa: F401
        from PIL import Image  # type: ignore  # noqa: F401
        return "pystray"
    except ImportError:
        return "none"


class TrayController:
    """Cross-platform tray controller communicating with local AgentDockSupervisor."""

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
        self._stop_flag = threading.Event()

    def notify(self, title: str, message: str) -> None:
        if self._notify_fn is not None:
            try:
                self._notify_fn(title, message)
                return
            except Exception:
                pass
        send_desktop_notification(title, message, self._tray)

    def run_blocking(self) -> int:
        backend = detect_tray_backend()
        if backend == "qt":
            return self._run_qt()
        if backend == "pystray":
            return self._run_pystray()
        # Headless fallback: keep process alive until stopped
        while not self._stop_flag.wait(1.0):
            pass
        return 0

    def stop(self) -> None:
        self._stop_flag.set()
        if hasattr(self, "_quit_fn") and self._quit_fn is not None:
            try:
                self._quit_fn()
            except Exception:
                pass

    def _run_qt(self) -> int:
        mod, QtCore, QtGui, QtWidgets = _import_qt()
        assert QtWidgets is not None
        app = QtWidgets.QApplication.instance() or QtWidgets.QApplication(["AgentDock"])
        app.setQuitOnLastWindowClosed(False)

        if not QtWidgets.QSystemTrayIcon.isSystemTrayAvailable():
            while not self._stop_flag.wait(1.0):
                pass
            return 0

        def _make_icon(state_key: str) -> Any:
            color_hex = _STATE_COLORS.get(state_key, "#94a3b8")
            pix = QtGui.QPixmap(64, 64)
            pix.fill(QtCore.Qt.GlobalColor.transparent if mod == "PySide6" else QtCore.Qt.transparent)
            p = QtGui.QPainter(pix)
            hint = QtGui.QPainter.RenderHint.Antialiasing if mod == "PySide6" else QtGui.QPainter.Antialiasing
            p.setRenderHint(hint)
            p.setBrush(QtGui.QColor("#0f172a"))
            p.setPen(QtGui.QPen(QtGui.QColor(color_hex), 6))
            p.drawEllipse(6, 6, 52, 52)
            p.setBrush(QtGui.QColor(color_hex))
            no_pen = QtCore.Qt.PenStyle.NoPen if mod == "PySide6" else QtCore.Qt.NoPen
            p.setPen(no_pen)
            p.drawEllipse(20, 20, 24, 24)
            p.end()
            return QtGui.QIcon(pix)

        tray = QtWidgets.QSystemTrayIcon(_make_icon("setup"), app)
        self._tray = tray

        menu = QtWidgets.QMenu()
        act_status = menu.addAction("AgentDock: 初始化中...")
        act_status.setEnabled(False)
        menu.addSeparator()

        act_open = menu.addAction("打开控制台面板")
        act_open.triggered.connect(lambda: open_dashboard_window(self.dashboard_url))

        act_copy_pub = menu.addAction("复制公网 MCP 地址")
        def _copy_pub():
            val = self.on_copy_endpoint("public") or self.on_copy_endpoint("local")
            if val:
                app.clipboard().setText(val)
                self.notify("AgentDock", "已复制 MCP 接入地址到剪贴板")
            else:
                self.notify("AgentDock", "当前暂无可复制的 MCP 地址")
        act_copy_pub.triggered.connect(_copy_pub)

        menu.addSeparator()
        act_tun = menu.addAction("一键重启隧道")
        act_tun.triggered.connect(lambda: threading.Thread(target=self.on_action, args=("restart-tunnel",), daemon=True).start())

        act_srv = menu.addAction("重启 MCP Server")
        act_srv.triggered.connect(lambda: threading.Thread(target=self.on_action, args=("restart-server",), daemon=True).start())

        act_all = menu.addAction("全部重启")
        act_all.triggered.connect(lambda: threading.Thread(target=self.on_action, args=("restart",), daemon=True).start())

        menu.addSeparator()
        act_quit = menu.addAction("退出托盘")

        def _quit():
            self._stop_flag.set()
            self.on_quit()
            tray.hide()
            app.quit()

        act_quit.triggered.connect(_quit)
        tray.setContextMenu(menu)

        if mod == "PySide6":
            trigger_val = QtWidgets.QSystemTrayIcon.ActivationReason.Trigger
            msg_info = QtWidgets.QSystemTrayIcon.MessageIcon.Information
        else:
            trigger_val = QtWidgets.QSystemTrayIcon.Trigger
            msg_info = QtWidgets.QSystemTrayIcon.Information

        tray.activated.connect(lambda reason: open_dashboard_window(self.dashboard_url) if reason == trigger_val else None)

        class _Bridge(QtCore.QObject):
            sig_notify = QtCore.pyqtSignal(str, str) if mod == "PyQt5" else QtCore.Signal(str, str)
            sig_update = QtCore.pyqtSignal(str, str) if mod == "PyQt5" else QtCore.Signal(str, str)
            sig_quit = QtCore.pyqtSignal() if mod == "PyQt5" else QtCore.Signal()

        bridge = _Bridge()
        bridge.sig_notify.connect(lambda t, m: tray.showMessage(t, m, msg_info, 5000))
        bridge.sig_quit.connect(lambda: (tray.hide(), app.quit()))
        self._quit_fn = lambda: bridge.sig_quit.emit()

        def _apply_status(overall: str, headline: str):
            tray.setIcon(_make_icon(overall))
            tray.setToolTip(f"AgentDock — {headline}")
            act_status.setText(headline[:60])

        bridge.sig_update.connect(_apply_status)
        self._notify_fn = lambda t, m: bridge.sig_notify.emit(t, m)

        def _poller():
            while not self._stop_flag.is_set():
                try:
                    snap = self.get_status()
                    bridge.sig_update.emit(snap.get("overall", "setup"), snap.get("headline", ""))
                except Exception:
                    pass
                self._stop_flag.wait(5.0)

        threading.Thread(target=_poller, daemon=True).start()
        tray.show()
        return app.exec() if mod == "PySide6" else app.exec_()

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
            pystray.MenuItem("一键重启隧道", lambda *_: threading.Thread(target=self.on_action, args=("restart-tunnel",), daemon=True).start()),
            pystray.MenuItem("重启 MCP Server", lambda *_: threading.Thread(target=self.on_action, args=("restart-server",), daemon=True).start()),
            pystray.MenuItem("全部重启", lambda *_: threading.Thread(target=self.on_action, args=("restart",), daemon=True).start()),
            pystray.MenuItem("退出托盘", _quit),
        )
        icon = pystray.Icon("AgentDock", _pil_icon("setup"), "AgentDock", menu)
        self._tray = icon
        self._quit_fn = icon.stop

        def _poller():
            while not self._stop_flag.wait(5.0):
                try:
                    snap = self.get_status()
                    icon.icon = _pil_icon(snap.get("overall", "setup"))
                    icon.title = f"AgentDock — {snap.get('headline', '')}"
                except Exception:
                    pass

        threading.Thread(target=_poller, daemon=True).start()
        icon.run()
        return 0
