"""Stage 4 tests: desktop entry registration, tray detection, single-instance live HTTP server."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

import uvicorn

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop.app import _probe_existing_control_plane, install_linux_desktop_entry
from agentdock_desktop.config import AgentDockConfig
from agentdock_desktop.supervisor import AgentDockSupervisor, _find_free_port
from agentdock_desktop.tray import detect_tray_backend, select_tray_backend
from agentdock_desktop.web_api import create_control_app


class Stage4DesktopTests(unittest.TestCase):
    def test_detect_tray_backend_returns_known_type(self):
        b = detect_tray_backend()
        self.assertIn(b, ("qt", "pystray", "none"))

    def test_select_tray_backend_falls_back_when_qt_probe_aborts(self):
        from unittest import mock
        from agentdock_desktop import tray

        with mock.patch.dict(os.environ, {"DISPLAY": ":0"}, clear=False), \
             mock.patch.object(tray, "_import_qt", return_value=("PySide6", object(), object(), object())), \
             mock.patch.object(tray, "probe_qt_runtime", return_value=(False, "missing libxcb-cursor0")):
            backend, reason = select_tray_backend(probe_qt=True)
            self.assertIn(backend, ("pystray", "none"))
            self.assertIn("libxcb-cursor0", reason)

    def test_probe_qt_tray_cli_flag_dispatches_without_starting_server(self):
        from unittest import mock
        from agentdock_desktop import app as desktop_app

        with mock.patch.object(desktop_app, "run_qt_probe", return_value=0) as mock_probe, \
             mock.patch.object(desktop_app, "load_config") as mock_cfg:
            rc = desktop_app.main(["--probe-qt-tray"])
            self.assertEqual(rc, 0)
            mock_probe.assert_called_once()
            mock_cfg.assert_not_called()

    def test_open_dashboard_prefers_existing_browser_tab(self):
        from unittest import mock
        from agentdock_desktop import tray

        with mock.patch.object(tray, "_has_running_browser", return_value=True), \
             mock.patch("webbrowser.open_new_tab", return_value=True) as mock_tab, \
             mock.patch("subprocess.Popen") as mock_popen:
            self.assertTrue(tray.open_dashboard_window("http://127.0.0.1:18322/"))
            mock_tab.assert_called_once_with("http://127.0.0.1:18322/")
            mock_popen.assert_not_called()

    def test_linux_desktop_entry_generation_isolated_home(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            desk = pathlib.Path(tmp) / "Desktop"
            desk.mkdir()
            fake_appimage = pathlib.Path(tmp) / "AgentDock-x86_64.AppImage"
            fake_appimage.write_bytes(b"appimage")
            with mock.patch("pathlib.Path.home", return_value=pathlib.Path(tmp)):
                p = install_linux_desktop_entry("/tmp/fake-python")
                self.assertTrue(p.is_file())
                txt = p.read_text(encoding="utf-8")
                self.assertIn("Name=AgentDock", txt)
                self.assertIn("Exec=/tmp/fake-python -m agentdock_desktop", txt)
                icon_path = pathlib.Path(tmp) / ".local/share/icons/hicolor/scalable/apps/agentdock.svg"
                self.assertTrue(icon_path.is_file())
                self.assertTrue((desk / "AgentDock.desktop").is_file())

                with mock.patch.object(sys, "frozen", True, create=True), \
                     mock.patch.dict(os.environ, {"APPIMAGE": str(fake_appimage), "APPDIR": ""}):
                    p_ai = install_linux_desktop_entry(None)
                    txt_ai = p_ai.read_text(encoding="utf-8")
                    self.assertIn(f'Exec="{fake_appimage}"', txt_ai)
                    from agentdock_desktop import platform_compat
                    self.assertEqual(
                        platform_compat._default_launch_cmd("--no-open"),
                        f'"{fake_appimage}" --no-open',
                    )

    def test_windows_shortcut_command_generation_mocked(self):
        from unittest import mock
        from agentdock_desktop import platform_compat

        with tempfile.TemporaryDirectory() as tmp:
            desk = pathlib.Path(tmp) / "Desktop"
            desk.mkdir()
            appdata = pathlib.Path(tmp) / "AppData"
            appdata.mkdir()
            fake_run = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
            with mock.patch.object(platform_compat, "IS_WINDOWS", True), \
                 mock.patch.dict(os.environ, {"USERPROFILE": tmp, "APPDATA": str(appdata)}), \
                 mock.patch("subprocess.run", fake_run):
                ok, _msg, created = platform_compat.install_windows_shortcuts(target_exe="C:\\Apps\\AgentDock.exe")
                self.assertTrue(ok)
                self.assertEqual(len(created), 2)
                self.assertIn("AgentDock.lnk", created[0])
                cmd_str = " ".join(fake_run.call_args[0][0])
                self.assertIn("CreateShortcut", cmd_str)
                self.assertIn("AgentDock.lnk", cmd_str)

    def test_live_control_plane_http_and_single_instance_probe(self):
        port = _find_free_port(28622)
        cfg = AgentDockConfig(onboarding_completed=False, ctrl_port=port, runtime_backend="managed")
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        app = create_control_app(sup)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        try:
            deadline = time.monotonic() + 10.0
            ok = False
            while time.monotonic() < deadline:
                if _probe_existing_control_plane(port):
                    ok = True
                    break
                time.sleep(0.1)
            self.assertTrue(ok, "Control plane failed single-instance probe")
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(f"http://127.0.0.1:{port}/", timeout=2.0) as r:
                self.assertEqual(r.status, 200)
                html = r.read().decode("utf-8")
                self.assertIn("AgentDock Control Center", html)
        finally:
            server.should_exit = True
            t.join(timeout=3.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
