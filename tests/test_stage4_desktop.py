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
from agentdock_desktop.tray import detect_tray_backend
from agentdock_desktop.web_api import create_control_app


class Stage4DesktopTests(unittest.TestCase):
    def test_detect_tray_backend_returns_known_type(self):
        b = detect_tray_backend()
        self.assertIn(b, ("qt", "pystray", "none"))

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
        with tempfile.TemporaryDirectory() as tmp:
            old_home = os.environ.get("HOME")
            try:
                os.environ["HOME"] = tmp
                p = install_linux_desktop_entry("/tmp/fake-python")
                self.assertTrue(p.is_file())
                txt = p.read_text(encoding="utf-8")
                self.assertIn("Name=AgentDock", txt)
                self.assertIn("Exec=/tmp/fake-python -m agentdock_desktop", txt)
                icon_path = pathlib.Path(tmp) / ".local/share/icons/hicolor/scalable/apps/agentdock.svg"
                self.assertTrue(icon_path.is_file())
            finally:
                if old_home is not None:
                    os.environ["HOME"] = old_home

    def test_live_control_plane_http_and_single_instance_probe(self):
        port = _find_free_port(28622)
        cfg = AgentDockConfig(onboarding_completed=False, ctrl_port=port, runtime_backend="managed")
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        app = create_control_app(sup)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        try:
            deadline = time.monotonic() + 5.0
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
