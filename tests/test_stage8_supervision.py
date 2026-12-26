"""Stage 8 tests: restart backoff, alert de-duplication, conditions, and verified cloudflared install."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop import supervisor as sup_mod
from agentdock_desktop.config import AgentDockConfig
from agentdock_desktop.supervisor import AgentDockSupervisor, _Restarter, _find_free_port


def _cfg(**kw) -> AgentDockConfig:
    base = dict(onboarding_completed=True, secret="Stage8SecretValue123", port=_find_free_port(29322),
                tunnel_mode="off", runtime_backend="managed", clash_enabled=False)
    base.update(kw)
    return AgentDockConfig(**base)


class _Health(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok": true, "service": "agentdock-mcp", "pid": 4242}' if self.path == "/healthz" else b'{"ok": true, "clients": []}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        return


class RestarterTests(unittest.TestCase):
    def test_backoff_sequence_cap_and_reset(self):
        r = _Restarter()
        delays = []
        for _ in range(8):
            r.record_start(1000.0)
            r.record_exit(1001.0)
            delays.append(round(r.next_at - 1001.0))
        self.assertEqual(delays, [0, 10, 20, 40, 80, 160, 300, 300])
        self.assertTrue(r.view(1001.0)["crashloop"])
        r.record_start(2000.0)
        r.record_exit(2000.0 + 601.0)  # ran >10 min: count starts over
        self.assertEqual(r.failures, 1)
        self.assertEqual(r.next_at, 2601.0)


class ReconcileTests(unittest.TestCase):
    def _crashing_supervisor(self, alerts: list):
        sup = AgentDockSupervisor(_cfg(), on_alert=lambda *a: alerts.append(a), enable_watchdog_loop=False)
        sup._wanted_running = True

        def fake_start():
            with sup._lock:
                sup._server_proc = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(3)"],
                                                    stdout=subprocess.PIPE, text=True)
                sup._restart["server"].record_start(time.monotonic())
            sup._server_proc.wait(timeout=10)
            return True, "started"

        sup._start_managed_server = fake_start
        return sup

    def test_crash_loop_backs_off_and_alerts_twice(self):
        alerts: list = []
        sup = self._crashing_supervisor(alerts)
        try:
            r = sup._restart["server"]
            for _ in range(20):
                if r.failures >= 6:
                    break
                sup._reconcile()      # reap the previous exit, then restart once the delay allows it
                r.next_at = 0.0       # pretend the backoff delay elapsed
            self.assertEqual(r.failures, 6)
            levels = [a[0] for a in alerts]
            self.assertEqual(levels, ["warn", "error"], alerts)
            self.assertIn("反复失败", alerts[1][1])
            snap = sup.probe_status(include_public=False, include_clash=False, include_activity=False)
            self.assertEqual(snap["overall"], "red")
            server_cond = next(c for c in snap["conditions"] if c["type"] == "ServerReady")
            self.assertEqual(server_cond["reason"], "CrashLoopBackOff")
            self.assertEqual(snap["server"]["restarts"], 6)
        finally:
            sup._wanted_running = False
            sup.close()

    def test_backoff_blocks_restart_until_due(self):
        alerts: list = []
        sup = self._crashing_supervisor(alerts)
        try:
            sup._reconcile()          # start #1 (exits immediately)
            sup._reconcile()          # reap -> failures=1, immediate restart allowed -> start #2
            sup._reconcile()          # reap -> failures=2, next retry in 10s
            started = []
            sup._start_managed_server = lambda: (started.append(1), (True, "x"))[1]
            sup._reconcile()
            self.assertEqual(started, [], "restart must wait for the backoff delay")
            self.assertGreaterEqual(sup._restart["server"].view(time.monotonic())["retry_in"], 9)
        finally:
            sup._wanted_running = False
            sup.close()

    def test_port_served_elsewhere_is_not_a_failure(self):
        cfg = _cfg()
        srv = HTTPServer(("127.0.0.1", cfg.port), _Health)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        alerts: list = []
        sup = AgentDockSupervisor(cfg, on_alert=lambda *a: alerts.append(a), enable_watchdog_loop=False)
        try:
            sup._wanted_running = True
            sup._server_proc = subprocess.Popen([sys.executable, "-c", "pass"], stdout=subprocess.PIPE, text=True)
            sup._server_proc.wait(timeout=10)
            sup._reconcile()
            self.assertEqual(sup._restart["server"].failures, 0)
            self.assertEqual(alerts, [])
        finally:
            sup._wanted_running = False
            sup.close()
            srv.shutdown()
            srv.server_close()


class ConditionTests(unittest.TestCase):
    def test_server_condition_since_only_moves_on_transition(self):
        cfg = _cfg()
        srv = HTTPServer(("127.0.0.1", cfg.port), _Health)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        try:
            a = sup.probe_status(include_public=False, include_clash=False)
            time.sleep(0.05)
            b = sup.probe_status(include_public=False, include_clash=False)
            ca = next(c for c in a["conditions"] if c["type"] == "ServerReady")
            cb = next(c for c in b["conditions"] if c["type"] == "ServerReady")
            self.assertEqual((ca["status"], ca["reason"]), ("True", "Healthy"))
            self.assertEqual(ca["since"], cb["since"])
            self.assertEqual(a["overall"], "green")
        finally:
            srv.shutdown()
            srv.server_close()
        c = sup.probe_status(include_public=False, include_clash=False)
        cc = next(x for x in c["conditions"] if x["type"] == "ServerReady")
        self.assertEqual(cc["status"], "False")
        self.assertGreater(cc["since"], ca["since"])

    def test_missing_cloudflared_names_the_cause(self):
        sup = AgentDockSupervisor(_cfg(tunnel_mode="quick"), enable_watchdog_loop=False)
        with mock.patch.object(sup_mod, "_http_get_json", return_value=(200, {"ok": True, "service": "agentdock-mcp", "pid": 1}, 1.0)), \
             mock.patch.object(sup_mod, "find_cloudflared", return_value=None):
            snap = sup.probe_status(include_public=True, include_clash=False, include_activity=False)
        self.assertEqual(snap["overall"], "red")
        self.assertEqual(snap["headline"], "未安装 cloudflared（仅本机可用）")
        tun = next(c for c in snap["conditions"] if c["type"] == "TunnelConnected")
        self.assertEqual(tun["reason"], "CloudflaredMissing")

    def test_connecting_tunnel_is_yellow_not_red(self):
        sup = AgentDockSupervisor(_cfg(tunnel_mode="named_config", public_domain="x.example.com"), enable_watchdog_loop=False)
        proc = mock.Mock()
        proc.poll.return_value = None
        sup._tunnel_proc = proc
        with mock.patch.object(sup_mod, "_http_get_json", return_value=(200, {"ok": True, "service": "agentdock-mcp", "pid": 1}, 1.0)), \
             mock.patch.object(sup, "_probe_cloudflared_metrics", return_value=(0, [])):
            snap = sup.probe_status(include_public=True, include_clash=False, public_max_age=60.0, include_activity=False)
        self.assertEqual((snap["overall"], snap["headline"]), ("yellow", "隧道正在建立连接..."))

    def test_wait_change_wakes_on_notify(self):
        sup = AgentDockSupervisor(_cfg(), enable_watchdog_loop=False)
        v0 = sup.wait_change(-1, 0.01)
        threading.Timer(0.1, sup._notify_change).start()
        t0 = time.monotonic()
        v1 = sup.wait_change(v0, 5.0)
        self.assertNotEqual(v0, v1)
        self.assertLess(time.monotonic() - t0, 2.0)


class HealthAlertTests(unittest.TestCase):
    def test_red_alert_is_debounced_and_recovery_reported_once(self):
        alerts: list = []
        sup = AgentDockSupervisor(_cfg(), on_alert=lambda *a: alerts.append(a), enable_watchdog_loop=False)
        states = iter(["red", "red", "red", "green", "green"])
        with mock.patch.object(sup, "probe_status", side_effect=lambda **kw: {"overall": next(states), "headline": "h"}):
            for _ in range(5):
                sup._evaluate_health()
        self.assertEqual([a[0] for a in alerts], ["error", "info"])

    def test_component_alert_suppresses_duplicate_red_alert(self):
        alerts: list = []
        sup = AgentDockSupervisor(_cfg(), on_alert=lambda *a: alerts.append(a), enable_watchdog_loop=False)
        sup._restart["server"].record_exit(time.monotonic())
        sup._component_down("server", "进程退出")
        with mock.patch.object(sup, "probe_status", return_value={"overall": "red", "headline": "h"}):
            sup._evaluate_health()
            sup._evaluate_health()
        self.assertEqual([a[0] for a in alerts], ["warn"])


class CloudflaredInstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self._env = mock.patch.dict(os.environ, {"AGENTDOCK_DATA_DIR": self.tmp.name})
        self._env.start()
        self.sup = AgentDockSupervisor(_cfg(), enable_watchdog_loop=False)
        self.payload = b"#!/bin/sh\necho cloudflared\n"
        self.good_sha = hashlib.sha256(self.payload).hexdigest()

    def tearDown(self):
        self._env.stop()
        self.tmp.cleanup()

    def _fake_download(self, url, dest, timeout=120.0, on_progress=None):
        pathlib.Path(dest).write_bytes(self.payload)

    def _install(self, sha: str):
        spec = sup_mod.cloudflared_download_spec()
        with mock.patch.object(sup_mod, "find_cloudflared", return_value=None), \
             mock.patch.object(sup_mod, "cloudflared_download_spec",
                               return_value=type(spec)(url="https://x/cloudflared-linux-amd64", filename="cloudflared", archive_type="binary")), \
             mock.patch.object(sup_mod, "_cloudflared_release_pin", return_value=("https://x/pinned", sha)), \
             mock.patch("agentdock_desktop.updater.download_file", side_effect=self._fake_download):
            return self.sup.install_cloudflared()

    def test_checksum_mismatch_is_rejected(self):
        ok, msg = self._install("0" * 64)
        self.assertFalse(ok)
        self.assertIn("SHA256", msg)
        self.assertFalse((pathlib.Path(self.tmp.name) / "bin" / "cloudflared").exists())

    def test_verified_install(self):
        ok, msg = self._install(self.good_sha)
        self.assertTrue(ok, msg)
        self.assertIn("SHA256 已校验", msg)
        dest = pathlib.Path(self.tmp.name) / "bin" / "cloudflared"
        self.assertEqual(dest.read_bytes(), self.payload)
        if os.name == "posix":
            self.assertTrue(os.access(dest, os.X_OK))
        self.assertEqual([p.name for p in dest.parent.iterdir()], ["cloudflared"])  # no temp leftovers

    def test_release_pin_parses_digest_and_body(self):
        def fake_urlopen(release):
            resp = mock.MagicMock()
            resp.__enter__.return_value = io.BytesIO(json.dumps(release).encode())
            return lambda *a, **k: resp

        sha = "a" * 64
        with_digest = {"assets": [{"name": "cloudflared-linux-amd64", "digest": f"sha256:{sha}",
                                   "browser_download_url": "https://dl/v1/cloudflared-linux-amd64"}]}
        with mock.patch("urllib.request.urlopen", fake_urlopen(with_digest)):
            self.assertEqual(sup_mod._cloudflared_release_pin("cloudflared-linux-amd64"),
                             ("https://dl/v1/cloudflared-linux-amd64", sha))
        body_only = {"body": f"SHA256 Checksums:\n```\ncloudflared-linux-amd64: {sha.upper()}\n```",
                     "assets": [{"name": "cloudflared-linux-amd64", "browser_download_url": "https://dl/v2/a"}]}
        with mock.patch("urllib.request.urlopen", fake_urlopen(body_only)):
            self.assertEqual(sup_mod._cloudflared_release_pin("cloudflared-linux-amd64"), ("https://dl/v2/a", sha))
        with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
            self.assertEqual(sup_mod._cloudflared_release_pin("cloudflared-linux-amd64"), ("", ""))




class EdgeLossTests(unittest.TestCase):
    def _sup(self, mode: str, alerts: list):
        sup = AgentDockSupervisor(_cfg(tunnel_mode=mode, tunnel_token="t" * 40), on_alert=lambda *a: alerts.append(a),
                                  enable_watchdog_loop=False)
        sup._wanted_running = True
        sup._stop_managed_proc = mock.Mock()
        return sup

    def _snap(self, ready):
        return {"tunnel": {"running": True, "ready_connections": ready}}

    def test_named_tunnel_restarts_after_sustained_edge_loss(self):
        alerts: list = []
        sup = self._sup("named_token", alerts)
        sup._check_edge_loss(self._snap(0))            # loss starts
        sup._check_edge_loss(self._snap(0))            # still within 90 s
        sup._stop_managed_proc.assert_not_called()
        sup._edge_lost_since -= 91                     # pretend 91 s passed
        sup._check_edge_loss(self._snap(0))
        sup._stop_managed_proc.assert_called_once_with("_tunnel_proc")
        self.assertEqual(sup._restart["tunnel"].failures, 1)
        self.assertEqual([a[0] for a in alerts], ["warn"])
        self.assertIsNone(sup._edge_lost_since)

    def test_recovery_resets_the_timer_and_quick_tunnels_are_never_restarted(self):
        alerts: list = []
        sup = self._sup("named_config", alerts)
        sup._check_edge_loss(self._snap(0))
        sup._check_edge_loss(self._snap(2))            # edge came back
        self.assertIsNone(sup._edge_lost_since)
        quick = self._sup("quick", alerts)
        quick._check_edge_loss(self._snap(0))
        self.assertIsNone(quick._edge_lost_since)
        quick._stop_managed_proc.assert_not_called()
        unknown = self._sup("named_config", alerts)
        unknown._check_edge_loss(self._snap(None))     # metrics unreadable: do nothing
        self.assertIsNone(unknown._edge_lost_since)


class EventStreamTests(unittest.TestCase):
    def test_sse_pushes_on_change_and_releases_on_close(self):
        import http.client

        import uvicorn

        from agentdock_desktop.web_api import create_control_app

        sup = AgentDockSupervisor(_cfg(), enable_watchdog_loop=False)
        calls: list[float] = []

        def fake_probe(*a, **k):
            calls.append(time.monotonic())
            return {"overall": "green", "headline": f"probe {len(calls)}", "conditions": []}

        sup.probe_status = fake_probe
        port = _find_free_port(29522)
        server = uvicorn.Server(uvicorn.Config(create_control_app(sup), host="127.0.0.1", port=port,
                                               log_level="error", timeout_graceful_shutdown=3))
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        deadline = time.monotonic() + 5
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", "/api/events?clash=0", headers={"Host": f"127.0.0.1:{port}"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertTrue(resp.getheader("content-type", "").startswith("text/event-stream"))

            def next_event() -> dict:
                data = ""
                while True:
                    line = resp.fp.readline().decode("utf-8").rstrip("\n")
                    if line.startswith("data: "):
                        data = line[6:]
                    elif line == "" and data:
                        return json.loads(data)

            first = next_event()
            self.assertEqual(first["status"]["headline"], "probe 1")
            t0 = time.monotonic()
            threading.Timer(0.2, sup._notify_change).start()
            second = next_event()
            self.assertEqual(second["status"]["headline"], "probe 2")
            self.assertLess(time.monotonic() - t0, 2.0, "a change must be pushed before the 3 s refresh")
        finally:
            t_stop = time.monotonic()
            sup.close()               # stream still open: quitting must not hang on it
            server.should_exit = True
            th.join(timeout=8)
            conn.close()
        self.assertLess(time.monotonic() - t_stop, 5.0)
        self.assertFalse(th.is_alive(), "control server must stop while an event stream is open")


if __name__ == "__main__":
    unittest.main(verbosity=2)
