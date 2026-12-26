"""Stage 2 tests: cross-platform supervisor, health probes, mock process lifecycle, logs."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop.config import AgentDockConfig
from agentdock_desktop.supervisor import (
    AgentDockSupervisor,
    _EDGE_LOC_RE,
    _REG_CONN_RE,
    _edge_city,
    _find_free_port,
    classify_mcp_client,
    sync_legacy_env,
)


class _FakeHealthHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/_agentdock/healthz":
            self.send_response(302)
            self.send_header("Location", "/healthz")
            self.end_headers()
        elif self.path == "/healthz":
            body = b'{"ok": true, "service": "agentdock-mcp", "pid": 99999, "uptime_sec": 12.3}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/clients":
            body = (
                '{"ok": true, "clients": [{"user_agent": "Google", "calls": 2, "last_seen": 9999999999, "last_tool": "read_file"}], '
                '"active_calls": [{"id": "a1", "tool": "run_command", "client": "Google", "summary": "echo TestSecretKey12345", "started_ts": 100.0, "elapsed_ms": 120}], '
                '"recent_calls": [{"id": "r1", "ts": 9999999999, "tool": "read_file", "ok": true, "duration_ms": 15, "client": "Google", "summary": "README.md", "args": {"path": "README.md"}, "code": "", "rule": ""}]}'
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


class Stage2SupervisorTests(unittest.TestCase):
    def test_probe_against_mock_healthz_and_clash_off(self):
        port = _find_free_port(28322)
        srv = HTTPServer(("127.0.0.1", port), _FakeHealthHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            cfg = AgentDockConfig(
                onboarding_completed=True,
                secret="TestSecretKey12345",
                port=port,
                tunnel_mode="off",
                runtime_backend="managed",
                clash_enabled=False,
            )
            sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
            snap = sup.probe_status(include_public=False, include_clash=False)
            from agentdock_desktop.supervisor import _probe_public_healthz
            code, _, error = _probe_public_healthz(f"http://127.0.0.1:{port}")
            self.assertEqual(code, 302)
            self.assertTrue(error)
            self.assertEqual(snap["backend"], "managed")
            self.assertEqual(snap["overall"], "green")
            self.assertTrue(snap["server"]["local_ok"])
            self.assertEqual(snap["server"]["pid"], 99999)
            self.assertEqual(snap["endpoints"]["local_mcp_masked"], f"http://127.0.0.1:{port}/[REDACTED]/mcp")
            self.assertNotIn(cfg.secret, str(snap))
            # Tool telemetry from /clients is surfaced and secret-redacted
            self.assertEqual(len(snap["active_calls"]), 1)
            self.assertEqual(snap["active_calls"][0]["tool"], "run_command")
            self.assertEqual(snap["active_calls"][0]["platform"]["id"], "gemini")
            self.assertNotIn("TestSecretKey12345", snap["active_calls"][0]["summary"])
            self.assertGreaterEqual(len(snap["tool_history"]), 1)
            self.assertEqual(snap["tool_history"][0]["id"], "r1")
            self.assertEqual(snap["tool_history"][0]["tool"], "read_file")

            self.assertNotIn("README.md", str(snap["tool_history"][0]))

            # Quick/off modes must not leak stale public_domain into probe endpoints
            sup.update_config(AgentDockConfig(
                onboarding_completed=True,
                secret="TestSecretKey12345",
                port=port,
                tunnel_mode="off",
                public_domain="stale.example.com",
                runtime_backend="managed",
                clash_enabled=False,
            ))
            snap_off = sup.probe_status(include_public=False, include_clash=False)
            self.assertEqual(snap_off["tunnel"]["public_base"], "")
            self.assertEqual(snap_off["endpoints"]["public_mcp_masked"], "")

            sup.update_config(AgentDockConfig(
                onboarding_completed=True,
                secret="TestSecretKey12345",
                port=port,
                tunnel_mode="quick",
                public_domain="stale.example.com",
                runtime_backend="managed",
                clash_enabled=False,
            ))
            sup._live_quick_url = "https://abc-demo.trycloudflare.com"
            snap_quick = sup.probe_status(include_public=False, include_clash=False)
            self.assertEqual(snap_quick["tunnel"]["public_base"], "https://abc-demo.trycloudflare.com")
            self.assertEqual(snap_quick["endpoints"]["public_mcp_masked"], "https://abc-demo.trycloudflare.com/[REDACTED]/mcp")
            self.assertEqual(sup.reveal_endpoints()["public_mcp"], "https://abc-demo.trycloudflare.com/TestSecretKey12345/mcp")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_managed_server_lifecycle_real_server_py(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            old_cfg = os.environ.get("AGENTDOCK_CONFIG_DIR")
            old_data = os.environ.get("AGENTDOCK_DATA_DIR")
            sup = None
            try:
                os.environ["AGENTDOCK_CONFIG_DIR"] = tmp
                os.environ["AGENTDOCK_DATA_DIR"] = os.path.join(tmp, "data")
                port = _find_free_port(28422)
                cfg = AgentDockConfig(
                    onboarding_completed=True,
                    secret="Stage2ManagedSecret99",
                    port=port,
                    workspace=tmp,
                    roots=[tmp],
                    no_confirm=True,
                    tunnel_mode="off",
                    runtime_backend="managed",
                )
                sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
                res = sup.start_all()
                self.assertTrue(res["ok"], res)
                deadline = time.monotonic() + 12.0
                healthy = False
                snap = {}
                while time.monotonic() < deadline:
                    snap = sup.probe_status(include_public=False, include_clash=False)
                    if snap["server"]["local_ok"]:
                        healthy = True
                        break
                    time.sleep(0.3)
                self.assertTrue(healthy, f"managed server failed to pass /healthz: {snap} logs={sup.get_logs('server', 30)}")
                self.assertEqual(snap["overall"], "green")
                # Real server.py /clients exposes active_calls & recent_calls
                from agentdock_desktop.supervisor import _http_get_json
                c_code, c_data, _ = _http_get_json(f"http://127.0.0.1:{port}/clients", timeout=1.0)
                self.assertEqual(c_code, 200)
                self.assertIsInstance(c_data.get("active_calls"), list)
                self.assertIsInstance(c_data.get("recent_calls"), list)
                logs = sup.get_logs("server", 50)
                self.assertTrue(any("全免确认" in line or "MCP 路径" in line for line in logs), logs)
                # Raw secret must never leak into logs
                all_logs = sup.get_logs("all", 100)
                self.assertFalse(any("Stage2ManagedSecret99" in line for line in all_logs), all_logs)
                sup._emit_log("tunnel", "connecting with --token super-secret-tunnel-token-12345")
                self.assertFalse(any("super-secret-tunnel-token-12345" in line for line in sup.get_logs("tunnel", 20)))
                from dataclasses import replace
                old_instance = sup._instance
                rotated = replace(cfg, secret="ReplacementStage2Secret")
                sup.update_config(rotated)
                self.assertEqual(sup.reveal_endpoints()["secret"], cfg.secret)
                self.assertTrue(sup.restart_all()["ok"])
                self.assertNotEqual(old_instance, sup._instance)
                self.assertEqual(sup.reveal_endpoints()["secret"], rotated.secret)
                snap = sup.probe_status(False, False)
                self.assertEqual(snap["configuration"]["running"], snap["configuration"]["saved"])
                self.assertFalse(snap["configuration"]["pending"])
                sup.stop_all()
                time.sleep(0.4)
                after = sup.probe_status(include_public=False, include_clash=False)
                self.assertFalse(after["server"]["local_ok"])
            finally:
                if sup is not None:
                    try:
                        sup.close()
                    except Exception:
                        pass
                if old_cfg is None:
                    os.environ.pop("AGENTDOCK_CONFIG_DIR", None)
                else:
                    os.environ["AGENTDOCK_CONFIG_DIR"] = old_cfg
                if old_data is None:
                    os.environ.pop("AGENTDOCK_DATA_DIR", None)
                else:
                    os.environ["AGENTDOCK_DATA_DIR"] = old_data

    def test_parse_cloudflared_edge_locations_and_log_lines(self):
        sample_metrics = (
            'cloudflared_tunnel_ha_connections 4\n'
            'cloudflared_tunnel_server_locations{connection_id="0",edge_location="sjc08"} 1\n'
            'cloudflared_tunnel_server_locations{connection_id="1",edge_location="nrt04"} 1\n'
            'cloudflared_tunnel_server_locations{connection_id="1",edge_location="hkg01"} 0\n'
        )
        hits = _EDGE_LOC_RE.findall(sample_metrics)
        self.assertEqual(hits, [("0", "sjc08"), ("1", "nrt04")])
        self.assertIn("圣何塞", _edge_city("sjc08"))
        self.assertIn("东京", _edge_city("nrt04"))

        log_line = "2026-12-13T03:05:50Z INF Registered tunnel connection connIndex=0 connection=abc ip=198.41.200.53 location=sjc08 protocol=http2"
        m = _REG_CONN_RE.search(log_line)
        self.assertIsNotNone(m)
        self.assertEqual(m.group("idx"), "0")
        self.assertEqual(m.group("ip"), "198.41.200.53")
        self.assertEqual(m.group("loc"), "sjc08")
        self.assertEqual(m.group("proto"), "http2")

    def test_classify_mcp_clients(self):
        self.assertEqual(classify_mcp_client("openai-mcp/1.0.0")["id"], "chatgpt")
        self.assertEqual(classify_mcp_client("Google")["id"], "gemini")
        self.assertEqual(classify_mcp_client("Java-http-client/25.0.4.1")["id"], "aws_quick")
        self.assertEqual(classify_mcp_client("", client_info="claude-ai/1.0")["id"], "claude")
        self.assertEqual(classify_mcp_client("python-httpx2/2.13.1")["category"], "tool")

    def test_sync_legacy_env_preserves_custom_vars(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cfg = os.environ.get("AGENTDOCK_CONFIG_DIR")
            try:
                os.environ["AGENTDOCK_CONFIG_DIR"] = tmp
                env_path = pathlib.Path(tmp) / "env"
                env_path.write_text(
                    "# keep comment\n"
                    "AGENTDOCK_SECRET=OldSecret\n"
                    "AGENTDOCK_NO_CONFIRM=0\n"
                    "AGENTDOCK_NETGUARD=on\n",
                    encoding="utf-8",
                )
                cfg = AgentDockConfig(
                    onboarding_completed=True,
                    secret="NewFixedSecret1234",
                    port=8322,
                    workspace=tmp,
                    roots=[tmp],
                    no_confirm=True,
                )
                sync_legacy_env(cfg)
                text = env_path.read_text(encoding="utf-8")
                self.assertIn("# keep comment", text)
                self.assertIn("AGENTDOCK_NETGUARD=on", text)
                self.assertIn("AGENTDOCK_NO_CONFIRM=1", text)
                self.assertIn("AGENTDOCK_SECRET=NewFixedSecret1234", text)
            finally:
                if old_cfg is None:
                    os.environ.pop("AGENTDOCK_CONFIG_DIR", None)
                else:
                    os.environ["AGENTDOCK_CONFIG_DIR"] = old_cfg

    def test_probe_status_public_max_age_caches_and_invalidates(self):
        from unittest import mock
        from agentdock_desktop import supervisor as sup_mod

        cfg = AgentDockConfig(
            onboarding_completed=True,
            secret="TestSecret123456",
            port=28999,
            tunnel_mode="named_config",
            public_domain="example.trycloudflare.com",
            runtime_backend="managed",
        )
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        fake_proc = mock.Mock()
        fake_proc.poll.return_value = None
        sup._tunnel_proc = fake_proc
        with mock.patch.object(sup_mod, "_http_get_json", return_value=(200, {"ok": True, "service": "agentdock-mcp", "pid": 123}, 1.0)), \
             mock.patch.object(sup, "_probe_cloudflared_metrics", return_value=(4, [])), \
             mock.patch.object(sup, "_probe_activity", return_value=([], [], [])), \
             mock.patch.object(sup_mod, "_probe_public_healthz", return_value=(200, 50.0, "")) as mock_pub:
            sup.probe_status(include_public=True, include_clash=False, public_max_age=120.0)
            sup.probe_status(include_public=True, include_clash=False, public_max_age=120.0)
            self.assertEqual(mock_pub.call_count, 1)

            sup.probe_status(include_public=True, include_clash=False, public_max_age=0.0)
            self.assertEqual(mock_pub.call_count, 2)

            sup.update_config(cfg)
            sup.probe_status(include_public=True, include_clash=False, public_max_age=120.0)
            self.assertEqual(mock_pub.call_count, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
