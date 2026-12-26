"""Stage 3 tests: Starlette control API, security middleware, onboarding wizard, and settings."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

from starlette.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop.config import AgentDockConfig, load_config
from agentdock_desktop.supervisor import AgentDockSupervisor
from agentdock_desktop.web_api import create_control_app


class Stage3WebApiTests(unittest.TestCase):
    def test_security_blocks_foreign_host_and_origin(self):
        cfg = AgentDockConfig(onboarding_completed=False, runtime_backend="managed")
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        app = create_control_app(sup)
        client = TestClient(app, base_url="http://127.0.0.1:18322")

        # Foreign Host rejected, IPv6 [::1] Host allowed
        r1 = client.get("/api/bootstrap", headers={"Host": "evil.example.com"})
        self.assertEqual(r1.status_code, 403)
        r_v6 = client.get("/api/health", headers={"Host": "[::1]:18322"})
        self.assertEqual(r_v6.status_code, 200)

        boot = client.get("/api/bootstrap").json()
        csrf = boot["csrf_token"]
        self.assertTrue(csrf)

        # Foreign Origin and prefix-bypass Origins rejected even with valid CSRF token
        for bad_origin in (
            "https://evil.com",
            "http://127.0.0.1.evil.example",
            "http://localhost.evil.example",
            "http://127.0.0.1:9999",
            "http://localhost:18322",
            "https://127.0.0.1:18322",
            "http://127.0.0.1:18322?",
            "http://localhost:invalid",
            "http://localhost:65536",
            "null",
        ):
            r_bad = client.post(
                "/api/secret/generate",
                json={"length": 24},
                headers={"Host": "127.0.0.1:18322", "Origin": bad_origin, "X-AgentDock-CSRF": csrf},
            )
            self.assertEqual(r_bad.status_code, 403, msg=f"expected 403 for Origin={bad_origin!r}")

        for headers in (
            [("Host", "localhost:")],
            [("Host", "localhost:9999"), ("Origin", "http://localhost:9999")],
            [("Host", "localhost"), ("Origin", "http://localhost")],
            [("Host", "localhost:0")],
            [("Host", "testserver")],
            [("Referer", "http://127.0.0.1:18322/"), ("Referer", "http://127.0.0.1:18322/")],
            [("Sec-Fetch-Site", "cross-site")],
            [("X-AgentDock-CSRF", csrf)],
            [("Host", "[::1]junk:18322")],
            [("Host", "localhost"), ("Origin", "http://localhost:18322")],
            [("Host", "localhost"), ("Host", "localhost")],
            [("Origin", "")],
            [("Origin", "null"), ("Origin", "http://127.0.0.1:18322")],
            [("Referer", "https://example.org/")],
        ):
            with self.subTest(headers=headers):
                res = client.post("/api/reveal-endpoints", headers=headers + [("X-AgentDock-CSRF", csrf)])
                self.assertEqual(res.status_code, 403)
        self.assertEqual(client.get("/api/status", headers={"Origin": "null"}).status_code, 403)
        self.assertEqual(client.post("/api/reveal-endpoints", headers={
            "Host": "[::1]:18322", "Origin": "http://[::1]:18322", "X-AgentDock-CSRF": csrf,
        }).status_code, 200)

        # Browser Origin without CSRF token rejected; with matching Origin + CSRF allowed
        r_nocsrf = client.post(
            "/api/secret/generate",
            json={"length": 24},
            headers={"Host": "127.0.0.1:18322", "Origin": "http://127.0.0.1:18322"},
        )
        self.assertEqual(r_nocsrf.status_code, 403)

        r_ok = client.post(
            "/api/secret/generate",
            json={"length": 24},
            headers={"Host": "127.0.0.1:18322", "Origin": "http://127.0.0.1:18322", "X-AgentDock-CSRF": csrf},
        )
        self.assertEqual(r_ok.status_code, 200)

        # Malformed JSON, JSON array, and invalid int fields return 400 (never 500)
        r_bad_json = client.post(
            "/api/config",
            content="{not-json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(r_bad_json.status_code, 400)

        r_arr = client.post("/api/config", json=[1, 2, 3])
        self.assertEqual(r_arr.status_code, 400)

        r_bad_len = client.post("/api/secret/generate", json={"length": "abc"})
        self.assertEqual(r_bad_len.status_code, 400)

    def test_public_domain_and_short_secret(self):
        cfg = AgentDockConfig(secret="Short1", public_domain="https://user:oldpass@example.org")
        public = cfg.to_public_dict()
        self.assertEqual(public["public_domain"], "")
        self.assertEqual(public["secret_masked"], "•" * 8)
        self.assertNotIn("oldpass", str(public))
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        client = TestClient(create_control_app(sup), base_url="http://127.0.0.1:18322")
        for domain in (cfg.public_domain, "example.org/path", "example.org:0", "example.org:65536"):
            with self.subTest(domain=domain):
                reply = client.post("/api/config", json={"public_domain": domain})
                self.assertEqual(reply.status_code, 400)
                self.assertNotIn("oldpass", reply.text)

    def test_onboarding_random_and_custom_secret_and_ui(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cfg = os.environ.get("AGENTDOCK_CONFIG_DIR")
            old_data = os.environ.get("AGENTDOCK_DATA_DIR")
            try:
                os.environ["AGENTDOCK_CONFIG_DIR"] = tmp
                os.environ["AGENTDOCK_DATA_DIR"] = os.path.join(tmp, "data")
                cfg = load_config()
                self.assertFalse(cfg.onboarding_completed)

                sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
                app = create_control_app(sup)
                client = TestClient(app, base_url="http://127.0.0.1:18322")

                # UI HTML loads with Harbor Precision layout & control hooks
                html_res = client.get("/")
                self.assertEqual(html_res.status_code, 200)
                self.assertIn("AgentDock Control Center", html_res.text)
                for marker in ('id="appShell"', 'id="view-overview"', 'data-action="open-history"', 'data-action="open-diag"', '#7598ff', 'name="ad-csrf"'):
                    self.assertIn(marker, html_res.text)

                # Bootstrap sees unconfigured onboarding and tool telemetry lists
                boot = client.get("/api/bootstrap").json()
                self.assertTrue(boot["ok"])
                self.assertFalse(boot["config"]["onboarding_completed"])
                self.assertIsInstance(boot["status"].get("active_calls"), list)
                self.assertIsInstance(boot["status"].get("tool_history"), list)

                # Generate random secret
                gen = client.post("/api/secret/generate", json={"length": 28}).json()
                self.assertTrue(gen["ok"])
                self.assertEqual(len(gen["secret"]), 28)

                # Validate weak custom secret -> valid with warning; invalid slash -> invalid
                val_custom = client.post("/api/secret/validate", json={"secret": "MyCustomKey12"}).json()
                self.assertTrue(val_custom["eval"]["valid"])
                val_bad = client.post("/api/secret/validate", json={"secret": "bad/secret"}).json()
                self.assertFalse(val_bad["eval"]["valid"])

                # Complete onboarding with custom fixed secret + NO_CONFIRM=True + off tunnel
                save_res = client.post(
                    "/api/onboarding/complete",
                    json={
                        "onboarding_completed": True,
                        "secret_mode": "custom",
                        "secret": "FixedOpenSource2026",
                        "tunnel_token": "OnlyForTunnelTest123",
                        "workspace": tmp,
                        "roots": [tmp],
                        "no_confirm": True,
                        "guard_mode": "strict",
                        "tunnel_mode": "off",
                        "port": 28522,
                        "start_now": False,
                    },
                )
                self.assertEqual(save_res.status_code, 200, save_res.text)
                body = save_res.json()
                self.assertTrue(body["ok"])
                self.assertTrue(body["config"]["onboarding_completed"])
                self.assertEqual(body["config"]["secret"], "")  # masked in config JSON
                self.assertTrue(body["config"]["no_confirm"])

                # Reveal endpoint works locally
                for reply in (save_res, client.get("/api/bootstrap"), client.get("/api/status?public=0&clash=0")):
                    self.assertEqual(reply.status_code, 200)
                    self.assertNotIn("FixedOpenSource2026", reply.text)
                    self.assertNotIn("OnlyForTunnelTest123", reply.text)
                response = client.post("/api/reveal-endpoints", json={})
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertNotIn("OnlyForTunnelTest123", response.text)
                rev = response.json()
                self.assertTrue(rev["ok"])
                self.assertEqual(rev["secret"], "FixedOpenSource2026")
                self.assertIn("/FixedOpenSource2026/mcp", rev["local_mcp"])

                sup._wanted_running = True
                rotated = "FixedOpenSource2026PrivateSuffix"
                with mock.patch.object(sup, "restart_all", return_value={"ok": False, "detail": rotated}):
                    failed = client.post("/api/config", json={"secret": rotated, "restart_now": True})
                self.assertFalse(failed.json()["action"]["ok"])
                self.assertNotIn("PrivateSuffix", failed.text)
                self.assertEqual(sup.saved_cfg.secret, rotated)
                self.assertEqual(sup.reveal_endpoints()["secret"], "FixedOpenSource2026")
                self.assertTrue(client.get("/api/status?public=0&clash=0").json()["status"]["configuration"]["pending"])

                sup._emit_log("mcp", f"rotation check {rotated} OnlyForTunnelTest123 "
                                     "/dl/DownloadTicket PASSWORD=ExamplePassword")
                logs = client.get("/api/logs?source=all&lines=50").json()
                self.assertTrue(logs["ok"])
                lines = "\n".join(logs["lines"])
                self.assertIn("rotation check", lines)
                for value in ("FixedOpenSource2026", "PrivateSuffix", "OnlyForTunnelTest123",
                              "DownloadTicket", "ExamplePassword"):
                    self.assertNotIn(value, lines)
            finally:
                if old_cfg is None:
                    os.environ.pop("AGENTDOCK_CONFIG_DIR", None)
                else:
                    os.environ["AGENTDOCK_CONFIG_DIR"] = old_cfg
                if old_data is None:
                    os.environ.pop("AGENTDOCK_DATA_DIR", None)
                else:
                    os.environ["AGENTDOCK_DATA_DIR"] = old_data


if __name__ == "__main__":
    unittest.main(verbosity=2)
