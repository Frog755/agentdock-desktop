import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from agentdock_desktop.config import AgentDockConfig
from agentdock_desktop.supervisor import AgentDockSupervisor
from agentdock_desktop.tunnel_routes import Route, Router, ranked, edge_args, selected


class TunnelRoutes(unittest.TestCase):
    def test_opt_in_only(self):
        with TemporaryDirectory() as folder, \
                patch("agentdock_desktop.supervisor.get_config_dir", return_value=Path(folder)), \
                patch("agentdock_desktop.supervisor.IS_LINUX", True):
            cfg = AgentDockConfig(tunnel_mode="named_config")
            sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
            build = sup._build_tunnel_argv
            self.assertNotIn("--edge", build(Path("cf"), "http2"))
            path = Path(folder) / "tunnel-routes.json"
            path.write_text(json.dumps({"first_port": 23000}))
            for mode in ("named_config", "named_token"):
                cfg.tunnel_mode = mode
                args = build(Path("cf"), "http2")
                self.assertEqual(args.count("--edge"), 4)
                self.assertIn("127.0.0.1:23003", args)
                self.assertNotIn("--edge", build(Path("cf"), "quic"))
            cfg.tunnel_mode = "quick"
            self.assertNotIn("--edge", build(Path("cf"), "http2"))
            for port in (65533, 1, "1024", True):
                path.write_text(json.dumps({"first_port": port}))
                with self.assertRaises(ValueError):
                    edge_args(path)

    def test_whitelist_and_multiplier(self):
        node = dict(name="aa-0.1倍", type="hysteria2", server="192.0.2.3")
        profile = {"proxies": [node]}
        self.assertEqual(selected({"nodes": [node["name"], "bb-0.1倍"]}, profile), [node])
        for other in ("bb-1倍", "bb-10.1倍", node["name"]):
            with self.assertRaises(ValueError):
                selected({"nodes": [node["name"], other]}, profile)
        node["dialer-proxy"] = "default"
        with self.assertRaises(ValueError):
            selected({"nodes": [node["name"], "bb-0.1倍"]}, profile)

    def test_balance_by_origin_and_cooldown(self):
        a, b, c = routes = [Route("a", "A", 1, 20), Route("b", "A", 2, 50), Route("c", "B", 3, 500)]
        for _ in range(4):
            ranked(routes)[0].active += 1
        self.assertEqual((a.active+b.active, c.active), (2, 2))
        c.fail()
        self.assertIn(c, ranked(routes))
        c.fail()
        self.assertNotIn(c, ranked(routes))
        self.assertGreater(c.retry, 0)
        c.success(100)
        self.assertEqual(c.delay, 380)
        self.assertIn(c, ranked(routes))
        for r in routes:
            r.fail()
            r.fail()
        self.assertEqual(ranked(routes), [])

    @patch("agentdock_desktop.tunnel_routes.time.monotonic", return_value=200)
    def test_restore_one_only_after_sustained_recovery(self, _clock):
        a, b = Route("a", "A", 1, 50), Route("b", "B", 2, 10)
        router = Router.__new__(Router)
        router.links = {Mock(): (i, a, 1) for i in range(4)}
        for count in range(1, 4):
            b.success(20)
            router.restore_diversity([a, b])
            self.assertEqual(sum(w.close.call_count for w in router.links), int(count == 3))
