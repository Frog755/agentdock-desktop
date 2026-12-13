"""Stage 1 tests: cross-platform config, secret validation, legacy env import, and server.py compat."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop import config, platform_compat


class Stage1ConfigTests(unittest.TestCase):
    def test_generate_and_evaluate_secret(self):
        rand = config.generate_secret(28)
        self.assertEqual(len(rand), 28)
        res = config.evaluate_secret(rand)
        self.assertTrue(res["valid"])
        self.assertEqual(res["strength"], "strong")
        self.assertEqual(res["warnings"], [])

        # Fixed custom 14-char secret should be accepted with optional warning
        custom = config.evaluate_secret("myFixedKey2026")
        self.assertTrue(custom["valid"])
        self.assertEqual(custom["strength"], "medium")

        # Short custom secret (8 chars) allowed with warning
        short = config.evaluate_secret("Abc12345")
        self.assertTrue(short["valid"])
        self.assertEqual(short["strength"], "weak")
        self.assertTrue(len(short["warnings"]) > 0)

        # Invalid secrets rejected
        for bad in ("", "   ", "bad/slash", "has space", "change-me-to-a-long-random-string", "12345"):
            self.assertFalse(config.evaluate_secret(bad)["valid"], msg=f"expected invalid: {bad!r}")

    def test_mask_secret_never_leaks_full(self):
        secret = "SuperSecretToken12345678"
        masked = config.mask_secret(secret)
        self.assertNotIn("SecretToken", masked)
        self.assertTrue(masked.startswith("Supe"))
        self.assertTrue(masked.endswith("5678"))

    def test_save_and_load_config_isolated(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cfg_env = os.environ.get("AGENTDOCK_CONFIG_DIR")
            old_data_env = os.environ.get("AGENTDOCK_DATA_DIR")
            try:
                os.environ["AGENTDOCK_CONFIG_DIR"] = tmp
                os.environ["AGENTDOCK_DATA_DIR"] = os.path.join(tmp, "data")
                cfg = config.load_config()
                self.assertFalse(cfg.onboarding_completed)

                cfg.onboarding_completed = True
                cfg.secret_mode = "custom"
                cfg.secret = "FixedDemoSecret99"
                cfg.no_confirm = True
                cfg.roots = [tmp, os.path.join(tmp, "sub")]
                saved = config.save_config(cfg)
                self.assertTrue(saved.is_file())
                if os.name == "posix":
                    self.assertEqual(saved.stat().st_mode & 0o777, 0o600)

                loaded = config.load_config()
                self.assertTrue(loaded.onboarding_completed)
                self.assertEqual(loaded.secret_mode, "custom")
                self.assertEqual(loaded.secret, "FixedDemoSecret99")
                self.assertTrue(loaded.no_confirm)
                self.assertEqual(loaded.roots, [tmp, os.path.join(tmp, "sub")])

                pub = loaded.to_public_dict(include_secrets=False)
                self.assertEqual(pub["secret"], "")
                self.assertTrue(pub["has_secret"])
                self.assertNotIn("FixedDemoSecret99", pub["mcp_local_url_masked"])

                srv_env = config.build_server_env(loaded)
                self.assertEqual(srv_env["AGENTDOCK_NO_CONFIRM"], "1")
                self.assertEqual(srv_env["AGENTDOCK_ROOTS"], os.pathsep.join(cfg.roots))
            finally:
                if old_cfg_env is None:
                    os.environ.pop("AGENTDOCK_CONFIG_DIR", None)
                else:
                    os.environ["AGENTDOCK_CONFIG_DIR"] = old_cfg_env
                if old_data_env is None:
                    os.environ.pop("AGENTDOCK_DATA_DIR", None)
                else:
                    os.environ["AGENTDOCK_DATA_DIR"] = old_data_env

    def test_import_legacy_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = pathlib.Path(tmp) / "env"
            env_file.write_text(
                "AGENTDOCK_SECRET=legacyFixedKey14\n"
                "AGENTDOCK_PORT=8322\n"
                f"AGENTDOCK_WORKSPACE={tmp}\n"
                f"AGENTDOCK_ROOTS={tmp}\n"
                "AGENTDOCK_NO_CONFIRM=1\n"
                "AGENTDOCK_DOMAIN=demo.example.com\n",
                encoding="utf-8",
            )
            cfg = config.import_legacy_env(env_file)
            self.assertIsNotNone(cfg)
            self.assertTrue(cfg.onboarding_completed)
            self.assertEqual(cfg.secret, "legacyFixedKey14")
            self.assertEqual(cfg.secret_mode, "custom")
            self.assertTrue(cfg.no_confirm)
            self.assertEqual(cfg.tunnel_mode, "named_config")
            self.assertEqual(cfg.public_domain, "demo.example.com")

    def test_detect_cloudflared_yml_populates_public_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            yml = pathlib.Path(tmp) / "config.yml"
            yml.write_text(
                "tunnel: 11111111-2222-3333-4444-555555555555\n"
                "ingress:\n"
                "  - hostname: dock.example.com\n"
                "    service: http://127.0.0.1:8322\n"
                "  - service: http_status:404\n",
                encoding="utf-8",
            )
            tid, host = config.detect_cloudflared_yml(target_port=8322, cf_yml=yml)
            self.assertEqual(tid, "11111111-2222-3333-4444-555555555555")
            self.assertEqual(host, "dock.example.com")

    def test_load_config_recovers_from_corrupt_json_and_bad_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cfg_env = os.environ.get("AGENTDOCK_CONFIG_DIR")
            try:
                os.environ["AGENTDOCK_CONFIG_DIR"] = tmp
                cfg_path = config.config_file_path()

                # 1) Corrupt JSON does not crash
                cfg_path.write_text("{corrupt json", encoding="utf-8")
                cfg_corrupt = config.load_config()
                self.assertIsInstance(cfg_corrupt, config.AgentDockConfig)

                # 2) Wrong field types are coerced safely
                cfg_path.write_text(
                    '{"onboarding_completed": "true", "port": "abc", "roots": "/tmp", "no_confirm": "yes"}',
                    encoding="utf-8",
                )
                cfg_bad_types = config.load_config()
                self.assertEqual(cfg_bad_types.port, 8322)
                self.assertEqual(cfg_bad_types.roots, ["/tmp"])
                self.assertTrue(cfg_bad_types.onboarding_completed)
                self.assertTrue(cfg_bad_types.no_confirm)
            finally:
                if old_cfg_env is None:
                    os.environ.pop("AGENTDOCK_CONFIG_DIR", None)
                else:
                    os.environ["AGENTDOCK_CONFIG_DIR"] = old_cfg_env

    def test_platform_compat_helpers(self):
        spec = platform_compat.cloudflared_download_spec()
        self.assertTrue(spec.url.startswith("https://github.com/cloudflare/cloudflared/releases/latest/download/"))
        shell = platform_compat.detect_shell()
        self.assertGreaterEqual(len(shell), 2)
        kwargs = platform_compat.subprocess_kwargs(detached=True)
        self.assertTrue(bool(kwargs))

    def test_cua_cross_platform_helpers(self):
        import unittest.mock as mock

        scripts_dir = str(ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import server as S  # noqa: E402

        unit = (ROOT / "deploy" / "cua-driver.service").read_text(encoding="utf-8")
        self.assertIn("WantedBy=graphical-session.target", unit)
        self.assertNotIn("default.target", unit)
        self.assertIn("EnvironmentFile=-%h/.config/agentdock/env", unit)

        with mock.patch.dict(os.environ, {"NO_AT_BRIDGE": "1", "CUA_WAYLAND_NEST": "1"}, clear=False):
            os.environ.pop("CUA_WAYLAND_NEST_COMPOSITOR", None)
            os.environ.pop("AGENTDOCK_CUA_BIN", None)
            with mock.patch.object(S, "_IS_WINDOWS", False):
                with mock.patch.object(S.shutil, "which", side_effect=lambda cmd: "/usr/bin/sway" if cmd == "sway" else None):
                    env_lin = S._cua_env()
                self.assertNotIn("NO_AT_BRIDGE", env_lin)
                self.assertEqual(env_lin["CUA_DRIVER_RS_ENABLE_WAYLAND"], "1")
                self.assertEqual(env_lin["CUA_WAYLAND_NEST_COMPOSITOR"], "sway")
            with mock.patch.object(S, "_IS_WINDOWS", True):
                env_win = S._cua_env()
                self.assertIn("NO_AT_BRIDGE", env_win)
                self.assertIn("creationflags", S._cua_subprocess_kwargs(detached=True))
                with mock.patch.object(S.shutil, "which", return_value=None):
                    self.assertTrue(S._find_cua_driver().endswith("cua-driver.exe"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
