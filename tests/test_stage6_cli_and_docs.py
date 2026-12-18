"""Stage 6 tests: CLI subcommands (config/status/service/docs) and installed local documentation."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop.app import main as app_main
from agentdock_desktop.config import AgentDockConfig, load_config, save_config
from agentdock_desktop.docs_bundle import ensure_installed_docs


class Stage6CliAndDocsTests(unittest.TestCase):
    def _isolated_env(self, tmp: str):
        return mock.patch.dict(
            os.environ,
            {
                "AGENTDOCK_CONFIG_DIR": str(pathlib.Path(tmp) / "cfg"),
                "AGENTDOCK_DATA_DIR": str(pathlib.Path(tmp) / "data"),
            },
            clear=False,
        )

    def test_ensure_installed_docs_creates_all_guides_without_touching_config(self):
        with tempfile.TemporaryDirectory() as tmp, self._isolated_env(tmp):
            cfg_dir = pathlib.Path(tmp) / "cfg"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            cfg_file = cfg_dir / "config.json"
            cfg_file.write_text('{"keep": true}\n', encoding="utf-8")

            paths = ensure_installed_docs(force=True)
            self.assertTrue(paths["agent_guide"].is_file())
            self.assertTrue(paths["docs_agent_guide"].is_file())
            self.assertTrue(paths["clash_guide"].is_file())
            self.assertTrue(paths["runbook"].is_file())
            self.assertIn("DST-PORT,7844", paths["clash_guide"].read_text(encoding="utf-8"))
            self.assertIn("config set", paths["agent_guide"].read_text(encoding="utf-8"))
            self.assertEqual(cfg_file.read_text(encoding="utf-8"), '{"keep": true}\n')

    def test_cli_config_show_get_set_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp, self._isolated_env(tmp):
            save_config(
                AgentDockConfig(
                    onboarding_completed=True,
                    secret="MySecretValue12345678",
                    port=8322,
                    ctrl_port=29888,
                    workspace=tmp,
                    roots=[tmp],
                )
            )
            env_file = pathlib.Path(tmp) / "cfg" / "env"
            env_file.write_text("AGENTDOCK_SECRET=MySecretValue12345678\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = app_main(["config", "show", "--json"])
            self.assertEqual(rc, 0)
            show_data = json.loads(buf.getvalue())
            self.assertTrue(show_data["ok"])
            self.assertNotIn("MySecretValue12345678", json.dumps(show_data))
            self.assertTrue(pathlib.Path(show_data["paths"]["agent_guide"]).is_file())

            buf_set = io.StringIO()
            with mock.patch("agentdock_desktop.cli._control_plane_request", return_value=None), \
                 contextlib.redirect_stdout(buf_set):
                rc2 = app_main([
                    "config", "set",
                    "tunnel_protocol=http2",
                    "clash_enabled=true",
                    "max_chars=24000",
                    f"roots={tmp},{pathlib.Path(tmp) / 'cfg'}",
                    "--json",
                ])
            self.assertEqual(rc2, 0)
            res = json.loads(buf_set.getvalue())
            self.assertTrue(res["ok"])
            loaded = load_config()
            self.assertEqual(loaded.tunnel_protocol, "http2")
            self.assertTrue(loaded.clash_enabled)
            self.assertEqual(loaded.max_chars, 24000)
            self.assertEqual(len(loaded.roots), 2)
            self.assertIn("AGENTDOCK_MAX_CHARS=24000", env_file.read_text(encoding="utf-8"))

            buf_get = io.StringIO()
            with contextlib.redirect_stdout(buf_get):
                rc3 = app_main(["config", "get", "tunnel_protocol"])
            self.assertEqual(rc3, 0)
            self.assertEqual(buf_get.getvalue().strip(), "http2")

            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_bad_key = app_main(["config", "set", "unknown_field=1"])
            self.assertEqual(rc_bad_key, 1)

            err_buf2 = io.StringIO()
            with contextlib.redirect_stderr(err_buf2):
                rc_bad_port = app_main(["config", "set", "port=80"])
            self.assertEqual(rc_bad_port, 1)

    def test_cli_status_service_and_docs(self):
        with tempfile.TemporaryDirectory() as tmp, self._isolated_env(tmp):
            save_config(AgentDockConfig(onboarding_completed=True, secret="Secret1234567890", ctrl_port=29889))

            fake_snap = {
                "overall": "green",
                "headline": "全部正常",
                "backend": "systemd",
                "server": {"running": True},
                "tunnel": {"running": True},
                "endpoints": {"local_mcp_masked": "http://127.0.0.1:8322/Secr••••••••7890/mcp"},
            }
            buf_st = io.StringIO()
            with mock.patch("agentdock_desktop.cli._control_plane_request", return_value={"ok": True, "status": fake_snap}), \
                 contextlib.redirect_stdout(buf_st):
                rc = app_main(["status", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf_st.getvalue())["status"]["overall"], "green")

            buf_srv = io.StringIO()
            with mock.patch("agentdock_desktop.cli._control_plane_request", return_value={"ok": True, "detail": "restarted"}), \
                 contextlib.redirect_stdout(buf_srv):
                rc_s = app_main(["service", "restart-tunnel", "--json"])
            self.assertEqual(rc_s, 0)
            self.assertTrue(json.loads(buf_srv.getvalue())["ok"])

            buf_docs = io.StringIO()
            with contextlib.redirect_stdout(buf_docs):
                rc_d = app_main(["docs", "--sync", "--json"])
            self.assertEqual(rc_d, 0)
            docs_json = json.loads(buf_docs.getvalue())
            self.assertTrue(pathlib.Path(docs_json["paths"]["clash_guide"]).is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
