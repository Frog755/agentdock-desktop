import dataclasses
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from starlette.testclient import TestClient

from agentdock_desktop.config import AgentDockConfig, config_file_path, generate_secret, load_config
from agentdock_desktop.supervisor import AgentDockSupervisor
from agentdock_desktop.web_api import create_control_app


class ChangesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        env = patch.dict(os.environ, AGENTDOCK_CONFIG_DIR=tmp.name, AGENTDOCK_DATA_DIR=tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.cfg = AgentDockConfig(onboarding_completed=True, secret=generate_secret(),
                                   runtime_backend="managed", tunnel_mode="off")
        self.connect(self.cfg.ctrl_port)

    def connect(self, port):
        self.sup = AgentDockSupervisor(self.cfg, enable_watchdog_loop=False, desktop_port=port)
        self.client = TestClient(create_control_app(self.sup), base_url=f"http://127.0.0.1:{port}")
        self.addCleanup(self.client.close)
        boot = self.client.get("/api/bootstrap").json()
        self.client.headers["X-AgentDock-CSRF"] = boot["csrf_token"]
        self.rev = boot["config"]["revision"]

    def post(self, op="preview", **data):
        return self.client.post("/api/config/" + op, json={"revision": self.rev, **data})

    def test_permission_preview_apply_undo(self):
        for invalid in (None, [], {}, "invalid", 2):
            self.assertEqual(self.post(no_confirm=invalid).status_code, 400)
        self.assertEqual(self.post(no_confirm="false").json()["changes"], [])
        plan = self.post(no_confirm=True).json()
        self.assertEqual(plan["changes"], [
            {"field": "no_confirm", "when": "gateway", "before": False, "after": True}])
        self.assertFalse(self.cfg.no_confirm)
        saved = self.post("apply", plan=plan["plan"]).json()["config"]
        self.assertIs(saved["no_confirm"], True)
        self.assertEqual(load_config(), dataclasses.replace(self.cfg, no_confirm=True))
        self.rev = saved["revision"]
        undo = self.post(undo=True).json()
        self.assertIs(self.post("apply", plan=undo["plan"]).json()["config"]["no_confirm"], False)
        self.assertEqual(load_config(), self.cfg)

    def test_preview_apply_undo(self):
        p = self.post(port=9100, ctrl_port=19000).json()
        self.assertEqual([c["when"] for c in p["changes"]], ["gateway", "desktop"])
        self.assertFalse(config_file_path().exists())
        res = self.post("apply", plan=p["plan"], port=9300)
        self.assertEqual(res.headers.get("cache-control"), "no-store")
        res = res.json()
        self.assertEqual(load_config().port, 9100)
        self.assertTrue(res["config"]["can_undo"])
        self.assertEqual(self.post("apply", plan=p["plan"]).status_code, 409)
        self.rev = res["config"]["revision"]
        undo = self.post(undo=True).json()
        res = self.post("apply", plan=undo["plan"]).json()
        self.assertFalse(res["config"]["can_undo"])
        self.assertEqual(load_config(), self.cfg)

    def test_secrets_and_partial_failure(self):
        secret = generate_secret()
        p = self.post(secret=secret, restart_now=True)
        self.assertNotIn(secret, p.text)
        self.assertNotIn(self.cfg.secret, p.text)
        with patch.object(self.sup, "restart_all", side_effect=OSError(secret)):
            r = self.post("apply", plan=p.json()["plan"])
        self.assertNotIn(secret, r.text)
        self.assertFalse(r.json()["action"]["ok"])
        self.assertFalse(r.json()["config"]["can_undo"])

    def test_conflict_and_expiry(self):
        self.assertEqual(self.post(port=self.cfg.ctrl_port).status_code, 400)
        p = self.post(port=9000).json()
        with patch("agentdock_desktop.changes.time.monotonic", return_value=time.monotonic() + 200):
            self.assertEqual(self.post("apply", plan=p["plan"]).status_code, 409)
        p = self.post(port=9000).json()
        config_file_path().write_text("{}")
        self.assertEqual(self.post("apply", plan=p["plan"]).status_code, 409)
        self.assertEqual(config_file_path().read_text(), "{}")

    def test_same_size_external_edit_with_preserved_timestamp_forces_new_preview(self):
        first = self.post(port=9100).json()
        self.rev = self.post("apply", plan=first["plan"]).json()["config"]["revision"]
        plan = self.post(port=9200).json()
        path = config_file_path()
        st = path.stat()
        external = path.read_bytes().replace(b'"port": 9100', b'"port": 9300')
        self.assertNotEqual(external, path.read_bytes())
        path.write_bytes(external)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.post("apply", plan=plan["plan"]).status_code, 409)
        self.assertEqual(path.read_bytes(), external)

    def test_prior_pending_visible_and_undo_survives_apply(self):
        self.sup._wanted_running = True
        p = self.post(max_chars=3210).json()
        saved = self.post("apply", plan=p["plan"]).json()
        self.rev = saved["config"]["revision"]
        activate = self.post(restart_now=True).json()
        self.assertEqual(activate["pending"], ["max_chars"])
        with patch.object(self.sup, "restart_all", return_value={"ok": True}):
            applied = self.post("apply", plan=activate["plan"]).json()
        self.assertTrue(applied["config"]["can_undo"])
        self.rev = applied["config"]["revision"]
        self.assertTrue(self.post(undo=True).json()["restart"])

    def test_undo_plan_invalidated_when_gateway_adopts_pending_save(self):
        self.sup._wanted_running = True
        plan = self.post(max_chars=3123).json()
        saved = self.post("apply", plan=plan["plan"]).json()
        self.rev = saved["config"]["revision"]
        undo = self.post(undo=True).json()
        self.assertFalse(undo["restart"])
        self.sup._adopt_saved()
        self.assertEqual(self.post("apply", plan=undo["plan"]).status_code, 409)
        self.assertEqual(load_config().max_chars, 3123)
        self.assertTrue(self.post(undo=True).json()["restart"])

    def test_undo_respects_explicit_stop_after_apply(self):
        self.sup._wanted_running = True
        plan = self.post(max_chars=12345, restart_now=True).json()
        with patch.object(self.sup, "restart_all", side_effect=self.sup._adopt_saved):
            saved = self.post("apply", plan=plan["plan"]).json()
        self.rev = saved["config"]["revision"]
        self.sup.stop_all()
        undo = self.post(undo=True).json()
        self.assertFalse(undo["restart"])
        with patch.object(self.sup, "restart_all") as restart:
            self.assertEqual(self.post("apply", plan=undo["plan"]).status_code, 200)
            restart.assert_not_called()
        self.assertFalse(self.sup.wanted_running)
        self.assertEqual(load_config(), self.cfg)

    def test_repaired_legacy_roots_cannot_be_reintroduced_by_undo(self):
        self.cfg.roots = ["relative"]
        self.assertEqual(self.post(roots=["relative"]).status_code, 400)
        preview = self.post(roots=[self.cfg.workspace]).json()
        self.assertFalse(preview["reversible"])
        saved = self.post("apply", plan=preview["plan"]).json()
        self.assertFalse(saved["config"]["can_undo"])
        self.rev = saved["config"]["revision"]
        self.assertEqual(self.post(undo=True).status_code, 409)
        self.assertEqual(load_config().roots, [self.cfg.workspace])

    def test_mixed_save_and_revert_preserve_live_gateway(self):
        self.sup._wanted_running = True
        plan = self.post(port=9123, update_prerelease=False).json()
        saved = self.post("apply", plan=plan["plan"]).json()
        self.assertFalse(self.sup.cfg.update_prerelease)
        self.assertEqual(self.sup.cfg.port, self.cfg.port)
        self.assertEqual(load_config().port, 9123)
        self.rev = saved["config"]["revision"]
        undo = self.post(undo=True).json()
        self.assertFalse(undo["restart"])
        self.post("apply", plan=undo["plan"])
        self.assertEqual(self.sup.cfg, self.cfg)
        self.assertEqual(load_config(), self.cfg)

    def test_fallback_port_and_write_root_validation(self):
        self.connect(19231)
        self.assertTrue(self.sup.probe_status(False, False)["configuration"]["desktop_pending"])
        self.assertEqual(self.post(port=19231, ctrl_port=19232).status_code, 400)
        for bad in ("relative", os.pathsep.join([self.cfg.workspace, self.cfg.workspace])):
            self.assertEqual(self.post(roots=[bad]).status_code, 400)
        self.assertFalse(config_file_path().exists())

    def test_repaired_domain_cannot_be_restored_by_undo(self):
        self.cfg.public_domain = "https://user:legacy@example.invalid"
        plan = self.post(public_domain="new.example").json()
        saved = self.post("apply", plan=plan["plan"])
        self.assertNotIn("legacy", saved.text)
        self.rev = saved.json()["config"]["revision"]
        self.assertEqual(self.post(undo=True).status_code, 409)
        self.assertEqual(load_config().public_domain, "new.example")

    def test_health_without_instance_does_not_confirm_configuration(self):
        health = (200, {"ok": True, "service": "agentdock-mcp"}, 0.1)
        with patch("agentdock_desktop.supervisor._http_get_json", return_value=health):
            self.assertTrue(self.sup._wait_server_ready(check_proc=False))
            state = self.sup.probe_status(False, False)["configuration"]
        self.assertIsNone(state["running"])
        self.assertEqual(state["phase"], "unverified")

    def test_preview_apply_csrf_and_stale_wizard(self):
        for op in ("preview", "apply"):
            self.assertEqual(self.client.post("/api/config/" + op, json={},
                                              headers={"X-AgentDock-CSRF": ""}).status_code, 403)
        plan = self.post(max_chars=12000).json()
        self.post("apply", plan=plan["plan"])
        res = self.client.post("/api/onboarding/complete", json={"revision": self.rev, "max_chars": 10001})
        self.assertEqual(res.status_code, 409)
        self.assertEqual(load_config().max_chars, 12000)

    def test_desktop_port_still_bound_until_relaunch(self):
        plan = self.post(ctrl_port=19333).json()
        self.rev = self.post("apply", plan=plan["plan"]).json()["config"]["revision"]
        self.assertEqual(self.post(port=self.cfg.ctrl_port).status_code, 400)
        self.assertEqual(load_config().port, self.cfg.port)

    def test_preview_hides_invalid_legacy_domain_during_repair(self):
        self.cfg.public_domain = "https://user:oldpass@example.org"
        result = self.post(public_domain="example.org")
        self.assertEqual(result.status_code, 200)
        self.assertNotIn("oldpass", result.text)
        self.assertFalse(result.json()["reversible"])

    def test_pending_gateway_save_keeps_immediate_preferences_live(self):
        self.sup._wanted_running = True
        self.sup.update_config(dataclasses.replace(self.cfg, port=9292, update_prerelease=False))
        self.assertEqual(self.sup.cfg.port, self.cfg.port)
        self.assertFalse(self.sup.cfg.update_prerelease)
        self.assertEqual(self.sup.saved_cfg.port, 9292)

    def test_long_outage_keeps_backoff_bounded(self):
        r = self.sup._restart["server"]
        r.failures = 2048
        r.record_exit(1.0)
        self.assertGreater(r.next_at, 1)
        self.assertLess(r.next_at, 3600)

    def test_recovery_and_generation(self):
        sup = self.sup
        sup._wanted_running = True
        sup.update_config(dataclasses.replace(self.cfg, port=9922))
        self.assertTrue(sup.probe_status(False, False)["configuration"]["pending"])
        sup.update_config(dataclasses.replace(self.cfg, ctrl_port=19224))
        sup._restart["server"].record_exit(time.monotonic())
        st = sup.probe_status(False, False)
        self.assertFalse(st["configuration"]["pending"])
        self.assertTrue(st["configuration"]["desktop_pending"])
        self.assertEqual(st["watchdog"]["recovery"][0]["component"], "server")
