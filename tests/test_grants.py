import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from starlette.testclient import TestClient

from agentdock_desktop.config import AgentDockConfig, generate_secret
from agentdock_desktop.supervisor import AgentDockSupervisor
from agentdock_desktop.web_api import create_control_app
from scripts import connector_grants as grants


class GrantTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "review-links.sqlite3"
        env = patch.dict(os.environ, AGENTDOCK_CONFIG_DIR=tmp.name, AGENTDOCK_DATA_DIR=tmp.name)
        env.start()
        self.addCleanup(env.stop)

    def test_expiry_and_scope(self):
        token = grants.issue(self.db, "reader", "read", 15, {"one": "hello"})
        self.assertNotIn(token.encode(), self.db.read_bytes())
        if os.name != "nt":
            self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        key = grants.digest(token)
        with self.assertRaises(ValueError):
            grants.use(self.db, key, note="no")
        with patch.object(grants.time, "time", return_value=time.time() + 901):
            self.assertIsNone(grants.role_for(self.db, key))
            with self.assertRaises(ValueError):
                grants.use(self.db, key)
            self.assertEqual(grants.manage(self.db), [])

    def test_input_constraints(self):
        for files in ({}, {"a": "a" * 524289}, {"../b": ""}, {".env": ""}, {"key.pem": ""},
                      {"foo": "a\x00b"}, {"file": None}):
            with self.assertRaises(ValueError):
                grants.issue(self.db, "reader", "read", 60, files)
        with self.assertRaises(ValueError):
            grants.issue(self.db, "reader", "other", 60, {"a": ""})
        self.assertFalse(self.db.exists())

    def test_feedback_and_call_limits_are_transactional(self):
        key = grants.digest(grants.issue(self.db, "review", "comment", 15, {"test": "one"}))
        for i in range(20):
            grants.use(self.db, key, note=str(i))
        with self.assertRaises(ValueError):
            grants.use(self.db, key, note="extra")
        row, = grants.manage(self.db)
        self.assertEqual((len(row["notes"]), row["calls"]), (20, 20))
        with grants.database(self.db) as db:
            db.execute("UPDATE grants SET calls=999")
        self.assertEqual(grants.use(self.db, key), {"test": "one"})
        with self.assertRaises(ValueError):
            grants.use(self.db, key)
        self.assertEqual(grants.manage(self.db)[0]["calls"], 1000)
        self.assertIsNone(grants.role_for(self.db, key))
        grants.manage(self.db, row["id"])
        with self.assertRaises(ValueError):
            grants.use(self.db, key)

    def test_one_time_address_and_revoke(self):
        cfg = AgentDockConfig(secret=generate_secret(), runtime_backend="managed", tunnel_mode="off")
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        client = TestClient(create_control_app(sup), base_url="http://127.0.0.1:18322")
        url = "/api/grants"
        self.assertEqual(client.post(url, json={}).status_code, 403)
        client.headers["X-AgentDock-CSRF"] = client.get("/api/bootstrap").json()["csrf_token"]
        r = client.post(url, json=dict(action="issue", name="test", minutes=15, role="read", files={"a": "PRIVATE"}))
        self.assertEqual(r.headers["cache-control"], "no-store")
        token = r.json()["endpoints"]["local"].split("/")[-2]
        self.assertNotIn(cfg.secret, r.text)
        self.assertNotIn(token, sup._redact_text(token))
        r = client.post(url, json={})
        self.assertNotIn(token, r.text)
        self.assertNotIn("PRIVATE", r.text)
        grant = r.json()["grants"][0]
        r = client.post(url, json=dict(action="revoke", id=grant["id"]))
        self.assertEqual(r.json()["grants"], [])
        self.assertIsNone(grants.role_for(self.db, grants.digest(token)))

    def test_bool_minutes_and_symlink_db_and_non_http_scope(self):
        import asyncio
        with self.assertRaises(ValueError):
            grants.issue(self.db, "reader", "read", True, {"a": "ok"})
        if os.name != "nt":
            target = self.db.with_name("real.sqlite3")
            target.write_bytes(b"")
            self.db.symlink_to(target)
            with self.assertRaises(OSError):
                grants.issue(self.db, "reader", "read", 15, {"a": "ok"})
            self.assertIsNone(grants.role_for(self.db, "0" * 64))

        called = []

        async def primary(scope, receive, send):
            called.append(scope["type"])

        router = grants.with_reviews(primary, self.db)
        asyncio.run(router({"type": "websocket", "path": "/adg_" + "a" * 43 + "/mcp"}, None, None))
        self.assertEqual(called, ["websocket"])
