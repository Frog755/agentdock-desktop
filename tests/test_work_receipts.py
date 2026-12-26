"""Durable receipts, authenticated local queries and whole-batch undo."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from starlette.testclient import TestClient

from agentdock_desktop.config import AgentDockConfig
from agentdock_desktop.receipts import journal
from agentdock_desktop.supervisor import AgentDockSupervisor
from agentdock_desktop.web_api import create_control_app


class WorkReceiptsTests(unittest.TestCase):
    bid = "20261226-103000-abcdef"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.workspace = base / "ws"
        self.project = self.workspace / "atlas"
        self.project.mkdir(parents=True)
        self.root = base / "data/backups"
        self.day = self.root / "2026-12-26"
        self.day.mkdir(parents=True)
        self.path = journal.location(self.root, self.bid)
        env = mock.patch.dict(os.environ, AGENTDOCK_DATA_DIR=str(base / "data"),
                              AGENTDOCK_CONFIG_DIR=str(base / "config"))
        env.start()
        self.addCleanup(env.stop)
        cfg = AgentDockConfig(workspace=str(self.workspace), runtime_backend="managed",
                              secret="opaque-credential-for-testing")
        self.sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        self.connect()

    def connect(self):
        self.client = TestClient(create_control_app(self.sup), base_url="http://127.0.0.1:18322")
        self.addCleanup(self.client.close)
        self.headers = {"X-AgentDock-CSRF": self.client.get("/api/bootstrap").json()["csrf_token"]}

    def post(self, action="detail", status=200, **kwargs):
        response = self.client.post("/api/receipts", headers=self.headers,
                                    json={"action": action, "id": self.bid, **kwargs})
        self.assertEqual(response.status_code, status, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response.json()

    def prepare(self, *names, new=b"after\n"):
        entries = []
        for name in names:
            target = self.project / name
            backup = ""
            if name != "new.txt":
                backup = str(self.day / ("snapshot-" + name))
                target.write_bytes(b"before\n")
                Path(backup).write_bytes(target.read_bytes())
            entries.append((target, backup, hashlib.sha256(new).hexdigest()))
        with journal.record(self.root, self.bid, "edit_file", "Claude", entries):
            for target, _, _ in entries:
                target.write_bytes(new)

    def test_reconnect_search_diff_restore_and_replay(self):
        self.prepare("main.py")
        self.connect()
        for query in (self.bid, "ATLAS", "main.py", "Claude"):
            rows = self.post("list", query=query)["receipts"]
            self.assertEqual([r["id"] for r in rows], [self.bid])
            self.assertNotIn("diff", rows[0]["files"][0])
        row = self.post()["receipt"]
        self.assertTrue(row["can_undo"])
        diff = row["files"][0]["diff"]
        self.assertIn("-before\n+after", diff)
        self.post("undo", 400)
        result = self.post("undo", confirm=self.bid)["receipt"]
        self.assertEqual(result["status"], "undone")
        self.assertEqual(result["restored"], 1)
        self.assertEqual((Path(result["recovery"]) / "0").read_bytes(), b"after\n")
        self.assertEqual((self.project / "main.py").read_bytes(), b"before\n")
        self.assertEqual(result["files"][0]["diff"], diff)
        self.post("undo", 409, confirm=self.bid)

    def test_diff_counts_before_clipping_and_after_undo(self):
        self.prepare("theme.css", "new.txt", new=b"+" * 33000 + b"\nlast")
        for action in ("detail", "undo"):
            edited, created = self.post(action, confirm=self.bid)["receipt"]["files"]
            self.assertIn("差异已截断", edited["diff"])
            self.assertEqual((edited["added"], edited["removed"]), (2, 1))
            self.assertEqual((created["added"], created["removed"]), (2, 0))

    def test_preview_skips_excessive_lines_including_cr_only_files(self):
        self.prepare("long", new=b"line\r" * 8100)
        file, = self.post()["receipt"]["files"]
        self.assertIn("行数过多", file["diff"])
        self.assertNotIn("added", file)

    def test_diff_distinguishes_line_endings_without_changing_file_bytes(self):
        self.prepare("lines", new=b"before\r\nnext\rlast")
        file, = self.post()["receipt"]["files"]
        self.assertIn("-before\n+before ⟨CRLF⟩\n+next ⟨CR⟩\n+last\n\\ 文件末尾无换行", file["diff"])
        self.assertEqual((file["added"], file["removed"]), (3, 1))
        self.assertEqual((self.project / "lines").read_bytes(), b"before\r\nnext\rlast")

    def test_diff_preserves_inline_separators_and_real_line_numbers(self):
        content = "part\fpart\u2028part\u2029end\nnext\r\n"
        self.prepare("lines", new=content.encode())
        file, = self.post()["receipt"]["files"]
        self.assertEqual((file["added"], file["removed"]), (2, 1))
        self.assertNotIn("文件末尾无换行", file["diff"])
        self.assertIn("+part\fpart\u2028part\u2029end\n+next ⟨CRLF⟩", file["diff"])

    def test_search_identifies_matching_file_and_keeps_recovery_order(self):
        self.prepare("first", "second")
        for query in ("SECOND", "atlas/second", r"atlas\second"):
            row, = self.post("list", more=True, query=query)["receipts"]
            self.assertEqual(row["match_index"], 1)
            self.assertEqual([f["name"] for f in row["files"]], ["first", "second"])
        self.assertEqual(self.post("list", query="missing")["receipts"], [])
        self.assertNotIn("match_index", self.post()["receipt"])

    def test_later_edit_blocks_entire_batch_and_preserves_original_diff(self):
        self.prepare("first", "second")
        (self.project / "second").write_bytes(b"later")
        row = self.post()["receipt"]
        self.assertFalse(row["can_undo"])
        self.assertIn("+after", row["files"][1]["diff"])
        self.post("undo", 409, confirm=self.bid)
        self.assertEqual((self.project / "first").read_bytes(), b"after\n")
        self.assertEqual((self.project / "second").read_bytes(), b"later")

    def test_same_bytes_replacement_and_missing_snapshot(self):
        self.prepare("file")
        replacement = self.project / "replacement"
        replacement.write_bytes(b"after\n")
        replacement.replace(self.project / "file")
        self.post("undo", 409, confirm=self.bid)
        (self.day / "snapshot-file").rename(self.day / "gone")
        self.assertIn("快照", self.post()["receipt"]["files"][0]["problem"])

    def test_missing_snapshot_flagged_on_home_and_blocks_undo(self):
        self.prepare("abc")
        (self.day / "snapshot-abc").rename(self.day / "gone")
        row = self.post("list")["receipts"][0]
        self.assertIn("快照", row["files"][0]["problem"])
        self.post("undo", 409, confirm=self.bid)
        self.assertEqual((self.project / "abc").read_bytes(), b"after\n")

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_snapshot_permission_change_blocks_restore(self):
        self.prepare("main.py")
        snapshot = self.day / "snapshot-main.py"
        snapshot.chmod((snapshot.stat().st_mode & 0o777) ^ 0o100)
        self.assertFalse(self.post()["receipt"]["can_undo"])
        self.post("undo", 409, confirm=self.bid)
        self.assertEqual((self.project / "main.py").read_bytes(), b"after\n")

    def test_incomplete_batch_cannot_undo_only_remaining_files(self):
        self.prepare("one", "two")
        rec = json.loads(self.path.read_text(encoding="utf-8"))
        rec["files"].pop()
        journal.save(self.path, rec)
        self.assertFalse(self.post()["receipt"]["can_undo"])
        self.post("undo", 409, confirm=self.bid)
        for name in ("one", "two"):
            self.assertEqual((self.project / name).read_bytes(), b"after\n")

    def test_duplicate_normalized_target_rejected_before_undo(self):
        self.prepare("one")
        rec = json.loads(self.path.read_text(encoding="utf-8"))
        rec["files"].append(dict(rec["files"][0], target=str(self.project) + "/./one"))
        rec["file_count"] = 2
        journal.save(self.path, rec)
        self.post("undo", 400, confirm=self.bid)
        self.assertEqual((self.project / "one").read_bytes(), b"after\n")

    def test_snapshot_bytes_rechecked_between_detail_and_undo(self):
        self.prepare("one", "two")
        self.assertTrue(self.post()["receipt"]["can_undo"])
        (self.day / "snapshot-two").write_bytes(b"changed\n")
        self.post("undo", 409, confirm=self.bid)
        self.assertEqual((self.project / "one").read_bytes(), b"after\n")
        self.assertEqual((self.project / "two").read_bytes(), b"after\n")

    def test_missing_identity_cannot_authorize_undo(self):
        self.prepare("abc")
        record = json.loads(self.path.read_text())
        del record["files"][0]["identity"]
        journal.save(self.path, record)
        self.assertFalse(self.post()["receipt"]["can_undo"])
        self.post("undo", 409, confirm=self.bid)

    def test_incomplete_snapshot_metadata_cannot_turn_edit_into_creation(self):
        self.prepare("existing")
        rec = json.loads(self.path.read_text())
        item = rec["files"][0]
        item.update(backup="", before="")
        with mock.patch("agentdock_desktop.receipts.send2trash") as trash:
            for missing_mode in (False, True):
                if missing_mode:
                    del item["backup_mode"]
                journal.save(self.path, rec)
                self.assertFalse(self.post()["receipt"]["can_undo"])
                self.post("undo", 409, confirm=self.bid)
            trash.assert_not_called()
        self.assertEqual((self.project / "existing").read_bytes(), b"after\n")

    def test_new_file_uses_trash(self):
        self.prepare("new.txt")
        with mock.patch("agentdock_desktop.receipts.send2trash") as trash:
            result = self.post("undo", confirm=self.bid)["receipt"]
            trash.assert_called_once_with(str(self.project / "new.txt"))
        self.assertFalse(result["can_undo"])

    def test_partial_failure_is_durable(self):
        self.prepare("file", "new.txt")
        with mock.patch("agentdock_desktop.receipts.send2trash", side_effect=OSError()):
            self.post("undo", 409, confirm=self.bid)
        row = self.post()["receipt"]
        self.assertEqual((row["status"], row["restored"]), ("partial", 1))
        self.assertTrue((Path(row["recovery"]) / "1").is_file())
        self.post("undo", 409, confirm=self.bid)

    def test_access_rechecked_and_response_redacted(self):
        self.prepare("notes", new=self.sup.cfg.secret.encode())
        self.assertNotIn(self.sup.cfg.secret, str(self.post()))
        self.assertEqual(self.client.post("/api/receipts", json={}).status_code, 403)
        self.post(status=400, id="../invalid")
        self.sup.saved_cfg = AgentDockConfig(workspace=str(self.workspace / "other"))
        row = self.post()["receipt"]
        self.assertNotIn("notes", str(row))
        self.assertFalse(row["can_undo"])
        self.post("undo", 409, confirm=self.bid)

    def test_sensitive_and_oversize_files(self):
        self.prepare(".env.local", "big.txt", new=b"x" * (journal.PREVIEW_LIMIT + 1))
        files = self.post()["receipt"]["files"]
        self.assertIn("敏感", files[0]["diff"])
        self.assertIn("预算", files[1]["diff"])
        self.assertFalse(list(self.path.parent.glob("*.after")))

    def test_damaged_post_image_is_not_confirmed(self):
        with mock.patch.object(journal, "private_copy", side_effect=lambda src, dest: dest.write_bytes(b"bad")):
            with self.assertRaises(OSError):
                self.prepare("one")
        self.assertEqual(self.post()["receipt"]["status"], "unconfirmed")
        self.post("undo", 409, confirm=self.bid)

    def test_receipt_collision_does_not_touch_target(self):
        target = self.project / "existing"
        target.write_bytes(b"unchanged")
        with journal.record(self.root, self.bid, "edit_file", "Codex", [(target, "", "")]):
            target.write_bytes(b"changed")
        with self.assertRaises(FileExistsError):
            with journal.record(self.root, self.bid, "write_file", "Codex", [(target, "", "")]):
                target.write_bytes(b"overwritten")
        self.assertEqual(target.read_bytes(), b"changed")

    def test_pending_and_failed_write_never_offer_undo(self):
        target = self.project / "new.txt"
        with self.assertRaises(OSError):
            with journal.record(self.root, self.bid, "write_file", "Codex", [(target, "", "")]):
                self.assertEqual(self.post()["receipt"]["status"], "pending")
                raise OSError("interrupted")
        row = self.post()["receipt"]
        self.assertEqual(row["status"], "unconfirmed")
        self.assertFalse(row["can_undo"])
        self.post("undo", 409, confirm=self.bid)

    def test_orphaned_after_file_blocks_undo_even_without_file_count(self):
        self.prepare("one", "two")
        rec = json.loads(self.path.read_text(encoding="utf-8"))
        rec.pop("file_count", None)
        rec["files"].pop()
        journal.save(self.path, rec)
        self.assertFalse(self.post()["receipt"]["can_undo"])
        self.post("undo", 409, confirm=self.bid)

    def test_precopy_failure_cleans_up_recovery_dir(self):
        self.prepare("one")
        with mock.patch.object(journal, "private_copy", side_effect=OSError("disk full")):
            self.post("undo", 503, confirm=self.bid)
        self.assertEqual(list(self.path.parent.glob(f"{self.bid}-*")), [])

    @unittest.skipIf(os.name == "nt", "POSIX permission bits")
    def test_mutation_lock_file_is_private(self):
        with journal.mutation_lock(self.root):
            lock_path = self.root / ".writes.lock"
            self.assertEqual(lock_path.stat().st_mode & 0o777, 0o600)
