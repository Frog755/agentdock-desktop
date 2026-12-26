"""Stage 5 tests: self-updater version parsing, SHA256, safe extraction, API, and UI checks."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from starlette.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop.config import AgentDockConfig
from agentdock_desktop.platform_compat import IS_WINDOWS
from agentdock_desktop.supervisor import AgentDockSupervisor, _find_free_port
from agentdock_desktop.updater import (
    UpdateManager,
    build_download_url,
    compare_versions,
    detect_install_mode,
    expected_asset_name,
    normalize_github_mirror,
    parse_expanded_assets_html,
    parse_releases_atom,
    parse_sha256sums,
    parse_version,
    safe_extract_archive,
    select_target_release,
    verify_file_sha256,
)
from agentdock_desktop.web_api import create_control_app


def _make_mock_release_archive(asset_name: str, exe_name: str) -> bytes:
    buf = io.BytesIO()
    if asset_name.endswith(".zip"):
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(exe_name, b"fake-binary-v99")
            zf.writestr("_internal/marker.txt", b"ok")
    else:
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for rel, data in ((f"AgentDock/{exe_name}", b"fake-binary-v99"), ("AgentDock/_internal/marker.txt", b"ok")):
                ti = tarfile.TarInfo(rel)
                ti.size = len(data)
                ti.mode = 0o755 if rel.endswith(exe_name) else 0o644
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class Stage5UpdaterTests(unittest.TestCase):
    def setUp(self):
        clean_proxy = {k: "" for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
        clean_proxy.update({"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"})
        patcher = mock.patch.dict(os.environ, clean_proxy)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_version_parsing_and_comparison(self):
        self.assertEqual(parse_version("3.0.0a3"), parse_version("v3.0.0-alpha.3"))
        self.assertEqual(compare_versions("v3.0.0-alpha.3", "3.0.0a3"), 0)
        self.assertEqual(compare_versions("v3.0.0-alpha.4", "3.0.0a3"), 1)
        self.assertEqual(compare_versions("v3.0.0-beta.1", "v3.0.0-alpha.9"), 1)
        self.assertEqual(compare_versions("v3.0.0-rc.1", "v3.0.0-beta.2"), 1)
        self.assertEqual(compare_versions("v3.0.0", "v3.0.0-rc.5"), 1)
        self.assertEqual(compare_versions("v3.0.1", "v3.0.0"), 1)
        self.assertEqual(compare_versions("3.0.0a2", "3.0.0a3"), -1)

    def test_select_target_release_channels(self):
        releases = [
            {"tag_name": "v3.1.0-alpha.1", "prerelease": True, "draft": True, "assets": []},
            {"tag_name": "v3.0.0-alpha.5", "prerelease": True, "draft": False, "assets": []},
            {"tag_name": "v2.9.5", "prerelease": False, "draft": False, "assets": []},
        ]
        sel_pre = select_target_release(releases, current_version="3.0.0a3", include_prerelease=True)
        self.assertIsNotNone(sel_pre)
        self.assertEqual(sel_pre["tag_name"], "v3.0.0-alpha.5")
        self.assertTrue(sel_pre["has_update"])

        sel_stable = select_target_release(releases, current_version="3.0.0a3", include_prerelease=False)
        self.assertIsNotNone(sel_stable)
        self.assertEqual(sel_stable["tag_name"], "v2.9.5")
        self.assertFalse(sel_stable["has_update"])

    def test_mirror_normalization_and_sha256(self):
        self.assertEqual(normalize_github_mirror("https://ghfast.top"), "https://ghfast.top/")
        self.assertEqual(normalize_github_mirror("http://127.0.0.1:8080"), "http://127.0.0.1:8080/")
        self.assertEqual(normalize_github_mirror("http://evil.example.com/"), "")
        self.assertEqual(normalize_github_mirror("javascript:alert(1)"), "")
        self.assertEqual(
            build_download_url("https://github.com/a/b.zip", "https://ghfast.top"),
            "https://ghfast.top/https://github.com/a/b.zip",
        )

        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "bundle.bin"
            p.write_bytes(b"agentdock-payload")
            digest = hashlib.sha256(b"agentdock-payload").hexdigest()
            sums = parse_sha256sums(f"{digest}  dist/bundle.bin\n")
            self.assertEqual(sums["bundle.bin"], digest)
            self.assertTrue(verify_file_sha256(p, digest))
            self.assertFalse(verify_file_sha256(p, "0" * 64))

    def test_safe_extract_unwraps_and_blocks_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            # 1) Tarball with nested AgentDock/ wrapper
            tar_bytes = _make_mock_release_archive("AgentDock-linux-x86_64.tar.gz", "AgentDock")
            tar_file = tmp_path / "AgentDock-linux-x86_64.tar.gz"
            tar_file.write_bytes(tar_bytes)
            payload_tar = safe_extract_archive(tar_file, tmp_path / "out_tar")
            self.assertTrue((payload_tar / "AgentDock").is_file())
            self.assertTrue((payload_tar / "_internal" / "marker.txt").is_file())

            # 2) Flat Windows zip
            zip_bytes = _make_mock_release_archive("AgentDock-windows-x64.zip", "AgentDock.exe")
            zip_file = tmp_path / "AgentDock-windows-x64.zip"
            zip_file.write_bytes(zip_bytes)
            payload_zip = safe_extract_archive(zip_file, tmp_path / "out_zip")
            self.assertTrue((payload_zip / "AgentDock.exe").is_file())

            # 3) Path traversal rejected
            bad_zip = tmp_path / "bad.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", b"boom")
            with self.assertRaises(ValueError):
                safe_extract_archive(bad_zip, tmp_path / "out_bad")

    def test_detect_install_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            tp = pathlib.Path(tmp)
            self.assertEqual(detect_install_mode(root=tp, frozen=False)["mode"], "wheel")
            (tp / ".git").mkdir()
            self.assertEqual(detect_install_mode(root=tp, frozen=False)["mode"], "git")

    def test_web_api_update_check_apply_and_checksum_validation(self):
        asset_name = expected_asset_name() or "AgentDock-linux-x86_64.tar.gz"
        exe_name = "AgentDock.exe" if IS_WINDOWS else "AgentDock"
        archive_bytes = _make_mock_release_archive(asset_name, exe_name)
        good_sha = hashlib.sha256(archive_bytes).hexdigest()
        sums_holder = {"text": f"{good_sha}  {asset_name}\n"}

        port = _find_free_port(28722)
        base_url = f"http://127.0.0.1:{port}"

        class _MockGHHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/releases"):
                    payload = json.dumps([
                        {
                            "tag_name": "v9.9.9",
                            "name": "v9.9.9",
                            "prerelease": False,
                            "draft": False,
                            "published_at": "2026-12-13T12:00:00Z",
                            "body": "Test release notes",
                            "html_url": f"{base_url}/html",
                            "assets": [
                                {
                                    "name": asset_name,
                                    "size": len(archive_bytes),
                                    "browser_download_url": f"{base_url}/dl/{asset_name}",
                                },
                                {
                                    "name": "SHA256SUMS.txt",
                                    "size": len(sums_holder["text"]),
                                    "browser_download_url": f"{base_url}/dl/SHA256SUMS.txt",
                                },
                            ],
                        }
                    ]).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif self.path == f"/dl/{asset_name}":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(archive_bytes)))
                    self.end_headers()
                    self.wfile.write(archive_bytes)
                elif self.path == "/dl/SHA256SUMS.txt":
                    raw = sums_holder["text"].encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format, *args):
                return

        srv = HTTPServer(("127.0.0.1", port), _MockGHHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        with tempfile.TemporaryDirectory() as tmp:
            old_cfg = os.environ.get("AGENTDOCK_CONFIG_DIR")
            old_data = os.environ.get("AGENTDOCK_DATA_DIR")
            try:
                os.environ["AGENTDOCK_CONFIG_DIR"] = tmp
                os.environ["AGENTDOCK_DATA_DIR"] = os.path.join(tmp, "data")
                cfg = AgentDockConfig(onboarding_completed=True, secret="UpdateTestSecret99", tunnel_mode="off")
                sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
                upd = UpdateManager(sup, releases_api_url=f"{base_url}/releases")
                app = create_control_app(sup, updater=upd)
                client = TestClient(app, base_url="http://127.0.0.1:18322")

                boot = client.get("/api/bootstrap").json()
                self.assertIn("version", boot)
                self.assertIn("install", boot)
                csrf = boot["csrf_token"]

                # Check endpoint finds mock v9.9.9
                chk = client.get("/api/update/check").json()
                self.assertTrue(chk["ok"])
                self.assertTrue(chk["has_update"])
                self.assertEqual(chk["latest_tag"], "v9.9.9")
                self.assertTrue(chk["has_checksum"])

                # Apply endpoint enforces CSRF when Origin is present
                no_csrf = client.post(
                    "/api/update/apply",
                    json={},
                    headers={"Host": "127.0.0.1:18322", "Origin": "http://127.0.0.1:18322"},
                )
                self.assertEqual(no_csrf.status_code, 403)
                _ = csrf

                # Dry-run frozen update against mock server succeeds with valid SHA256
                fake_mode = {
                    "mode": "frozen",
                    "label": "预编译包",
                    "root": tmp,
                    "writable": True,
                    "can_auto_update": True,
                    "reason": "",
                }
                with mock.patch("agentdock_desktop.updater.detect_install_mode", return_value=fake_mode):
                    upd.start_update(dry_run=True)
                    deadline = time.monotonic() + 10.0
                    st = {}
                    while time.monotonic() < deadline:
                        st = client.get("/api/update/status").json()
                        if st["state"] in ("done", "error"):
                            break
                        time.sleep(0.05)
                    self.assertEqual(st.get("state"), "done", msg=st)

                    # Tampered checksum triggers error
                    sums_holder["text"] = f"{'f' * 64}  {asset_name}\n"
                    upd.start_update(dry_run=True)
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        st = client.get("/api/update/status").json()
                        if st["state"] in ("done", "error"):
                            break
                        time.sleep(0.05)
                    self.assertEqual(st.get("state"), "error")
                    self.assertIn("SHA256", st.get("error", ""))
            finally:
                srv.shutdown()
                srv.server_close()
                if old_cfg is None:
                    os.environ.pop("AGENTDOCK_CONFIG_DIR", None)
                else:
                    os.environ["AGENTDOCK_CONFIG_DIR"] = old_cfg
                if old_data is None:
                    os.environ.pop("AGENTDOCK_DATA_DIR", None)
                else:
                    os.environ["AGENTDOCK_DATA_DIR"] = old_data

    def test_ui_web_ai_focus_and_gemini_web_guide(self):
        html = (ROOT / "agentdock_desktop" / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn("软件更新", html)
        self.assertIn("Gemini 网页端", html)
        self.assertIn("Connected Apps", html)
        self.assertIn("Add a custom app", html)
        self.assertNotIn("Cursor / Windsurf", html)
        self.assertNotIn("Gemini CLI（原生接入）", html)
        self.assertNotIn("Claude Code CLI", html)

    def test_atom_fallback_when_github_api_rate_limited(self):
        asset_name = expected_asset_name() or "AgentDock-linux-x86_64.tar.gz"
        port = _find_free_port(28822)
        base_url = f"http://127.0.0.1:{port}"
        atom_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v9.9.9</id>
    <updated>2026-12-13T14:00:00Z</updated>
    <link rel="alternate" type="text/html" href="{base_url}/releases/tag/v9.9.9"/>
    <title>v9.9.9</title>
    <content type="html">&lt;p&gt;Fallback release notes&lt;/p&gt;</content>
  </entry>
</feed>"""
        assets_html = (
            f'<a href="/Frog755/agentdock-desktop/releases/download/v9.9.9/{asset_name}">pkg</a>'
            '<a href="/Frog755/agentdock-desktop/releases/download/v9.9.9/SHA256SUMS.txt">sums</a>'
        )
        parsed_atom = parse_releases_atom(atom_xml)
        self.assertEqual(parsed_atom[0]["tag_name"], "v9.9.9")
        self.assertEqual(parsed_atom[0]["body"], "Fallback release notes")
        parsed_assets = parse_expanded_assets_html(assets_html, "v9.9.9", base_origin=base_url)
        self.assertEqual([a["name"] for a in parsed_assets], [asset_name, "SHA256SUMS.txt"])

        class _RateLimitedHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/api/releases"):
                    body = b'{"message": "API rate limit exceeded"}'
                    self.send_response(403)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/releases.atom":
                    raw = atom_xml.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/atom+xml")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                elif self.path.startswith("/expanded/"):
                    raw = assets_html.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format, *args):
                return

        srv = HTTPServer(("127.0.0.1", port), _RateLimitedHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            cfg = AgentDockConfig(onboarding_completed=True, secret="AtomFallbackSecret99", tunnel_mode="off")
            sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
            upd = UpdateManager(
                sup,
                releases_api_url=f"{base_url}/api/releases",
                releases_atom_url=f"{base_url}/releases.atom",
                assets_url_tmpl=f"{base_url}/expanded/{{tag}}",
                latest_manifest_url=f"{base_url}/latest.json",
                tag_manifest_tmpl=f"{base_url}/tag-manifest/{{tag}}",
            )
            res = upd.check_for_updates(force=True)
            self.assertTrue(res["ok"])
            self.assertTrue(res["has_update"])
            self.assertEqual(res["latest_tag"], "v9.9.9")
            self.assertEqual(res["asset_name"], asset_name)
            self.assertTrue(res["has_checksum"])
            self.assertIn("Fallback release notes", res["release_notes"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_stable_channel_uses_static_latest_json_without_api(self):
        asset_name = expected_asset_name() or "AgentDock-linux-x86_64.tar.gz"
        port = _find_free_port(28922)
        base_url = f"http://127.0.0.1:{port}"
        manifest = {
            "tag_name": "v9.0.0",
            "name": "v9.0.0",
            "version": "9.0.0",
            "prerelease": False,
            "published_at": "2026-12-13T15:00:00Z",
            "html_url": f"{base_url}/releases/tag/v9.0.0",
            "assets": [
                {
                    "name": asset_name,
                    "size": 12345,
                    "browser_download_url": f"{base_url}/dl/{asset_name}",
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 99,
                    "browser_download_url": f"{base_url}/dl/SHA256SUMS.txt",
                },
            ],
        }

        class _StaticManifestHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/latest.json":
                    raw = json.dumps(manifest).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format, *args):
                return

        srv = HTTPServer(("127.0.0.1", port), _StaticManifestHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            cfg = AgentDockConfig(onboarding_completed=True, secret="StaticManifestSecret99", tunnel_mode="off")
            sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
            upd = UpdateManager(
                sup,
                releases_api_url=f"{base_url}/api-broken",
                releases_atom_url=f"{base_url}/atom-broken",
                assets_url_tmpl=f"{base_url}/expanded/{{tag}}",
                latest_manifest_url=f"{base_url}/latest.json",
                tag_manifest_tmpl=f"{base_url}/tag-manifest/{{tag}}",
                prefer_web=True,
            )
            res = upd.check_for_updates(include_prerelease=False, force=True)
            self.assertTrue(res["ok"])
            self.assertTrue(res["has_update"])
            self.assertEqual(res["latest_tag"], "v9.0.0")
            self.assertEqual(res["asset_size"], 12345)
            self.assertTrue(res["has_checksum"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_appimage_mode_assets_and_changelog_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            img = pathlib.Path(tmp) / "AgentDock-x86_64.AppImage"
            img.write_bytes(b"ELF-fake")
            with mock.patch("agentdock_desktop.updater.IS_LINUX", True):
                info = detect_install_mode(appimage_path=str(img))
                self.assertEqual(info["mode"], "appimage")
                self.assertTrue(info["can_auto_update"])
                self.assertEqual(
                    expected_asset_name(os_name="linux", machine="x86_64", install_mode="appimage"),
                    "AgentDock-x86_64.AppImage",
                )

        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn("## v3.0.0", changelog)
        self.assertIn("## v3.0.0-alpha.6", changelog)
        self.assertIn("AgentDock-Setup-x64.exe", changelog)
        self.assertIn("AgentDock-x86_64.AppImage", changelog)
        self.assertTrue((ROOT / "agentdock_desktop" / "assets" / "agentdock.ico").is_file())
        self.assertTrue((ROOT / "agentdock_desktop" / "assets" / "agentdock.png").is_file())
        self.assertTrue((ROOT / "packaging" / "windows" / "agentdock.iss").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
