"""Stage 9 tests: characterization guards recorded against the pre-refactor code.

Each test pins observable behavior (return values, messages, file contents, call order)
of a path that the behavior-preserving refactor touches.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import json
import os
import pathlib
import queue
import shlex
import shutil
import sys
import tarfile
import tempfile
import threading
import types
import unittest
import zipfile
from unittest import mock

from starlette.testclient import TestClient

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentdock_desktop import __version__, app, cli, config, platform_compat, supervisor, tray, updater, web_api
from agentdock_desktop.config import AgentDockConfig

ASSETS = ROOT / "agentdock_desktop" / "assets"


class _IsolatedDirsTest(unittest.TestCase):
    """Point AGENTDOCK_CONFIG_DIR / AGENTDOCK_DATA_DIR at a private temp dir."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        env = mock.patch.dict(os.environ, {
            "AGENTDOCK_CONFIG_DIR": str(self.tmp / "cfg"),
            "AGENTDOCK_DATA_DIR": str(self.tmp / "data"),
        })
        env.start()
        self.addCleanup(env.stop)


# ── config.py ────────────────────────────────────────────────────────────────


class ConfigGuardTests(_IsolatedDirsTest):
    def test_evaluate_secret_invalid_results(self):
        self.assertEqual(list(config.evaluate_secret("")), ["valid", "length", "strength", "error", "warnings"])
        self.assertEqual(config.evaluate_secret("   "), {
            "valid": False, "length": 0, "strength": "invalid", "error": "Secret 不能为空", "warnings": [],
        })
        placeholder = "change-me-to-a-long-random-string"
        self.assertEqual(config.evaluate_secret(placeholder), {
            "valid": False, "length": len(placeholder), "strength": "invalid",
            "error": "不能使用默认占位符 Secret", "warnings": [],
        })
        self.assertEqual(config.evaluate_secret(" a/b "), {
            "valid": False, "length": 3, "strength": "invalid",
            "error": "Secret 不能包含空格或 URL 保留字符（/ ? # & = % \\）", "warnings": [],
        })
        self.assertEqual(config.evaluate_secret("abc12"), {
            "valid": False, "length": 5, "strength": "weak", "error": "Secret 过短，至少需要 6 个字符",
            "warnings": ["建议至少 12~24 位随机字符，避免公网 URL 路径被枚举"],
        })

    def test_sanitize_config_dict_coercions(self):
        ws = str(platform_compat.get_default_workspace())
        self.assertEqual(dataclasses.asdict(config._sanitize_config_dict({})), dataclasses.asdict(AgentDockConfig()))
        cases = [
            ({"guard_mode": " COMPAT "}, {"guard_mode": "compat"}),
            ({"guard_mode": "bogus"}, {"guard_mode": "strict"}),
            ({"guard_mode": None}, {"guard_mode": "strict"}),
            ({"tunnel_mode": "QUICK"}, {"tunnel_mode": "quick"}),
            ({"tunnel_mode": " off "}, {"tunnel_mode": "off"}),
            ({"tunnel_mode": 0}, {"tunnel_mode": "quick"}),
            ({"tunnel_protocol": "HTTP2"}, {"tunnel_protocol": "auto"}),
            ({"tunnel_protocol": "quic"}, {"tunnel_protocol": "quic"}),
            ({"secret_mode": ["custom"]}, {"secret_mode": "random"}),
            ({"secret_mode": " custom"}, {"secret_mode": "custom"}),
            ({"runtime_backend": "managed"}, {"runtime_backend": "managed"}),
            ({"runtime_backend": 1}, {"runtime_backend": "auto"}),
            ({"secret": 12345}, {"secret": ""}),
            ({"secret": "  tok  "}, {"secret": "tok"}),
            ({"sandbox": True}, {"sandbox": ""}),
            ({"tunnel_token": None, "tunnel_name": [], "public_domain": " d.example.com "},
             {"tunnel_token": "", "tunnel_name": "", "public_domain": "d.example.com"}),
            ({"clash_api": 9097}, {"clash_api": "http://127.0.0.1:9097"}),
            ({"clash_api": "   "}, {"clash_api": "http://127.0.0.1:9097"}),
            ({"clash_api": " http://10.0.0.1:9090 "}, {"clash_api": "http://10.0.0.1:9090"}),
            ({"clash_group": {"a": 1}, "github_mirror": " https://m/ "}, {"clash_group": "", "github_mirror": "https://m/"}),
            ({"port": True}, {"port": 8322}),
            ({"port": "9000"}, {"port": 9000}),
            ({"port": 1023}, {"port": 8322}),
            ({"port": 65535}, {"port": 65535}),
            ({"ctrl_port": "abc"}, {"ctrl_port": 18322}),
            ({"max_chars": 1900.7}, {"max_chars": 1900}),
            ({"max_chars": 200001}, {"max_chars": 16000}),
            ({"schema_version": 10}, {"schema_version": 10}),
            ({"schema_version": 0}, {"schema_version": 1}),
            ({"stateless_http": "off"}, {"stateless_http": False}),
            ({"stateless_http": "maybe"}, {"stateless_http": True}),
            ({"stateless_http": []}, {"stateless_http": True}),
            ({"no_confirm": 2}, {"no_confirm": True}),
            ({"no_confirm": " YES "}, {"no_confirm": True}),
            ({"onboarding_completed": 0.0}, {"onboarding_completed": False}),
            ({"autostart": None}, {"autostart": False}),
            ({"update_prerelease": ""}, {"update_prerelease": False}),
            ({"workspace": 5}, {"workspace": ws, "roots": [ws]}),
            ({"workspace": " /w "}, {"workspace": "/w", "roots": ["/w"]}),
            ({"workspace": "/w", "roots": []}, {"roots": ["/w"]}),
            ({"workspace": "/w", "roots": [" a ", 3, "", None, "b"]}, {"roots": ["a", "b"]}),
            ({"workspace": "/w", "roots": f"a{os.pathsep}b\nc"}, {"roots": ["a", "b", "c"]}),
            ({"workspace": "/w", "roots": 7}, {"roots": ["/w"]}),
            ({"workspace": "/w", "roots": "  "}, {"roots": ["/w"]}),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                got = dataclasses.asdict(config._sanitize_config_dict(raw))
                self.assertEqual({k: got[k] for k in expected}, expected)
        # JSON "Infinity" is not caught by _coerce_int (load_config then falls back to defaults).
        with self.assertRaises(OverflowError):
            config._sanitize_config_dict({"port": float("inf")})

    def test_import_legacy_env_bools_and_default_paths(self):
        env_file = self.tmp / "legacy.env"
        ws = str(platform_compat.get_default_workspace())
        with mock.patch.object(config, "detect_cloudflared_yml", return_value=("", "")), \
             mock.patch.object(config, "has_agentdock_systemd", return_value=False):
            env_file.write_text(
                "AGENTDOCK_SECRET=abcdefghijklmnopqrstuvwxyz\nAGENTDOCK_NO_CONFIRM= Yes \nAGENTDOCK_STATELESS=off\n",
                encoding="utf-8",
            )
            cfg = config.import_legacy_env(env_file)
            self.assertEqual(
                (cfg.no_confirm, cfg.stateless_http, cfg.workspace, cfg.roots, cfg.secret_mode, cfg.runtime_backend),
                (True, False, ws, [ws], "random", "managed"),
            )
            env_file.write_text("AGENTDOCK_SECRET=x\nAGENTDOCK_WORKSPACE=/w\n", encoding="utf-8")
            cfg = config.import_legacy_env(env_file)
            self.assertEqual((cfg.workspace, cfg.roots, cfg.stateless_http, cfg.no_confirm), ("/w", ["/w"], True, False))
            for raw, expected in (("1", True), ("on", True), ("TRUE", True), ("0", False), ("no", False),
                                  ("garbage", False), ("", False)):
                env_file.write_text(f"AGENTDOCK_SECRET=x\nAGENTDOCK_STATELESS={raw}\n", encoding="utf-8")
                self.assertIs(config.import_legacy_env(env_file).stateless_http, expected, msg=raw)

    def test_resolve_runtime_backend(self):
        for has_unit in (True, False):
            for backend in ("auto", "systemd", "managed", "weird", ""):
                cfg = AgentDockConfig(runtime_backend=backend)
                with mock.patch.object(config, "has_agentdock_systemd", return_value=has_unit) as probe:
                    got = config.resolve_runtime_backend(cfg)
                expected = "managed" if backend == "managed" or not has_unit else "systemd"
                self.assertEqual(got, expected, msg=(has_unit, backend))
                self.assertEqual(probe.call_count, 0 if backend == "managed" else 1)

    def test_build_server_env_order_and_values(self):
        data = str(self.tmp / "data")
        cfg = AgentDockConfig(secret="s3cret", port=9001, workspace="/w", roots=["/a", "/b"], guard_mode="compat",
                              no_confirm=True, stateless_http=False, max_chars=2000, sandbox="bwrap",
                              tunnel_mode="named_config", public_domain="d.example")
        with mock.patch.dict(os.environ, {"AGENTDOCK_DATA_DIR": data}, clear=True):
            env = config.build_server_env(cfg)
        self.assertEqual(list(env.items()), [
            ("AGENTDOCK_DATA_DIR", data),
            ("AGENTDOCK_SECRET", "s3cret"),
            ("AGENTDOCK_PORT", "9001"),
            ("AGENTDOCK_WORKSPACE", "/w"),
            ("AGENTDOCK_ROOTS", os.pathsep.join(["/a", "/b"])),
            ("AGENTDOCK_GUARD_MODE", "compat"),
            ("AGENTDOCK_NO_CONFIRM", "1"),
            ("AGENTDOCK_STATELESS", "0"),
            ("AGENTDOCK_MAX_CHARS", "2000"),
            ("AGENTDOCK_SANDBOX", "bwrap"),
            ("AGENTDOCK_DOMAIN", "d.example"),
            ("AGENTDOCK_LOG_DIR", str(pathlib.Path(data) / "logs")),
            ("AGENTDOCK_GRANTS_DB", str(pathlib.Path(data) / "review-links.sqlite3")),
            ("AGENTDOCK_BACKUP_DIR", str(pathlib.Path(data) / "backups")),
            ("AGENTDOCK_MEMORY_DIR", str(pathlib.Path(data) / "memory")),
            ("PYTHONUNBUFFERED", "1"),
            ("PYTHONIOENCODING", "utf-8"),
            ("PYTHONUTF8", "1"),
        ])

    def test_sync_legacy_env_exact_output(self):
        cfg = AgentDockConfig(secret="new-secret", port=9001, workspace="/w", roots=["/w"], sandbox="bwrap")
        self.assertIsNone(supervisor.sync_legacy_env(cfg))
        env_file = self.tmp / "cfg" / "env"
        env_file.write_text(
            "# header\n"
            "export AGENTDOCK_PORT=1\n"
            "AGENTDOCK_SANDBOX=off\n"
            "CUSTOM=keep\n"
            "  AGENTDOCK_SECRET = old\n"
            "AGENTDOCK_DOMAIN=old.example\n"
            "\n",
            encoding="utf-8",
        )
        self.assertEqual(supervisor.sync_legacy_env(cfg), env_file)
        self.assertEqual(env_file.read_text(encoding="utf-8"), (
            "# header\n"
            "export AGENTDOCK_PORT=1\n"
            "AGENTDOCK_SANDBOX=off\n"
            "CUSTOM=keep\n"
            "AGENTDOCK_SECRET=new-secret\n"
            "AGENTDOCK_DOMAIN=\n"
            "\n"
            "AGENTDOCK_PORT=9001\n"
            "AGENTDOCK_WORKSPACE=/w\n"
            "AGENTDOCK_ROOTS=/w\n"
            "AGENTDOCK_GUARD_MODE=strict\n"
            "AGENTDOCK_NO_CONFIRM=0\n"
            "AGENTDOCK_STATELESS=1\n"
            "AGENTDOCK_MAX_CHARS=16000\n"
        ))


# ── platform_compat.py ───────────────────────────────────────────────────────


class PlatformCompatGuardTests(unittest.TestCase):
    def test_systemd_probes(self):
        calls: list[tuple[list[str], dict]] = []
        results: dict[str, object] = {}

        def fake_run(cmd, **kw):
            calls.append((cmd, kw))
            outcome = results[cmd[2]]
            if isinstance(outcome, Exception):
                raise outcome
            return mock.Mock(returncode=outcome)

        quiet = {"stdout": platform_compat.subprocess.DEVNULL, "stderr": platform_compat.subprocess.DEVNULL, "timeout": 2.0}
        show = (["systemctl", "--user", "show-environment"], quiet)
        cat = (["systemctl", "--user", "cat", "agentdock-server.service"], quiet)
        with mock.patch("subprocess.run", fake_run):
            with mock.patch.object(platform_compat, "IS_LINUX", False):
                self.assertFalse(platform_compat.systemd_available())
                self.assertFalse(platform_compat.has_agentdock_systemd())
            with mock.patch.object(platform_compat, "IS_LINUX", True), mock.patch("shutil.which", return_value=None):
                self.assertFalse(platform_compat.has_agentdock_systemd())
            self.assertEqual(calls, [])
            with mock.patch.object(platform_compat, "IS_LINUX", True), \
                 mock.patch("shutil.which", return_value="/usr/bin/systemctl"):
                results.update({"show-environment": 0, "cat": 0})
                self.assertTrue(platform_compat.systemd_available())
                self.assertTrue(platform_compat.has_agentdock_systemd())
                self.assertEqual(calls, [show, show, cat])
                calls.clear()
                results["cat"] = 1
                self.assertFalse(platform_compat.has_agentdock_systemd())
                results["show-environment"] = 3
                self.assertFalse(platform_compat.has_agentdock_systemd())
                self.assertEqual(calls, [show, cat, show])
                results["show-environment"] = OSError("boom")
                self.assertFalse(platform_compat.systemd_available())
                results.update({"show-environment": 0, "cat": TimeoutError()})
                self.assertFalse(platform_compat.has_agentdock_systemd())

    def test_cloudflared_download_spec_matrix(self):
        base = "https://github.com/cloudflare/cloudflared/releases/latest/download"
        spec = platform_compat.CloudflaredSpec
        for machine, arch in (("x86_64", "amd64"), ("AMD64", "amd64"), ("aarch64", "arm64"), ("ARM64", "arm64"),
                              ("i386", "386"), ("i686", "386"), ("x86", "386"), ("riscv64", "amd64"), ("", "amd64")):
            with mock.patch("platform.machine", return_value=machine):
                with mock.patch.object(platform_compat, "IS_WINDOWS", False), mock.patch.object(platform_compat, "IS_MAC", False):
                    self.assertEqual(platform_compat.cloudflared_download_spec(),
                                     spec(f"{base}/cloudflared-linux-{arch}", "cloudflared", "binary"))
                with mock.patch.object(platform_compat, "IS_WINDOWS", True), mock.patch.object(platform_compat, "IS_MAC", False):
                    self.assertEqual(platform_compat.cloudflared_download_spec(),
                                     spec(f"{base}/cloudflared-windows-{arch}.exe", "cloudflared.exe", "binary"))
                with mock.patch.object(platform_compat, "IS_WINDOWS", False), mock.patch.object(platform_compat, "IS_MAC", True):
                    self.assertEqual(platform_compat.cloudflared_download_spec(),
                                     spec(f"{base}/cloudflared-darwin-{arch}.tgz", "cloudflared", "tgz"))

    def test_config_and_data_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": f"  {t / 'c'}  ", "AGENTDOCK_DATA_DIR": "~/d",
                                              "HOME": tmp, "USERPROFILE": tmp}):  # ~ uses USERPROFILE on Windows
                self.assertEqual(platform_compat.get_config_dir(), t / "c")
                self.assertEqual(platform_compat.get_data_dir(), t / "d")
                self.assertTrue((t / "c").is_dir() and (t / "d").is_dir())
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": " ", "AGENTDOCK_DATA_DIR": ""}), \
                 mock.patch.object(platform_compat, "user_config_dir", return_value=str(t / "uc")) as ucd, \
                 mock.patch.object(platform_compat, "user_data_dir", return_value=str(t / "ud")) as udd:
                self.assertEqual(platform_compat.get_config_dir(), t / "uc")
                self.assertEqual(platform_compat.get_data_dir(), t / "ud")
                ucd.assert_called_once_with("agentdock", appauthor=False)
                udd.assert_called_once_with("agentdock", appauthor=False)
                self.assertTrue((t / "uc").is_dir() and (t / "ud").is_dir())

    def test_windows_shortcut_script_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "Desktop").mkdir()
            appdata = pathlib.Path(tmp) / "App'Data"
            appdata.mkdir()
            exe = str(pathlib.Path(tmp) / "O'Dock" / "python.exe")
            fake_run = mock.Mock(return_value=mock.Mock(returncode=0, stdout="", stderr=""))
            with mock.patch.object(platform_compat, "IS_WINDOWS", True), \
                 mock.patch.dict(os.environ, {"USERPROFILE": tmp, "APPDATA": str(appdata)}), \
                 mock.patch("shutil.which", return_value=None), \
                 mock.patch("subprocess.run", fake_run):
                ok, msg, created = platform_compat.install_windows_shortcuts(target_exe=exe)
                lnks = [str(pathlib.Path(tmp) / "Desktop" / "AgentDock.lnk"),
                        str(appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "AgentDock.lnk")]
                self.assertEqual((ok, msg, created), (True, f"已创建快捷方式: {', '.join(lnks)}", lnks))
                ico = str(ASSETS / "agentdock.ico")
                lines = ["$ws = New-Object -ComObject WScript.Shell"]
                for lnk in lnks:
                    lines += [
                        f"$s = $ws.CreateShortcut('{lnk.replace(chr(39), chr(39) * 2)}')",
                        f"$s.TargetPath = '{exe.replace(chr(39), chr(39) * 2)}'",
                        "$s.Arguments = '-m agentdock_desktop'",
                        f"$s.WorkingDirectory = '{platform_compat.repo_root()}'",
                        f"$s.IconLocation = '{ico}'",
                        "$s.Description = 'AgentDock MCP Control Center'",
                        "$s.Save()",
                    ]
                fake_run.assert_called_once_with(
                    ["powershell.exe", "-NoProfile", "-Command", "; ".join(lines)],
                    capture_output=True, text=True, timeout=15.0, creationflags=0x08000000,
                )
                fake_run.return_value = mock.Mock(returncode=1, stdout="", stderr=" denied \n")
                self.assertEqual(platform_compat.install_windows_shortcuts(target_exe=exe), (False, "denied", []))
            with mock.patch.object(platform_compat, "IS_WINDOWS", True), \
                 mock.patch.dict(os.environ, {"USERPROFILE": str(appdata), "APPDATA": ""}):
                self.assertEqual(platform_compat.install_windows_shortcuts(), (False, "未找到桌面或开始菜单目录", []))

    def test_set_autostart_linux_entry(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch("pathlib.Path.home", return_value=pathlib.Path(tmp)), \
             mock.patch.object(platform_compat, "IS_WINDOWS", False), \
             mock.patch.object(platform_compat, "IS_LINUX", True):
            entry = pathlib.Path(tmp) / ".config" / "autostart" / "agentdock-desktop.desktop"
            self.assertEqual(platform_compat.set_autostart(True), (True, f"wrote {entry}"))
            self.assertEqual(entry.read_text(encoding="utf-8"), (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Version=1.0\n"
                "Name=AgentDock\n"
                "Comment=AgentDock MCP & Tunnel Control Center\n"
                f'Exec="{sys.executable}" -m agentdock_desktop --no-open\n'
                "Terminal=false\n"
                "Categories=Utility;Development;\n"
                "X-GNOME-Autostart-enabled=true\n"
            ))
            self.assertEqual(platform_compat.set_autostart(False), (True, "removed autostart desktop entry"))
            self.assertFalse(entry.exists())
            self.assertEqual(platform_compat.set_autostart(False), (True, "removed autostart desktop entry"))


# ── app.py / web_api.py desktop entry callers ───────────────────────────────


class DesktopEntryGuardTests(unittest.TestCase):
    def _assert_entry(self, home: pathlib.Path, entry: pathlib.Path):
        self.assertEqual(entry, home / ".local" / "share" / "applications" / "agentdock-desktop.desktop")
        text = entry.read_text(encoding="utf-8")
        self.assertIn(f"Exec={sys.executable} -m agentdock_desktop\n", text)
        self.assertEqual((home / "Desktop" / "AgentDock.desktop").read_text(encoding="utf-8"), text)
        icon = home / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps" / "agentdock.svg"
        self.assertEqual(icon.read_text(encoding="utf-8"), (ASSETS / "agentdock.svg").read_text(encoding="utf-8"))

    def test_install_desktop_shortcut_linux(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch("pathlib.Path.home", return_value=pathlib.Path(tmp)), \
             mock.patch.object(app, "IS_WINDOWS", False), mock.patch.object(app, "IS_LINUX", True):
            home = pathlib.Path(tmp)
            (home / "Desktop").mkdir()
            ok, msg = app.install_desktop_shortcut()
            entry = home / ".local" / "share" / "applications" / "agentdock-desktop.desktop"
            self.assertEqual((ok, msg), (True, f"已安装应用菜单与桌面快捷方式: {entry}"))
            self._assert_entry(home, entry)

    def test_web_api_desktop_shortcut_linux(self):
        cfg = AgentDockConfig(onboarding_completed=False, runtime_backend="managed")
        sup = supervisor.AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        client = TestClient(web_api.create_control_app(sup), base_url="http://127.0.0.1:18322")
        with tempfile.TemporaryDirectory() as tmp, mock.patch("pathlib.Path.home", return_value=pathlib.Path(tmp)), \
             mock.patch.object(web_api, "IS_WINDOWS", False), mock.patch.object(web_api, "IS_LINUX", True):
            home = pathlib.Path(tmp)
            (home / "Desktop").mkdir()
            res = client.post("/api/desktop-shortcut")
            entry = home / ".local" / "share" / "applications" / "agentdock-desktop.desktop"
            self.assertEqual(res.status_code, 200)
            self.assertEqual(res.json(), {"ok": True, "message": f"已创建桌面与应用菜单图标: {entry}"})
            self._assert_entry(home, entry)


# ── web_api._apply_config_patch ─────────────────────────────────────────────


class ConfigPatchGuardTests(unittest.TestCase):
    def setUp(self):
        test_secret = "Abcd" + "efgh" + "1234" + "5678"  # valid 16-char test value
        self.cfg = AgentDockConfig(onboarding_completed=True, secret=test_secret, workspace="/w", roots=["/w"])

    def test_validation_errors(self):
        cases = [
            ({"port": True}, "端口必须是整数"),
            ({"port": "80a"}, "端口必须是整数"),
            ({"port": None}, "端口必须是整数"),
            ({"port": [1]}, "端口必须是整数"),
            ({"port": 1023}, "端口必须在 1024~65535 之间"),
            ({"port": "65536"}, "端口必须在 1024~65535 之间"),
            ({"max_chars": False}, "max_chars 必须是整数"),
            ({"max_chars": "x"}, "max_chars 必须是整数"),
            ({"max_chars": 999}, "max_chars 必须在 1000~200000 之间"),
            ({"max_chars": 200001}, "max_chars 必须在 1000~200000 之间"),
            ({"ctrl_port": True}, "ctrl_port 必须是整数"),
            ({"ctrl_port": {}}, "ctrl_port 必须是整数"),
            ({"ctrl_port": 70000}, "ctrl_port 必须在 1024~65535 之间"),
            ({"port": 1, "max_chars": 1, "ctrl_port": 1}, "端口必须在 1024~65535 之间"),
            ({"max_chars": "x", "ctrl_port": "y"}, "max_chars 必须是整数"),
            ({"secret": "a/b", "port": 1}, "Secret 不能包含空格或 URL 保留字符（/ ? # & = % \\）"),
            ({"secret": "", "port": 1}, "完成配置前必须设置 Secret"),
        ]
        for body, message in cases:
            with self.subTest(body=body):
                self.assertEqual(web_api._apply_config_patch(self.cfg, body), (None, message))
        with self.assertRaises(OverflowError):
            web_api._apply_config_patch(self.cfg, {"port": float("inf")})

    def test_success_values_and_choice_fallbacks(self):
        body = {
            "port": " 9001 ", "max_chars": 1000.5, "ctrl_port": 65535, "guard_mode": " COMPAT ",
            "tunnel_mode": "QUICK", "tunnel_protocol": None, "secret_mode": " custom ", "runtime_backend": " weird ",
            "no_confirm": "false", "stateless_http": 0, "clash_api": "  ", "sandbox": 0, "github_mirror": "http://evil/",
            "roots": f"/a{os.pathsep}/b",
        }
        updated, err = web_api._apply_config_patch(self.cfg, body)
        self.assertIsNone(err)
        expected = dataclasses.asdict(self.cfg)
        expected.update({
            "port": 9001, "max_chars": 1000, "ctrl_port": 65535, "guard_mode": "compat", "tunnel_mode": "quick",
            "tunnel_protocol": "auto", "secret_mode": "custom", "runtime_backend": "weird", "no_confirm": False,
            "stateless_http": False, "clash_api": "http://127.0.0.1:9097", "sandbox": "0", "github_mirror": "",
            "roots": ["/a", "/b"],
        })
        self.assertEqual(dataclasses.asdict(updated), expected)
        updated, _ = web_api._apply_config_patch(self.cfg, {"tunnel_mode": " named_token ", "tunnel_protocol": "http2"})
        self.assertEqual((updated.tunnel_mode, updated.tunnel_protocol), ("named_token", "http2"))


# ── cli.py ───────────────────────────────────────────────────────────────────


class CliGuardTests(_IsolatedDirsTest):
    def test_parse_typed_value(self):
        bool_fields = ("onboarding_completed", "no_confirm", "stateless_http", "clash_enabled", "autostart",
                       "update_prerelease")
        for key in bool_fields:
            self.assertIs(cli._parse_typed_value(key, " Yes "), True)
            self.assertIs(cli._parse_typed_value(key, "off"), False)
            with self.assertRaises(ValueError) as ctx:
                cli._parse_typed_value(key, "maybe")
            self.assertEqual(str(ctx.exception), f"'{key}' 需要布尔值 (true/false/1/0)，收到: 'maybe'")
        for key in ("port", "ctrl_port", "max_chars"):
            self.assertEqual(cli._parse_typed_value(key, " 42 "), 42)
            with self.assertRaises(ValueError) as ctx:
                cli._parse_typed_value(key, "4.2")
            self.assertEqual(str(ctx.exception), f"'{key}' 需要整数，收到: '4.2'")
        for key in ("secret", "guard_mode", "workspace", "sandbox", "clash_api", "runtime_backend"):
            self.assertEqual(cli._parse_typed_value(key, " raw "), " raw ")
        with self.assertRaises(ValueError) as ctx:
            cli._parse_typed_value("schema_version", "2")
        self.assertTrue(str(ctx.exception).startswith("未知配置项 'schema_version'；支持字段: autostart, clash_api,"))

    def _run(self, *argv: str) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = app.main(list(argv))
        return rc, buf.getvalue()

    def test_docs_sync_output_and_files(self):
        cfg_dir, docs_dir = self.tmp / "cfg", self.tmp / "data" / "docs"
        paths = {
            "docs_dir": str(docs_dir),
            "agent_guide": str(cfg_dir / "AGENT_GUIDE.md"),
            "docs_agent_guide": str(docs_dir / "AGENT_GUIDE.md"),
            "clash_guide": str(docs_dir / "CLASH_AND_TRAFFIC.md"),
            "runbook": str(docs_dir / "RUNBOOK.md"),
        }
        rc, out = self._run("docs", "--sync", "--json")
        self.assertEqual(rc, 0)
        self.assertEqual(out, json.dumps({"ok": True, "paths": paths}, ensure_ascii=False, indent=2) + "\n")
        src = ROOT / "agentdock_desktop" / "docs"
        for name in ("AGENT_GUIDE.md", "CLASH_AND_TRAFFIC.md", "RUNBOOK.md"):
            self.assertEqual((docs_dir / name).read_text(encoding="utf-8"), (src / name).read_text(encoding="utf-8"))
        self.assertEqual((cfg_dir / "AGENT_GUIDE.md").read_text(encoding="utf-8"),
                         (src / "AGENT_GUIDE.md").read_text(encoding="utf-8"))
        self.assertEqual((docs_dir / ".docs_version").read_text(encoding="utf-8"), __version__ + "\n")

        # Without --sync an existing guide is left alone; --sync overwrites it again.
        (cfg_dir / "AGENT_GUIDE.md").write_text("custom", encoding="utf-8")
        rc, out = self._run("docs")
        self.assertEqual(rc, 0)
        self.assertEqual(out, "AgentDock Desktop 本地文档已就绪:\n" + "".join(f"  {k}: {v}\n" for k, v in paths.items()))
        self.assertEqual((cfg_dir / "AGENT_GUIDE.md").read_text(encoding="utf-8"), "custom")
        rc, out = self._run("docs", "--print")
        self.assertEqual(out, "custom\n")
        rc, out = self._run("docs", "--sync", "--print")
        self.assertEqual(out, (src / "AGENT_GUIDE.md").read_text(encoding="utf-8") + "\n")

        # A missing guide is regenerated even without --sync.
        (cfg_dir / "AGENT_GUIDE.md").unlink()
        self._run("docs", "--json")
        self.assertTrue((cfg_dir / "AGENT_GUIDE.md").is_file())


# ── tray.py ──────────────────────────────────────────────────────────────────


class _FakeQAction:
    def __init__(self, label: str):
        self.label = label
        self.slots: list = []
        self.triggered = types.SimpleNamespace(connect=self.slots.append)

    def setEnabled(self, _flag):
        pass

    def setText(self, _text):
        pass


class _FakeQMenu:
    instances: list["_FakeQMenu"] = []

    def __init__(self):
        self.entries: list = []
        _FakeQMenu.instances.append(self)

    def addAction(self, label):
        action = _FakeQAction(label)
        self.entries.append(action)
        return action

    def addSeparator(self):
        self.entries.append(None)


class TrayGuardTests(unittest.TestCase):
    RESTARTS = (("一键重启隧道", "restart-tunnel"), ("重启 MCP Server", "restart-server"), ("全部重启", "restart"))

    def _controller(self):
        seen: queue.Queue = queue.Queue()

        def on_action(name):
            current = threading.current_thread()
            seen.put((name, current.daemon, current is not threading.main_thread()))

        ctl = tray.TrayController("http://127.0.0.1:1/", get_status=lambda: {}, on_action=on_action,
                                  on_copy_endpoint=lambda _which: "", on_quit=mock.Mock())
        ctl._stop_flag.set()  # pollers exit immediately
        return ctl, seen

    def test_pystray_menu(self):
        icons: list = []
        fake = types.ModuleType("pystray")

        class MenuItem:
            def __init__(self, text, action, default=False):
                self.text, self.action, self.default = text, action, default

        class Menu:
            def __init__(self, *items):
                self.items = items

        class Icon:
            def __init__(self, name, icon, title, menu):
                self.name, self.icon, self.title, self.menu = name, icon, title, menu
                icons.append(self)

            def run(self):
                pass

            def stop(self):
                pass

        fake.MenuItem, fake.Menu, fake.Icon = MenuItem, Menu, Icon
        pil = types.ModuleType("PIL")
        pil.Image = types.SimpleNamespace(new=mock.Mock())
        pil.ImageDraw = types.SimpleNamespace(Draw=mock.Mock())
        ctl, seen = self._controller()
        with mock.patch.dict(sys.modules, {"pystray": fake, "PIL": pil}):
            self.assertEqual(ctl._run_pystray(), 0)
        items = icons[0].menu.items
        self.assertEqual([(i.text, i.default) for i in items], [
            ("打开控制台面板", True), ("一键重启隧道", False), ("重启 MCP Server", False), ("全部重启", False),
            ("退出托盘", False),
        ])
        for item, (_label, action) in zip(items[1:4], self.RESTARTS):
            self.assertEqual(item.action.__code__.co_argcount, 0)  # pystray then calls it with no arguments
            item.action()
            self.assertEqual(seen.get(timeout=5), (action, True, True))

    def test_qt_menu(self):
        qt_app = mock.MagicMock()
        qt_app.exec.return_value = 0
        widgets = types.SimpleNamespace(QApplication=mock.MagicMock(), QSystemTrayIcon=mock.MagicMock(), QMenu=_FakeQMenu)
        widgets.QApplication.instance.return_value = qt_app
        widgets.QSystemTrayIcon.isSystemTrayAvailable.return_value = True
        core = types.SimpleNamespace(Qt=mock.MagicMock(), QObject=object, Signal=lambda *a: mock.MagicMock())
        ctl, seen = self._controller()
        _FakeQMenu.instances.clear()
        with mock.patch.object(tray, "_import_qt", return_value=("PySide6", core, mock.MagicMock(), widgets)):
            self.assertEqual(ctl._run_qt(), 0)
        entries = _FakeQMenu.instances[0].entries
        self.assertEqual([e.label if e else "-" for e in entries], [
            "AgentDock: 初始化中...", "-", "打开控制台面板", "复制公网 MCP 地址", "-",
            "一键重启隧道", "重启 MCP Server", "全部重启", "-", "退出托盘",
        ])
        for entry, (label, action) in zip(entries[5:8], self.RESTARTS):
            self.assertEqual(len(entry.slots), 1)
            entry.slots[0]()
            self.assertEqual(seen.get(timeout=5), (action, True, True))

    def test_run_blocking_backend_selection(self):
        ctl, _ = self._controller()
        with mock.patch.object(tray, "select_tray_backend", return_value=("none", "x")) as sel:
            self.assertEqual(ctl.run_blocking(), 0)
            sel.assert_called_once_with(probe_qt=True)
        with mock.patch.object(tray, "select_tray_backend", return_value=("pystray", "")), \
             mock.patch.object(tray.TrayController, "_run_pystray", return_value=7):
            self.assertEqual(ctl.run_blocking(), 7)
        with mock.patch.object(tray, "select_tray_backend") as sel, \
             mock.patch.object(tray.TrayController, "_run_qt", return_value=5):
            self.assertEqual(ctl.run_blocking("qt"), 5)
            sel.assert_not_called()


# ── updater.py ───────────────────────────────────────────────────────────────


def _tar_payload(exe_name: str) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"fake-binary"
        ti = tarfile.TarInfo(f"AgentDock/{exe_name}")
        ti.size = len(data)
        ti.mode = 0o755
        tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


class UpdaterPureGuardTests(unittest.TestCase):
    def test_compare_versions_and_sha256(self):
        for a, b, want in (("1.0.0", "1.0.0", 0), ("1.0.1", "1.0.0", 1), ("1.0.0a1", "1.0.0", -1), ("x", "0.0.0", -1), ("x", "y", 0)):
            got = updater.compare_versions(a, b)
            self.assertEqual(got, want)
            self.assertIs(type(got), int)
        with tempfile.TemporaryDirectory() as tmp:
            for size in (0, 1, 65536, 65536 * 3 + 7):
                p = pathlib.Path(tmp) / f"f{size}"
                data = os.urandom(size)
                p.write_bytes(data)
                self.assertEqual(updater.compute_sha256(p), hashlib.sha256(data).hexdigest())

    def test_safe_extract_error_messages(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            outside = t / "outside"
            outside.mkdir()

            counter = iter(range(100))

            def zip_with(name: str, attr: int = 0) -> pathlib.Path:
                p = t / f"a{next(counter)}.zip"
                with zipfile.ZipFile(p, "w") as zf:
                    info = zipfile.ZipInfo(name)
                    info.external_attr = attr
                    zf.writestr(info, b"x")
                return p

            def tar_with(name: str, linkname: str = "") -> pathlib.Path:
                p = t / f"a{next(counter)}.tar.gz"
                with tarfile.open(p, "w:gz") as tf:
                    ti = tarfile.TarInfo(name)
                    if linkname:
                        ti.type, ti.linkname = tarfile.SYMTYPE, linkname
                        tf.addfile(ti)
                    else:
                        ti.size = 1
                        tf.addfile(ti, io.BytesIO(b"x"))
                return p

            def dest_with_link() -> pathlib.Path:
                d = t / "dest"
                shutil.rmtree(d, ignore_errors=True)
                d.mkdir()
                (d / "link").symlink_to(outside, target_is_directory=True)
                return d

            cases = [
                (zip_with("../escape.txt"), t / "d1", "Unsafe zip member path: ../escape.txt"),
                (zip_with("/abs.txt"), t / "d1", "Unsafe zip member path: /abs.txt"),
                (zip_with("link/x.txt"), None, "Zip traversal blocked: link/x.txt"),
                (zip_with("s", (0o120777 << 16)), t / "d1", "Symlink not allowed in update zip: s"),
                (tar_with("../e"), t / "d2", "Unsafe tar member path: ../e"),
                (tar_with("/abs"), t / "d2", "Unsafe tar member path: /abs"),
                (tar_with("link/x"), None, "Tar traversal blocked: link/x"),
                (tar_with("s", "/etc/passwd"), t / "d2",
                 "Absolute symlink blocked: s" if os.name == "posix" else "Escaping symlink blocked: s"),
                (tar_with("s", "../../x"), t / "d2", "Escaping symlink blocked: s"),
            ]
            for archive, dest, message in cases:
                with self.subTest(message=message):
                    with self.assertRaises(ValueError) as ctx:
                        updater.safe_extract_archive(archive, dest or dest_with_link())
                    self.assertEqual(str(ctx.exception), message)
            rar = t / "x.rar"
            rar.write_bytes(b"")
            with self.assertRaises(ValueError) as ctx:
                updater.safe_extract_archive(rar, t / "d3")
            self.assertEqual(str(ctx.exception), "Unsupported archive format: x.rar")
            self.assertEqual(list(outside.iterdir()), [])

    def test_detect_install_mode_frozen_appimage_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            t = pathlib.Path(tmp)
            img = t / "AgentDock-x86_64.AppImage"
            img.write_bytes(b"ELF")
            mnt = t / "mnt"
            mnt.mkdir()
            exe = mnt / "AgentDock"
            exe.write_bytes(b"")

            def mode(env: dict, frozen_attr: bool, **kw) -> tuple[str, str]:
                with mock.patch.object(sys, "frozen", frozen_attr, create=True), \
                     mock.patch.object(sys, "executable", str(exe)), \
                     mock.patch.object(updater, "IS_LINUX", True), \
                     mock.patch("platform.machine", return_value="x86_64"), \
                     mock.patch.dict(os.environ, env):
                    info = updater.detect_install_mode(root=t, **kw)
                return info["mode"], info["root"]

            appimage = ("appimage", str(img.resolve()))
            frozen = ("frozen", str(mnt.resolve()))
            wheel = ("wheel", str(ROOT / "agentdock_desktop"))
            self.assertEqual(mode({"APPIMAGE": f" {img} ", "APPDIR": str(mnt)}, True), appimage)
            self.assertEqual(mode({"APPIMAGE": str(img), "APPDIR": ""}, True), appimage)
            self.assertEqual(mode({"APPIMAGE": str(img), "APPDIR": str(t / "other")}, True), frozen)
            self.assertEqual(mode({"APPIMAGE": str(t / "missing"), "APPDIR": ""}, True), frozen)
            self.assertEqual(mode({"APPIMAGE": "", "APPDIR": ""}, True), frozen)
            self.assertEqual(mode({"APPIMAGE": str(img), "APPDIR": ""}, True, frozen=False), wheel)
            self.assertEqual(mode({"APPIMAGE": str(img), "APPDIR": ""}, False), wheel)
            self.assertEqual(mode({"APPIMAGE": str(img), "APPDIR": ""}, True, appimage_path=""), frozen)
            self.assertEqual(mode({"APPIMAGE": "", "APPDIR": ""}, False, appimage_path=str(img)), appimage)


class UpdaterHelperScriptGuardTests(_IsolatedDirsTest):
    WAIT_PS = (
        "for ($i = 0; $i -lt 80; $i++) {\n"
        "  if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) { break }\n"
        "  Start-Sleep -Milliseconds 250\n"
        "}\n"
        "Start-Sleep -Milliseconds 300\n"
    )
    WAIT_SH = (
        "for _ in $(seq 1 80); do\n"
        "  kill -0 \"$OLD_PID\" 2>/dev/null || break\n"
        "  sleep 0.25\n"
        "done\n"
        "sleep 0.3\n"
    )

    def _spawn(self, windows: bool, frozen: bool, argv: list[str], *args, **kwargs):
        popen = mock.Mock()
        with mock.patch.object(updater, "IS_WINDOWS", windows), mock.patch("shutil.which", return_value=None), \
             mock.patch.object(sys, "frozen", frozen, create=True), mock.patch.object(sys, "argv", argv), \
             mock.patch("subprocess.Popen", popen):
            self.assertIsNone(updater._spawn_helper_and_exit(*args, **kwargs))
        popen.assert_called_once()
        return popen.call_args

    def test_windows_scripts(self):
        q = lambda s: str(s).replace("'", "''")  # noqa: E731
        inst, pay, bak = self.tmp / "in'st", self.tmp / "pay", self.tmp / "b'ak"
        script = self.tmp / "data" / "updates" / "apply_update.ps1"
        call = self._spawn(True, True, ["AgentDock"], "frozen", install_dir=inst, payload_dir=pay, backup_dir=bak)
        self.assertEqual(call.args[0], ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)])
        self.assertEqual(script.read_text(encoding="utf-8"), (
            f"$oldPid = {os.getpid()}\n" + self.WAIT_PS +
            f"$inst = '{q(inst)}'\n"
            f"$pay  = '{q(pay)}'\n"
            f"$bak  = '{q(bak)}'\n"
            "if (Test-Path $bak) { Remove-Item -Recurse -Force $bak -ErrorAction SilentlyContinue }\n"
            "New-Item -ItemType Directory -Force -Path $bak | Out-Null\n"
            "Copy-Item -Path (Join-Path $inst '*') -Destination $bak -Recurse -Force -ErrorAction SilentlyContinue\n"
            "try {\n"
            "  Copy-Item -Path (Join-Path $pay '*') -Destination $inst -Recurse -Force\n"
            "} catch {\n"
            "  Copy-Item -Path (Join-Path $bak '*') -Destination $inst -Recurse -Force -ErrorAction SilentlyContinue\n"
            "  exit 1\n"
            "}\n"
            f"$exe = '{q(sys.executable)}'\n"
            f"$wd  = '{q(inst)}'\n"
            "$a   = @()\n"
            "if ($a.Count -gt 0) {\n"
            "  Start-Process -FilePath $exe -ArgumentList $a -WorkingDirectory $wd\n"
            "} else {\n"
            "  Start-Process -FilePath $exe -WorkingDirectory $wd\n"
            "}\n"
        ))
        self._spawn(True, False, ["x", "--no-open", "--other", "--no-tray", "--no-open"], "wheel")
        text = script.read_text(encoding="utf-8")
        self.assertIn(self.WAIT_PS + f"$exe = '{q(sys.executable)}'\n$wd  = '{q(platform_compat.repo_root())}'\n"
                      "$a   = @('-m', 'agentdock_desktop', '--no-tray', '--no-open')\n", text)

    def test_posix_scripts(self):
        script = self.tmp / "data" / "updates" / "apply_update.sh"
        bash = "/bin/bash"  # shutil.which is patched to None in _spawn
        call = self._spawn(False, False, ["x", "--no-open", "--no-tray"], "git")
        self.assertEqual(call.args[0], [bash, str(script)])
        self.assertEqual(call.kwargs["stdin"], updater.subprocess.DEVNULL)
        cmd = " ".join(shlex.quote(c) for c in [sys.executable, "-m", "agentdock_desktop", "--no-tray", "--no-open"])
        self.assertEqual(script.read_text(encoding="utf-8"), (
            "#!/usr/bin/env bash\n"
            f"OLD_PID={os.getpid()}\n" + self.WAIT_SH +
            f"cd {shlex.quote(str(platform_compat.repo_root()))} || exit 1\n"
            f"nohup {cmd} >/dev/null 2>&1 &\n"
        ))
        if os.name == "posix":  # no executable bits on Windows
            self.assertEqual(script.stat().st_mode & 0o777, 0o755)

        target, new_img, bak = self.tmp / "my app" / "A.AppImage", self.tmp / "new.AppImage", self.tmp / "bak"
        self._spawn(False, True, ["x", "--no-tray"], "appimage", install_dir=target, payload_dir=new_img, backup_dir=bak)
        self.assertEqual(script.read_text(encoding="utf-8"), (
            "#!/usr/bin/env bash\n"
            f"OLD_PID={os.getpid()}\n" + self.WAIT_SH +
            f"TARGET={shlex.quote(str(target))}\n"
            f"NEW_IMG={shlex.quote(str(new_img))}\n"
            f"BAK={shlex.quote(str(bak))}\n"
            "cp -f \"$TARGET\" \"$BAK\" 2>/dev/null || true\n"
            "if ! cp -f \"$NEW_IMG\" \"$TARGET\"; then\n"
            "  cp -f \"$BAK\" \"$TARGET\" 2>/dev/null || true\n"
            "  exit 1\n"
            "fi\n"
            "chmod +x \"$TARGET\" 2>/dev/null || true\n"
            f"cd {shlex.quote(str(target.parent))} || exit 1\n"
            f"nohup {shlex.quote(str(target))} --no-tray >/dev/null 2>&1 &\n"
        ))

        inst = self.tmp / "inst"
        self._spawn(False, True, ["x"], "frozen", install_dir=inst, payload_dir=self.tmp / "pay", backup_dir=bak)
        text = script.read_text(encoding="utf-8")
        self.assertIn(f"chmod +x {shlex.quote(sys.executable)} 2>/dev/null || true\n"
                      f"cd {shlex.quote(str(inst))} || exit 1\n"
                      f"nohup {shlex.quote(sys.executable)} >/dev/null 2>&1 &\n", text)


class UpdateManagerGuardTests(_IsolatedDirsTest):
    TAG = "v9.9.9+build/1"
    SAFE = "v9.9.9_build_1"
    MIRROR = "https://m.example"

    def setUp(self):
        super().setUp()
        self.events: list = []
        self.sup = mock.Mock()
        self.sup.stop_all.side_effect = lambda: self.events.append(("stop_all",))
        self.sup.restart_server.side_effect = lambda: self.events.append(("restart_server",))
        self.upd = updater.UpdateManager(self.sup)
        real_set = self.upd._set_status

        def record_status(**kw):
            self.events.append(("status", kw))
            real_set(**kw)

        self.upd._set_status = record_status
        self.payloads: dict[str, bytes] = {}
        for target, new in (
            (updater, {"_spawn_helper_and_exit": mock.Mock(side_effect=lambda *a, **k: self.events.append(("spawn", a, k)))}),
            (updater.UpdateManager, {"_trigger_exit": lambda _self: self.events.append(("exit",))}),
            (updater, {"download_file": self._fake_download}),
        ):
            for name, value in new.items():
                patcher = mock.patch.object(target, name, value)
                patcher.start()
                self.addCleanup(patcher.stop)
        self.stage = self.tmp / "data" / "updates" / self.SAFE

    def _fake_download(self, url, dest, timeout, on_progress):
        self.events.append(("download", url, dest, timeout))
        dest.write_bytes(self.payloads[url])
        on_progress(len(self.payloads[url]), len(self.payloads[url]))

    def _progress(self, n: int):
        return ("status", {"downloaded_bytes": n, "total_bytes": n, "progress": 95 if n else 40})

    def _frozen_info(self, sums: str):
        asset = "AgentDock-linux-x86_64.tar.gz"
        archive = _tar_payload("AgentDock")
        self.payloads = {
            f"{self.MIRROR}/https://dl.example/{asset}": archive,
            f"{self.MIRROR}/https://dl.example/SHA256SUMS.txt": sums.format(sha=hashlib.sha256(archive).hexdigest(),
                                                                             asset=asset).encode(),
        }
        info = {"latest_tag": self.TAG, "asset_name": asset, "asset_url": f"https://dl.example/{asset}",
                "checksum_url": "https://dl.example/SHA256SUMS.txt", "install_root": str(self.tmp / "inst")}
        return info, asset, archive

    def test_invalid_staging_paths_stop_before_download(self):
        info, _, _ = self._frozen_info("{sha}  {asset}\n")
        for change in ({"asset_name": "../a"}, {"asset_name": "SHA256SUMS.txt"}, {"latest_tag": ".."}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.upd._stage_and_verify({**info, **change}, self.MIRROR)
        self.assertEqual(self.events, [])

    @unittest.skipIf(sys.platform == "win32", "symlink privileges")
    def test_stage_symlink_is_not_reused(self):
        info, _, _ = self._frozen_info("{sha}  {asset}\n")
        self.stage.parent.mkdir(parents=True)
        self.stage.symlink_to(self.tmp, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "符号链接"):
            self.upd._stage_and_verify(info, self.MIRROR)
        self.assertEqual(self.events, [])
        self.assertTrue(self.stage.is_symlink())

    def test_status_dicts(self):
        self.assertEqual(list(self.upd.get_status().items()), [
            ("state", "idle"), ("progress", 0), ("downloaded_bytes", 0), ("total_bytes", 0), ("target_version", ""),
            ("install_mode", updater.detect_install_mode()["mode"]), ("message", ""), ("error", ""),
            ("restart_required", False),
        ])
        release = threading.Event()
        self.addCleanup(release.set)
        with mock.patch.object(updater, "detect_install_mode", return_value={"mode": "wheel"}), \
             mock.patch.object(updater.UpdateManager, "_run_update_job", lambda _self, *a: release.wait(5)):
            res = self.upd.start_update()
            self.assertEqual(self.upd.start_update(), {"ok": False, "error": "已有更新任务正在进行中"})
        self.assertEqual(list(res), ["ok", "started", "status"])
        self.assertEqual((res["ok"], res["started"]), (True, True))
        self.assertEqual(list(res["status"].items()), [
            ("state", "checking"), ("progress", 5), ("downloaded_bytes", 0), ("total_bytes", 0), ("target_version", ""),
            ("install_mode", "wheel"), ("message", "正在检查最新版本..."), ("error", ""), ("restart_required", False),
        ])

    @mock.patch.object(updater, "IS_WINDOWS", False)  # fixture payload contains the Linux binary "AgentDock"
    def test_frozen_update_sequence(self):
        info, asset, archive = self._frozen_info("{sha}  {asset}\n")
        self.stage.mkdir(parents=True)
        (self.stage / "stale.txt").write_text("old", encoding="utf-8")
        self.upd._update_frozen(info, self.MIRROR)
        sums_len = len(self.payloads[f"{self.MIRROR}/https://dl.example/SHA256SUMS.txt"])
        payload = (self.stage / "extracted").resolve() / "AgentDock"
        self.assertEqual(self.events, [
            ("status", {"state": "downloading", "progress": 10, "message": f"正在下载 {asset}..."}),
            ("download", f"{self.MIRROR}/https://dl.example/{asset}", self.stage / asset, 120.0),
            self._progress(len(archive)),
            ("status", {"state": "verifying", "progress": 96, "message": "正在校验 SHA256 完整性..."}),
            ("download", f"{self.MIRROR}/https://dl.example/SHA256SUMS.txt", self.stage / "SHA256SUMS.txt", 30.0),
            self._progress(sums_len),
            ("status", {"state": "extracting", "progress": 97, "message": "正在解压更新包..."}),
            ("status", {"state": "restarting", "progress": 99, "restart_required": True,
                        "message": f"已就绪（{self.TAG}），正在停止旧服务并替换重启..."}),
            ("stop_all",),
            ("spawn", ("frozen",), {"install_dir": self.tmp / "inst", "payload_dir": payload,
                                    "backup_dir": self.tmp / "data" / "updates" / f"backup-{self.SAFE}"}),
            ("exit",),
        ])
        self.assertFalse((self.stage / "stale.txt").exists())

        self.events.clear()
        self.upd._update_frozen(info, self.MIRROR, dry_run=True)
        self.assertEqual(self.events[-2:], [
            ("status", {"state": "restarting", "progress": 99, "restart_required": True,
                        "message": f"已就绪（{self.TAG}），正在停止旧服务并替换重启..."}),
            ("status", {"state": "done", "progress": 100, "message": f"模拟预编译更新就绪: {payload}"}),
        ])

    def test_frozen_update_errors(self):
        info, asset, _ = self._frozen_info("{sha}  other.tar.gz\n")
        with self.assertRaises(RuntimeError) as ctx:
            self.upd._update_frozen(info, self.MIRROR)
        self.assertEqual(str(ctx.exception), f"SHA256SUMS.txt 中未找到 {asset} 的校验值")
        info, asset, _ = self._frozen_info("{sha}0  {asset}\n".replace("{sha}0", "f" * 64))
        with self.assertRaises(RuntimeError) as ctx:
            self.upd._update_frozen(info, self.MIRROR)
        self.assertEqual(str(ctx.exception), "SHA256 校验失败，已中止更新")
        info, asset, _ = self._frozen_info("{sha}  {asset}\n")
        with mock.patch.object(updater, "IS_WINDOWS", True), self.assertRaises(RuntimeError) as ctx:
            self.upd._update_frozen(info, self.MIRROR)
        self.assertEqual(str(ctx.exception), "更新包中未找到 AgentDock.exe")
        self.assertNotIn(("stop_all",), self.events)

    def test_appimage_update_sequence(self):
        asset = "AgentDock-x86_64.AppImage"
        url = f"{self.MIRROR}/https://dl.example/{asset}"
        self.payloads = {url: b"\x7fELF" + b"0" * 2044}
        info = {"latest_tag": self.TAG, "asset_name": asset, "asset_url": f"https://dl.example/{asset}",
                "checksum_url": "", "install_root": str(self.tmp / "A.AppImage")}
        with self.assertRaisesRegex(RuntimeError, "SHA256SUMS"):
            self.upd._update_appimage(info, self.MIRROR)
        self.assertEqual(self.events, [])
        info["checksum_url"] = "https://dl.example/SHA256SUMS.txt"
        sums_url = f"{self.MIRROR}/{info['checksum_url']}"
        self.payloads[sums_url] = f"{hashlib.sha256(self.payloads[url]).hexdigest()}  {asset}\n".encode()
        self.upd._update_appimage(info, self.MIRROR)
        new_img = self.stage / asset
        self.assertEqual(self.events, [
            ("status", {"state": "downloading", "progress": 10, "message": f"正在下载 {asset}..."}),
            ("download", url, new_img, 120.0),
            self._progress(2048),
            ("status", {"state": "verifying", "progress": 96, "message": "正在校验 SHA256 完整性..."}),
            ("download", sums_url, self.stage / "SHA256SUMS.txt", 30.0),
            self._progress(len(self.payloads[sums_url])),
            ("status", {"state": "restarting", "progress": 99, "restart_required": True,
                        "message": f"已就绪（{self.TAG}），正在替换 AppImage 并重启..."}),
            ("stop_all",),
            ("spawn", ("appimage",), {"install_dir": self.tmp / "A.AppImage", "payload_dir": new_img,
                                      "backup_dir": self.tmp / "data" / "updates" / f"backup-{self.SAFE}.AppImage"}),
            ("exit",),
        ])
        if os.name == "posix":  # no executable bits on Windows
            self.assertEqual(new_img.stat().st_mode & 0o777, 0o755)

        self.events.clear()
        self.upd._update_appimage(info, self.MIRROR, dry_run=True)
        self.assertEqual(self.events[-1], ("status", {"state": "done", "progress": 100,
                                                      "message": f"模拟 AppImage 更新就绪: {new_img}"}))
        self.assertNotIn(("stop_all",), self.events)

        self.payloads[url] = b"tiny"
        self.payloads[sums_url] = f"{hashlib.sha256(self.payloads[url]).hexdigest()}  {asset}\n".encode()
        with self.assertRaises(RuntimeError) as ctx:
            self.upd._update_appimage(info, self.MIRROR)
        self.assertEqual(str(ctx.exception), "下载的 AppImage 文件异常过小")
        sums_url = f"{self.MIRROR}/https://dl.example/SHA256SUMS.txt"
        self.payloads = {url: b"0" * 2048, sums_url: f"{'0' * 64}  {asset}\n".encode()}
        with self.assertRaises(RuntimeError) as ctx:
            self.upd._update_appimage({**info, "checksum_url": "https://dl.example/SHA256SUMS.txt"}, self.MIRROR)
        self.assertEqual(str(ctx.exception), "SHA256 校验失败，已中止更新")

    def _git_run(self, repo: pathlib.Path):
        def fake_run(cmd, **kw):
            self.assertEqual(kw.get("cwd"), str(repo))
            self.events.append(("run", cmd))
            stdout = "main\n" if cmd[:2] == ["git", "rev-parse"] else ""
            if cmd[:2] == ["git", "pull"]:
                (repo / "pyproject.toml").write_text("changed", encoding="utf-8")
            return mock.Mock(returncode=0, stdout=stdout, stderr="")
        return fake_run

    def test_git_update_sequence(self):
        repo = self.tmp / "repo"
        restarting = ("status", {"state": "restarting", "progress": 95, "restart_required": True,
                                 "message": "源码已更新到 v9.9.9，正在重启服务与控制台..."})
        head = [
            ("status", {"state": "installing", "progress": 25, "message": "正在检查 Git 工作区状态..."}),
            ("run", ["git", "status", "--porcelain"]),
            ("status", {"state": "downloading", "progress": 45, "message": "正在从 GitHub 拉取最新源码..."}),
            ("run", ["git", "fetch", "origin", "--tags"]),
            ("run", ["git", "rev-parse", "--abbrev-ref", "HEAD"]),
            ("run", ["git", "pull", "--ff-only", "origin", "main"]),
            ("status", {"state": "installing", "progress": 75, "message": "检测到依赖变更，正在同步安装..."}),
            ("run", [sys.executable, "-m", "pip", "install", "-e", "."]),
            restarting,
        ]
        for backend, stop_event in (("systemd", ("restart_server",)), ("managed", ("stop_all",))):
            for dry_run in (False, True):
                with self.subTest(backend=backend, dry_run=dry_run):
                    repo.mkdir(exist_ok=True)
                    (repo / "pyproject.toml").write_text("orig", encoding="utf-8")
                    self.events.clear()
                    self.sup.backend.side_effect = lambda b=backend: self.events.append(("backend",)) or b
                    with mock.patch.object(updater, "repo_root", return_value=repo), \
                         mock.patch("subprocess.run", self._git_run(repo)):
                        self.upd._update_git("v9.9.9", dry_run=dry_run)
                    if dry_run:
                        tail = [("status", {"state": "done", "progress": 100, "message": "模拟 Git 更新完成: v9.9.9"})]
                    else:
                        tail = [("backend",), stop_event, ("spawn", ("git",), {}), ("exit",)]
                    self.assertEqual(self.events, head + tail)

    def test_wheel_update_sequence(self):
        runs: list = []

        def fake_run(cmd, **kw):
            runs.append(cmd)
            self.events.append(("run", cmd))
            return mock.Mock(returncode=0, stdout="", stderr="")

        restarting = ("status", {"state": "restarting", "progress": 95, "restart_required": True,
                                 "message": "已升级到 v9.9.9，正在重启控制台..."})
        installing = ("status", {"state": "installing", "progress": 55, "message": "正在通过 pip 升级到 v9.9.9..."})
        with mock.patch("subprocess.run", fake_run):
            self.upd._update_wheel({"latest_tag": "v9.9.9", "wheel_url": "https://dl.example/a.whl"}, self.MIRROR)
            self.assertEqual(self.events, [
                installing,
                ("run", [sys.executable, "-m", "pip", "install", "--upgrade", f"{self.MIRROR}/https://dl.example/a.whl"]),
                restarting, ("stop_all",), ("spawn", ("wheel",), {}), ("exit",),
            ])
            self.events.clear()
            self.upd._update_wheel({"latest_tag": "v9.9.9", "wheel_url": ""}, "")
            self.assertEqual(runs[-1][-1], "git+https://github.com/Frog755/agentdock-desktop.git@v9.9.9")
            self.events.clear()
            self.upd._update_wheel({"latest_tag": "v9.9.9"}, "", dry_run=True)
            self.assertEqual(self.events, [
                installing, restarting,
                ("status", {"state": "done", "progress": 100, "message": "模拟 pip 更新完成: v9.9.9"}),
            ])

    def test_check_for_updates_result_shapes_and_cache(self):
        self.sup.cfg.update_prerelease = True
        mode = {"mode": "frozen", "label": "L", "root": "/r", "writable": True, "can_auto_update": True, "reason": ""}
        with mock.patch.object(updater, "detect_install_mode", return_value=mode), \
             mock.patch.object(self.upd, "_fetch_releases", return_value=[]) as fetch:
            res = self.upd.check_for_updates()
            self.assertEqual(list(res.items()), [
                ("ok", True), ("current_version", __version__), ("latest_version", __version__),
                ("latest_tag", f"v{__version__}"), ("has_update", False),
                ("is_prerelease", updater.is_prerelease_version(__version__)), ("include_prerelease", True),
                ("published_at", ""), ("release_notes", ""), ("html_url", updater.RELEASES_PAGE_URL),
                ("install_mode", "frozen"), ("install_label", "L"), ("install_root", "/r"), ("can_auto_update", False),
                ("reason", "未找到匹配的 GitHub Release 版本"), ("asset_name", ""), ("asset_size", 0),
                ("has_checksum", False),
            ])
            self.assertIs(res, self.upd._last_check)
            again = self.upd.check_for_updates()
            self.assertEqual(again, res)
            self.assertIsNot(again, res)
            fetch.assert_called_once_with(True)
            self.upd.check_for_updates(include_prerelease=False)
            self.assertEqual(fetch.call_count, 2)

            fetch.return_value = [{
                "tag_name": "v99.0.0", "name": "N", "prerelease": False, "published_at": "P", "body": "B",
                "html_url": "H", "assets": [{"name": "SHA256SUMS.txt", "browser_download_url": "S"},
                                            {"name": "x.whl", "browser_download_url": "W"}],
            }]
            res = self.upd.check_for_updates(force=True)
            wanted = updater.expected_asset_name(install_mode="frozen")
            self.assertEqual(list(res.items()), [
                ("ok", True), ("current_version", __version__), ("latest_version", "99.0.0"), ("latest_tag", "v99.0.0"),
                ("release_name", "N"), ("has_update", True), ("is_prerelease", False), ("include_prerelease", True),
                ("published_at", "P"), ("release_notes", "B"), ("html_url", "H"), ("install_mode", "frozen"),
                ("install_label", "L"), ("install_root", "/r"), ("can_auto_update", False),
                ("reason", f"该 Release 暂未包含当前系统安装包（{wanted}，若刚发版可能仍在构建中）"),
                ("asset_name", ""), ("asset_size", 0), ("asset_url", ""), ("checksum_url", "S"), ("wheel_url", "W"),
                ("has_checksum", True),
            ])
            self.assertIs(res, self.upd._last_check)


if __name__ == "__main__":
    unittest.main(verbosity=2)
