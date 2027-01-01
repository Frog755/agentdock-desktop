"""Tests for P0 and P1 enhancements (cross-platform safe, real D-Bus & real MCP push verification)."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import pathlib
import re
import secrets
import shutil
import site
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from agentdock_desktop import app as desktop_app, net_probe, platform_compat, supervisor, tray, tray_icons, tray_linux_sni
from agentdock_desktop.config import AgentDockConfig, agentdock_env_vars, build_server_env
from agentdock_desktop.web_api import create_control_app
import code_diag
import privacy_mask
import sensitive_paths


class P0NetProbeAndStormTests(unittest.TestCase):
    def test_fakeip_and_public_ipv4_classification(self):
        self.assertTrue(net_probe.is_fakeip_ipv4("198.18.0.1"))
        self.assertTrue(net_probe.is_fakeip_ipv4("198.19.255.254"))
        self.assertFalse(net_probe.is_fakeip_ipv4("198.20.0.1"))
        self.assertFalse(net_probe.is_fakeip_ipv4("1.1.1.1"))
        self.assertFalse(net_probe.is_public_ipv4("198.18.0.1"))
        self.assertFalse(net_probe.is_public_ipv4("100.64.0.1"))
        self.assertFalse(net_probe.is_public_ipv4("127.0.0.1"))
        self.assertFalse(net_probe.is_public_ipv4("192.168.1.10"))
        self.assertTrue(net_probe.is_public_ipv4("104.21.55.12"))

    def test_probe_public_healthz_uses_doh_direct_sni_when_fakeip_detected(self):
        with mock.patch.object(supervisor, "host_resolves_fakeip", return_value=True), \
             mock.patch.object(supervisor, "resolve_public_ipv4_doh", return_value=["104.21.55.12"]), \
             mock.patch.object(
                 supervisor,
                 "probe_https_direct_ip",
                 return_value=(200, {"ok": True, "service": "agentdock-mcp"}, 42.5),
             ) as direct:
            code, ms, err = supervisor._probe_public_healthz("https://mcp.example.com", timeout=3.0)
            self.assertEqual((code, ms, err), (200, 42.5, ""))
            direct.assert_called_once()
            args, _kw = direct.call_args
            self.assertEqual(args[0], "104.21.55.12")
            self.assertEqual(args[1], "mcp.example.com")
            self.assertEqual(args[2], 443)
            self.assertEqual(args[3], "/_agentdock/healthz")

    def test_cancel_storm_separates_detections_from_rebuilds_and_requires_fresh_health(self):
        t = net_probe.CancelStormTracker(window_sec=45.0, threshold=3, cooldown_sec=120.0, max_per_hour=2)
        self.assertFalse(t.observe("2026 ERR dial 198.18.0.5:7844", now=100.0))
        self.assertTrue(t.fakeip_seen)
        self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=101.0))
        self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=102.0))
        # Stale cached health probe taken at t=95.0 MUST NOT clear events at t=101..102
        self.assertFalse(t.reset_on_fresh_health(probe_ts=95.0))
        # 3rd event triggers detection (does NOT consume rebuild quota yet)
        self.assertTrue(t.observe("ERR failed to proxy HTTP: context canceled", now=103.0))
        self.assertEqual(t.detections_in_last_hour(103.0), 1)
        self.assertEqual(t.rebuilds_in_last_hour(103.0), 0)

        # Quick mode only alerts; rebuild quota remains untouched (0/2)
        # Within cooldown: suppressed
        for ts in (110.0, 111.0, 112.0):
            self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=ts))

        # After cooldown: named tunnel detects & executes rebuild #1 and #2
        for base in (250.0, 400.0):
            self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=base))
            self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=base + 1))
            self.assertTrue(t.observe("ERR failed to proxy HTTP: context canceled", now=base + 2))
            self.assertTrue(t.record_rebuild(now=base + 2))
        self.assertEqual(t.rebuilds_in_last_hour(405.0), 2)
        self.assertFalse(t.can_rebuild(405.0))
        self.assertFalse(t.record_rebuild(now=405.0))

        # Fresh health probe after latest event clears accumulated partial burst
        self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=550.0))
        self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=551.0))
        self.assertTrue(t.reset_on_fresh_health(probe_ts=552.0))
        self.assertFalse(t.observe("ERR failed to proxy HTTP: context canceled", now=553.0))


def _win_pid_alive(pid: int) -> bool:
    import ctypes
    from ctypes import wintypes

    if pid <= 0:
        return False
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = wintypes.BOOL
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return int(code.value) == STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


def _wait_win_pid_dead(pid: int, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _win_pid_alive(pid):
            return True
        time.sleep(0.1)
    return not _win_pid_alive(pid)


class P0JobObjectTests(unittest.TestCase):
    def test_bind_child_job_noop_on_non_windows(self):
        with mock.patch.object(platform_compat, "IS_WINDOWS", False):
            h, err = platform_compat.bind_child_job_with_error(12345, allow_breakaway=True)
            self.assertFalse(h.active)
            self.assertEqual(err, "")
            h.close()

    def test_windows_server_stop_uses_single_process_plus_job_close_not_taskkill_tree(self):
        cfg = AgentDockConfig(onboarding_completed=True, secret="WinJobTestSecret123456", tunnel_mode="off")
        sup = supervisor.AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        fake_proc = mock.MagicMock()
        fake_proc.pid = 4242
        fake_proc.stdout = None
        state = {"alive": True}
        fake_proc.poll.side_effect = lambda: None if state["alive"] else 0

        def fake_wait(timeout=None):
            if state["alive"]:
                raise subprocess.TimeoutExpired("python", timeout or 1)
            return 0

        fake_proc.wait.side_effect = fake_wait
        fake_job = mock.MagicMock()
        fake_job.active = True

        def close_job():
            state["alive"] = False

        fake_job.close.side_effect = close_job
        sup._server_proc = fake_proc
        sup._jobs["_server_proc"] = fake_job

        with mock.patch.object(supervisor, "IS_WINDOWS", True), \
             mock.patch.object(supervisor, "kill_single_process") as k_single, \
             mock.patch.object(supervisor, "kill_process_tree") as k_tree:
            sup._stop_managed_proc("_server_proc")
            k_single.assert_called_once_with(4242, force=False)
            fake_job.close.assert_called()
            k_tree.assert_not_called()

    @unittest.skipUnless(platform_compat.IS_WINDOWS, "requires Windows Job Objects")
    def test_windows_real_job_object_parent_exit_cleans_child_and_grandchild(self):
        """Real Windows parent abrupt exit must terminate bound child & non-breakaway grandchild."""
        with tempfile.TemporaryDirectory(prefix="ad-winjob-exit-") as tmp_s:
            tmp = pathlib.Path(tmp_s)
            go_file = tmp / "go.flag"
            pids_file = tmp / "pids.json"
            child_py = tmp / "child.py"
            parent_py = tmp / "parent.py"

            child_py.write_text(
                "import json, os, pathlib, subprocess, sys, time\n"
                "go_f, pids_f = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])\n"
                "deadline = time.monotonic() + 10.0\n"
                "while not go_f.exists() and time.monotonic() < deadline:\n"
                "    time.sleep(0.02)\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
                "                      creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000))\n"
                "pids_f.write_text(json.dumps({'child': os.getpid(), 'grandchild': gc.pid}), encoding='utf-8')\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )
            parent_py.write_text(
                "import json, os, pathlib, subprocess, sys, time\n"
                f"sys.path.insert(0, {str(ROOT)!r})\n"
                "from agentdock_desktop import platform_compat\n"
                "child_py, go_f, pids_f = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])\n"
                "c = subprocess.Popen([sys.executable, child_py, str(go_f), str(pids_f)],\n"
                "                     **platform_compat.subprocess_kwargs(detached=True))\n"
                "job, err = platform_compat.bind_child_job_with_error(c.pid, allow_breakaway=True)\n"
                "assert job.active and not err, f'job bind failed: {err}'\n"
                "go_f.write_text('go', encoding='utf-8')\n"
                "deadline = time.monotonic() + 10.0\n"
                "while not pids_f.exists() and time.monotonic() < deadline:\n"
                "    time.sleep(0.05)\n"
                "assert pids_f.exists(), 'child did not write pids.json'\n"
                "os._exit(0)\n",
                encoding="utf-8",
            )

            r = subprocess.run(
                [sys.executable, str(parent_py), str(child_py), str(go_file), str(pids_file)],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r.returncode, 0, msg=f"stdout={r.stdout}\nstderr={r.stderr}")
            info = json.loads(pids_file.read_text(encoding="utf-8"))
            child_pid, gc_pid = int(info["child"]), int(info["grandchild"])
            try:
                self.assertTrue(_wait_win_pid_dead(child_pid, 8.0), f"child pid={child_pid} survived parent exit")
                self.assertTrue(_wait_win_pid_dead(gc_pid, 8.0), f"grandchild pid={gc_pid} survived parent exit")
            finally:
                for p in (child_pid, gc_pid):
                    if _win_pid_alive(p):
                        platform_compat.kill_process_tree(p, force=True)

    @unittest.skipUnless(platform_compat.IS_WINDOWS, "requires Windows Job Objects")
    def test_windows_real_job_object_background_survives_restart_and_tunnel_independent(self):
        """Real Windows supervisor: breakaway run_background survives restart_server; restart_tunnel isolates server."""
        from fastmcp import Client
        from agentdock_desktop.config import save_config

        with tempfile.TemporaryDirectory(prefix="ad-winjob-sup-") as tmp_s:
            tmp = pathlib.Path(tmp_s)
            ws, cfg_d, data_d = tmp / "ws", tmp / "cfg", tmp / "data"
            for d in (ws, cfg_d, data_d):
                d.mkdir()
            tun_pids_file = tmp / "tun_pids.json"
            fake_tunnel_py = tmp / "fake_tunnel.py"
            fake_tunnel_py.write_text(
                "import json, os, pathlib, subprocess, sys, time\n"
                "time.sleep(0.3)\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
                "                      creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000))\n"
                "pathlib.Path(sys.argv[1]).write_text(\n"
                "    json.dumps({'tunnel': os.getpid(), 'grandchild': gc.pid}), encoding='utf-8'\n"
                ")\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )

            gw_port = supervisor._find_free_port(29910)
            ctrl_port = supervisor._find_free_port(gw_port + 5)
            secret = secrets.token_urlsafe(24)
            bg_pid = 0
            extra_pids: list[int] = []

            def _wait_json(path: pathlib.Path, timeout: float = 10.0) -> dict:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if path.is_file():
                        try:
                            return json.loads(path.read_text(encoding="utf-8"))
                        except Exception:
                            pass
                    time.sleep(0.05)
                self.fail(f"timed out waiting for {path}")

            with mock.patch.dict(
                os.environ,
                {
                    "AGENTDOCK_CONFIG_DIR": str(cfg_d),
                    "AGENTDOCK_DATA_DIR": str(data_d),
                    "PYTHONUSERBASE": site.getuserbase(),
                    "NO_PROXY": "127.0.0.1,localhost",
                    "no_proxy": "127.0.0.1,localhost",
                },
                clear=False,
            ):
                cfg = AgentDockConfig(
                    onboarding_completed=True,
                    secret=secret,
                    port=gw_port,
                    ctrl_port=ctrl_port,
                    workspace=str(ws),
                    roots=[str(ws)],
                    tunnel_mode="quick",
                    runtime_backend="managed",
                    no_confirm=True,
                )
                save_config(cfg)
                sup = supervisor.AgentDockSupervisor(cfg, enable_watchdog_loop=False, desktop_port=ctrl_port)
                try:
                    with mock.patch.object(supervisor, "find_cloudflared", return_value=pathlib.Path(sys.executable)), \
                         mock.patch.object(
                             sup, "_build_tunnel_argv", return_value=[sys.executable, str(fake_tunnel_py), str(tun_pids_file)]
                         ):
                        st = sup.start_all()
                        self.assertTrue(st["ok"], st)
                        self.assertTrue(sup._jobs["_server_proc"].active, "server Job Object must be active on Windows")
                        self.assertTrue(sup._jobs["_tunnel_proc"].active, "tunnel Job Object must be active on Windows")

                        srv_pid_1 = sup._server_proc.pid
                        tun1 = _wait_json(tun_pids_file)
                        tun_pid_1, tun_gc_1 = int(tun1["tunnel"]), int(tun1["grandchild"])
                        extra_pids.extend([tun_pid_1, tun_gc_1])
                        self.assertEqual(tun_pid_1, sup._tunnel_proc.pid)
                        self.assertTrue(_win_pid_alive(tun_gc_1))

                        # Start a real breakaway background task through MCP run_background
                        async def start_bg() -> int:
                            async with Client(f"http://127.0.0.1:{gw_port}/{secret}/mcp", timeout=20) as c:
                                res = await c.call_tool("run_background", {"command": "Start-Sleep -Seconds 90"})
                                txt = res.content[0].text
                                m = re.search(r"PID\s+(\d+)", txt)
                                self.assertIsNotNone(m, txt)
                                return int(m.group(1))

                        bg_pid = asyncio.run(start_bg())
                        self.assertTrue(_win_pid_alive(bg_pid), f"bg_pid={bg_pid} should be alive")

                        # 1. Restart server: old server dies, new server starts, breakaway bg task & tunnel survive
                        t_rst0 = time.monotonic()
                        r_srv = sup.restart_server()
                        rst_elapsed = time.monotonic() - t_rst0
                        self.assertTrue(r_srv["ok"], r_srv)
                        self.assertLess(rst_elapsed, 30.0, f"restart_server blocked on inherited handle ({rst_elapsed:.1f}s)")
                        srv_pid_2 = sup._server_proc.pid
                        self.assertNotEqual(srv_pid_2, srv_pid_1)
                        self.assertTrue(_wait_win_pid_dead(srv_pid_1, 8.0), "old server PID must be dead")
                        self.assertTrue(_win_pid_alive(srv_pid_2), "new server PID must be alive")
                        self.assertTrue(_win_pid_alive(bg_pid), "breakaway run_background task must survive server restart")
                        self.assertEqual(sup._tunnel_proc.pid, tun_pid_1)
                        self.assertTrue(_win_pid_alive(tun_pid_1), "tunnel must stay untouched during server restart")

                        # 2. Restart tunnel independently: old tunnel + grandchild die, server stays untouched
                        tun_pids_file.unlink(missing_ok=True)
                        r_tun = sup.restart_tunnel()
                        self.assertTrue(r_tun["ok"], r_tun)
                        self.assertTrue(_wait_win_pid_dead(tun_pid_1, 8.0), "old tunnel PID must be dead")
                        self.assertTrue(_wait_win_pid_dead(tun_gc_1, 8.0), "old tunnel grandchild must be cleaned up")
                        tun2 = _wait_json(tun_pids_file)
                        tun_pid_2, tun_gc_2 = int(tun2["tunnel"]), int(tun2["grandchild"])
                        extra_pids.extend([tun_pid_2, tun_gc_2])
                        self.assertNotEqual(tun_pid_2, tun_pid_1)
                        self.assertTrue(_win_pid_alive(tun_pid_2))
                        self.assertEqual(sup._server_proc.pid, srv_pid_2)
                        self.assertTrue(_win_pid_alive(srv_pid_2), "server must stay untouched during tunnel restart")

                        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                        with opener.open(f"http://127.0.0.1:{gw_port}/healthz", timeout=3.0) as resp:
                            health = json.loads(resp.read().decode())
                        self.assertEqual(health.get("pid"), srv_pid_2)

                        # 3. stop_all cleans up server and new tunnel + grandchild
                        sup.stop_all()
                        self.assertTrue(_wait_win_pid_dead(srv_pid_2, 8.0))
                        self.assertTrue(_wait_win_pid_dead(tun_pid_2, 8.0))
                        self.assertTrue(_wait_win_pid_dead(tun_gc_2, 8.0))
                finally:
                    sup.close()
                    for p in [bg_pid, *extra_pids]:
                        if p and _win_pid_alive(p):
                            platform_compat.kill_process_tree(p, force=True)


class P0SensitivePathsTests(unittest.TestCase):
    def test_sensitive_paths_detection_and_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            self.assertIsNotNone(sensitive_paths.match_sensitive_path(root / ".env"))
            self.assertIsNotNone(sensitive_paths.match_sensitive_path(root / ".env.local"))
            self.assertIsNone(sensitive_paths.match_sensitive_path(root / ".env.example"))
            self.assertIsNone(sensitive_paths.match_sensitive_path(root / ".env.template"))
            self.assertIsNotNone(sensitive_paths.match_sensitive_path(root / ".ssh" / "id_rsa"))
            self.assertIsNotNone(sensitive_paths.match_sensitive_path(root / "cert.pem"))
            self.assertIsNotNone(sensitive_paths.match_sensitive_path(root / "server.key"))
            self.assertIsNotNone(sensitive_paths.match_sensitive_path(root / ".config" / "agentdock" / "config.json"))
            self.assertIsNone(sensitive_paths.match_sensitive_path(root / "src" / "main.py"))

            env_file = (root / ".env").resolve()
            self.assertIsNone(sensitive_paths.match_sensitive_path(env_file, allow_patterns=(str(env_file),)))
            self.assertIsNone(sensitive_paths.match_sensitive_path(env_file, allow_patterns=("*.env",)))


class P1PrivacyMaskTests(unittest.TestCase):
    def test_bidirectional_mask_unmask_fail_closed_and_json_structured_args(self):
        eng = privacy_mask.PrivacyMaskEngine(enabled=True, personal=True, unmask_inbound=True, words=["ProjectApollo"])
        secret_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        pem_key = "-----BEGIN PRIVATE KEY-----\nLINE1\"QUOTED\"\\SLASH\nLINE2ABCDEFGHIJKL\n-----END PRIVATE KEY-----"
        sample = (
            f"OPENAI_API_KEY={secret_key}\n"
            f"BACKUP={secret_key}\n"
            f"{pem_key}\n"
            f"DB=postgres://admin:S3cr3tP@ss99@db.local:5432/app\n"
            f"PHONE=13812345678\n"
            f"CODE=ProjectApollo\n"
            f"SAFE=YOUR_API_KEY_HERE\n"
        )
        redacted, counts = eng.redact_text(sample, tool="read_file")
        self.assertNotIn(secret_key, redacted)
        self.assertNotIn("LINE1\"QUOTED\"", redacted)
        self.assertNotIn("S3cr3tP@ss99", redacted)
        self.assertNotIn("13812345678", redacted)
        self.assertNotIn("ProjectApollo", redacted)
        self.assertIn("YOUR_API_KEY_HERE", redacted)
        self.assertGreaterEqual(counts.get("OPENAI_KEY", 0), 2)
        self.assertEqual(counts.get("PRIVATE_KEY", 0), 1)

        matches = privacy_mask.PLACEHOLDER_RE.findall(redacted)
        openai_tags = [tag for kind, tag in matches if kind == "OPENAI_KEY"]
        pem_tags = [tag for kind, tag in matches if kind == "PRIVATE_KEY"]
        self.assertEqual(len(openai_tags), 2)
        self.assertEqual(openai_tags[0], openai_tags[1])
        ph_openai = f"⟦AD_SECRET:OPENAI_KEY:{openai_tags[0]}⟧"
        ph_pem = f"⟦AD_SECRET:PRIVATE_KEY:{pem_tags[0]}⟧"

        # Structured JSON string unmasking preserves valid JSON even with quotes/newlines/backslashes
        edits_json = json.dumps([{"old_string": "PLACE", "new_string": f"PEM={ph_pem}"}], ensure_ascii=False)
        args_out, n_restored = eng.unmask_arguments("edit_file", {"path": "x.txt", "edits": edits_json})
        self.assertEqual(n_restored, 1)
        parsed_edits = json.loads(args_out["edits"])
        self.assertEqual(parsed_edits[0]["new_string"], f"PEM={pem_key}")

        # Unknown/expired placeholder MUST fail closed (raise UnresolvedPlaceholderError)
        stale_ph = "⟦AD_SECRET:OPENAI_KEY:deadbeef⟧"
        with self.assertRaises(privacy_mask.UnresolvedPlaceholderError) as ctx:
            eng.unmask_arguments("write_file", {"path": "x.txt", "content": f"KEY={stale_ph}"})
        self.assertEqual(ctx.exception.placeholders, [stale_ph])

        # Non-allowlisted tool does not unmask or fail
        args_ro, n_ro = eng.unmask_arguments("read_file", {"path": ph_openai})
        self.assertEqual(n_ro, 0)
        self.assertEqual(args_ro["path"], ph_openai)

        stats = eng.stats()
        self.assertNotIn(secret_key, json.dumps(stats))
        self.assertNotIn("QUOTED", json.dumps(stats))

    def test_vault_allowlist(self):
        eng = privacy_mask.PrivacyMaskEngine(
            enabled=True,
            allow=["sk-proj-AllowedFakeKey123456789012345678"],
        )
        txt = "KEY=sk-proj-AllowedFakeKey123456789012345678"
        out, counts = eng.redact_text(txt, tool="read_file")
        self.assertEqual(out, txt)
        self.assertEqual(counts, {})

    def test_custom_words_never_corrupt_generated_placeholders_roundtrip(self):
        secret_key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        pem_key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
        sample = (
            f"OPENAI_API_KEY={secret_key}\n"
            f"NOTE=SECRET PRIVATE AD_SECRET OPENAI_KEY CUSTOMER\n"
            f"{pem_key}\n"
        )
        for word in ("SECRET", "PRIVATE", "AD_SECRET", "OPENAI_KEY", "KEY", "CUSTOMER"):
            with self.subTest(custom_word=word):
                eng = privacy_mask.PrivacyMaskEngine(enabled=True, personal=True, unmask_inbound=True, words=[word])
                masked, _counts = eng.redact_text(sample, tool="read_file")
                self.assertNotIn(secret_key, masked)
                # Ensure no nested/broken placeholder fragments exist
                stripped = privacy_mask.PLACEHOLDER_RE.sub("", masked)
                self.assertNotIn("⟦", stripped)
                self.assertNotIn("⟧", stripped)
                restored_args, n_restored = eng.unmask_arguments("write_file", {"content": masked})
                self.assertGreaterEqual(n_restored, 2)
                self.assertEqual(restored_args["content"], sample)
                self.assertNotIn("⟦AD_SECRET:", restored_args["content"])


class P1CodeDiagnosticsTests(unittest.TestCase):
    def test_parsers(self):
        base = pathlib.Path("/repo")
        tsc_items = code_diag.parse_tsc_output(
            "src/app.ts(42,9): error TS2322: Type 'string' is not assignable to type 'number'.\n", base
        )
        self.assertEqual(len(tsc_items), 1)
        self.assertEqual((tsc_items[0].code, tsc_items[0].line, tsc_items[0].severity), ("TS2322", 42, "error"))

        eslint_json = json.dumps([
            {"filePath": "/repo/a.js", "messages": [{"severity": 2, "line": 3, "column": 5, "ruleId": "no-undef", "message": "x is not defined"}]}
        ])
        self.assertEqual(code_diag.parse_eslint_json(eslint_json, base)[0].code, "no-undef")

        ruff_json = json.dumps([
            {"filename": "/repo/m.py", "code": "F401", "message": "`os` imported but unused", "location": {"row": 1, "column": 8}}
        ])
        self.assertEqual(code_diag.parse_ruff_json(ruff_json, base)[0].code, "F401")

        govet_json = json.dumps({"pkg": {"printf": [{"posn": "/repo/main.go:12:4", "message": "bad format"}]}})
        self.assertEqual(code_diag.parse_govet_json(govet_json, base)[0].line, 12)

        cargo_line = json.dumps({
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "code": {"code": "E0308"},
                "message": "mismatched types",
                "spans": [{"file_name": "src/main.rs", "line_start": 7, "column_start": 10, "is_primary": True}],
            },
        })
        self.assertEqual(code_diag.parse_cargo_json(cargo_line, base)[0].code, "E0308")

    def test_failed_linter_is_explicitly_reported_never_hidden_as_zero_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            with mock.patch.object(code_diag.shutil, "which", return_value="/usr/bin/ruff"), \
                 mock.patch.object(
                     code_diag, "_run_cmd", return_value=(2, "", "ruff: invalid pyproject.toml syntax", False, False)
                 ):
                report = code_diag.run_diagnostics(root, linters="ruff")
            self.assertIn("检查未完成", report)
            self.assertIn("失败详情: ruff (exit 2): ruff: invalid pyproject.toml syntax", report)

    def test_nonexistent_path_rejected_and_all_missing_linters_explicitly_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            with self.assertRaises(FileNotFoundError):
                code_diag.run_diagnostics(root / "does_not_exist")

            (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
            with mock.patch.object(code_diag.shutil, "which", return_value=None):
                report = code_diag.run_diagnostics(root, linters="ruff")
            self.assertIn("检查未执行", report)
            self.assertIn("不可作为零错误依据", report)
            self.assertNotIn("0 errors, 0 warnings", report)


class P1HotReloadConfigSyncTests(unittest.TestCase):
    def _make_harness(self, tmp: str, *, running: bool = True, instance: str = "inst-live-1"):
        from starlette.testclient import TestClient

        cfg = AgentDockConfig(
            onboarding_completed=True,
            secret="HotReloadTestSecret12345",
            stateless_http=False,
            tunnel_mode="off",
            runtime_backend="managed",
        )
        sup = supervisor.AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        if running:
            fake_proc = mock.MagicMock()
            fake_proc.pid = 5151
            fake_proc.poll.return_value = None
            sup._server_proc = fake_proc
            sup._instance = instance
            sup._wanted_running = True
            sup._applied_generation = sup._generation
        else:
            sup._wanted_running = False
            sup._server_proc = None
            sup._instance = ""
        app = create_control_app(sup)
        client = TestClient(app, base_url="http://127.0.0.1")
        boot = client.get("/api/bootstrap").json()
        hdrs = {"X-AgentDock-CSRF": boot["csrf_token"], "Origin": "http://127.0.0.1"}
        return sup, client, boot["config"]["revision"], hdrs

    def test_hot_reload_updates_running_config_and_pending_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-live-1")

                # Case A: only tools_disable changes + restart_now=True -> hot-reload syncs running cfg & generation
                with mock.patch.object(
                    sup, "reload_tools", return_value={"ok": True, "notified": True, "notified_sessions": 1}
                ) as mock_reload, mock.patch.object(sup, "restart_all") as mock_restart:
                    prev = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(prev["ok"], prev)
                    self.assertTrue(prev["hot_reload"])
                    self.assertFalse(prev["restart"])
                    self.assertEqual(prev["changes"][0]["when"], "hot_reload")
                    applied = client.post(
                        "/api/config/apply",
                        json={"revision": rev, "plan": prev["plan"]},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(applied["ok"], applied)
                    self.assertEqual(applied["warnings"], [])
                    self.assertTrue(applied["action"]["hot_reloaded"])
                    self.assertTrue(applied["action"]["notified"])
                    mock_reload.assert_called_once_with(["ssh_x5"], expected_instance="inst-live-1")
                    mock_restart.assert_not_called()

                self.assertEqual(sup.cfg.tools_disable, ["ssh_x5"])
                self.assertEqual(sup.saved_cfg.tools_disable, ["ssh_x5"])
                self.assertEqual(build_server_env(sup.cfg).get("AGENTDOCK_TOOLS_DISABLE"), "ssh_x5")
                self.assertEqual(sup._generation, sup._saved_generation)
                self.assertEqual(sup._applied_generation, sup._generation)

                # Case B: earlier unapplied gateway change (max_chars) exists; saving tools_disable
                # with restart_now=True MUST NOT skip restart_all().
                rev2 = applied["config"]["revision"]
                p1 = client.post(
                    "/api/config/preview",
                    json={"revision": rev2, "max_chars": 24000, "restart_now": False},
                    headers=hdrs,
                ).json()
                a1 = client.post(
                    "/api/config/apply",
                    json={"revision": rev2, "plan": p1["plan"]},
                    headers=hdrs,
                ).json()
                rev3 = a1["config"]["revision"]
                with mock.patch.object(sup, "reload_tools") as mock_reload2, \
                     mock.patch.object(sup, "restart_all", return_value={"ok": True}) as mock_restart2:
                    p2 = client.post(
                        "/api/config/preview",
                        json={"revision": rev3, "tools_disable": [], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    self.assertFalse(p2["hot_reload"])
                    self.assertTrue(p2["restart"])
                    a2 = client.post(
                        "/api/config/apply",
                        json={"revision": rev3, "plan": p2["plan"]},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(a2["ok"], a2)
                    mock_reload2.assert_not_called()
                    mock_restart2.assert_called_once()

    def test_hot_reload_timeout_and_failure_never_implicitly_restart(self):
        """Hot-reload timeout/failure MUST keep saved config pending and NEVER call restart_all()."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-timeout-1")

                # 1. reload_tools returns failure dict (e.g., timeout)
                with mock.patch.object(
                    sup, "reload_tools", return_value={"ok": False, "error": "timed out"}
                ) as m_rel, mock.patch.object(sup, "restart_all", return_value={"ok": True}) as m_rst:
                    prev = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(prev["hot_reload"])
                    self.assertFalse(prev["restart"])
                    applied = client.post(
                        "/api/config/apply",
                        json={"revision": rev, "plan": prev["plan"]},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(applied["ok"], applied)
                    m_rel.assert_called_once()
                    m_rst.assert_not_called()
                    self.assertTrue(applied["warnings"], "failure must produce explicit warning")
                    self.assertIn("待生效", applied["warnings"][0])
                    self.assertIn("timed out", applied["warnings"][0])
                    self.assertFalse(applied["action"]["ok"])
                    self.assertFalse(applied["action"]["hot_reloaded"])
                    self.assertTrue(applied["action"]["hot_reload_failed"])
                    self.assertTrue(applied["action"]["pending"])
                    self.assertTrue(applied["action"]["needs_restart"])
                    self.assertEqual(applied["action"]["detail"], "timed out")

                # Saved config is preserved while running config remains untouched (pending state)
                self.assertEqual(sup.saved_cfg.tools_disable, ["ssh_x5"])
                self.assertEqual(sup.cfg.tools_disable, [])
                self.assertNotEqual(sup._generation, sup._saved_generation)

                # Explicit follow-up restart preview discloses pending tools_disable and restarts only when confirmed
                rev2 = applied["config"]["revision"]
                with mock.patch.object(sup, "reload_tools") as m_rel2, \
                     mock.patch.object(sup, "restart_all", return_value={"ok": True}) as m_rst2:
                    p_rst = client.post(
                        "/api/config/preview",
                        json={"revision": rev2, "restart_now": True},
                        headers=hdrs,
                    ).json()
                    self.assertFalse(p_rst["hot_reload"])
                    self.assertTrue(p_rst["restart"])
                    self.assertEqual(p_rst["pending"], ["tools_disable"])
                    a_rst = client.post(
                        "/api/config/apply",
                        json={"revision": rev2, "plan": p_rst["plan"]},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(a_rst["ok"])
                    m_rel2.assert_not_called()
                    m_rst2.assert_called_once()

                # 2. reload_tools raises TimeoutError directly -> still NEVER calls restart_all()
                sup.adopt_hot_reloaded_tools(sup.saved_cfg)
                rev3 = a_rst["config"]["revision"]
                with mock.patch.object(sup, "reload_tools", side_effect=TimeoutError("socket timeout")), \
                     mock.patch.object(sup, "restart_all") as m_rst3:
                    p3 = client.post(
                        "/api/config/preview",
                        json={"revision": rev3, "tools_disable": [], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(p3["hot_reload"])
                    a3 = client.post(
                        "/api/config/apply",
                        json={"revision": rev3, "plan": p3["plan"]},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(a3["ok"])
                    m_rst3.assert_not_called()
                    self.assertTrue(a3["action"]["hot_reload_failed"])
                    self.assertIn("socket timeout", a3["action"]["detail"])
                    self.assertTrue(a3["warnings"])

    def test_hot_reload_save_only_and_stopped_service_match_preview(self):
        """Save-only does not hot-reload; stopped service previews full restart instead of hot-reload."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                # 1. Running + Save Only (restart_now=False)
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-save-only")
                with mock.patch.object(sup, "reload_tools") as m_rel, \
                     mock.patch.object(sup, "restart_all") as m_rst:
                    prev = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": False},
                        headers=hdrs,
                    ).json()
                    self.assertFalse(prev["hot_reload"])
                    self.assertFalse(prev["restart"])
                    self.assertEqual(prev["changes"][0]["when"], "gateway")
                    applied = client.post(
                        "/api/config/apply",
                        json={"revision": rev, "plan": prev["plan"]},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(applied["ok"])
                    self.assertEqual(applied["warnings"], [])
                    self.assertIsNone(applied["action"])
                    m_rel.assert_not_called()
                    m_rst.assert_not_called()

            # 2. Stopped service + Save & Apply (restart_now=True)
            with tempfile.TemporaryDirectory() as tmp2:
                with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp2, "AGENTDOCK_DATA_DIR": tmp2}, clear=False):
                    sup2, client2, rev2, hdrs2 = self._make_harness(tmp2, running=False)
                    with mock.patch.object(sup2, "reload_tools") as m_rel2, \
                         mock.patch.object(sup2, "restart_all", return_value={"ok": True}) as m_rst2:
                        prev2 = client2.post(
                            "/api/config/preview",
                            json={"revision": rev2, "tools_disable": ["ssh_x5"], "restart_now": True},
                            headers=hdrs2,
                        ).json()
                        self.assertFalse(prev2["hot_reload"])
                        self.assertTrue(prev2["restart"])
                        self.assertEqual(prev2["changes"][0]["when"], "gateway")
                        applied2 = client2.post(
                            "/api/config/apply",
                            json={"revision": rev2, "plan": prev2["plan"]},
                            headers=hdrs2,
                        ).json()
                        self.assertTrue(applied2["ok"])
                        m_rel2.assert_not_called()
                        m_rst2.assert_called_once()

    def test_hot_reload_rejects_replaced_or_stopped_instance_between_preview_and_apply(self):
        """If managed server stops or changes instance between preview and apply, apply must return 409."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-A")
                with mock.patch.object(sup, "reload_tools") as m_rel, \
                     mock.patch.object(sup, "restart_all") as m_rst:
                    # Instance replaced between preview and apply
                    prev1 = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(prev1["hot_reload"])
                    sup._instance = "inst-B"
                    res1 = client.post(
                        "/api/config/apply",
                        json={"revision": rev, "plan": prev1["plan"]},
                        headers=hdrs,
                    )
                    self.assertEqual(res1.status_code, 409)
                    m_rel.assert_not_called()
                    m_rst.assert_not_called()
                    self.assertEqual(sup.saved_cfg.tools_disable, [])

                    # Server process exited between preview and apply
                    prev2 = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(prev2["hot_reload"])
                    sup._server_proc.poll.return_value = 1
                    res2 = client.post(
                        "/api/config/apply",
                        json={"revision": rev, "plan": prev2["plan"]},
                        headers=hdrs,
                    )
                    self.assertEqual(res2.status_code, 409)
                    m_rel.assert_not_called()
                    m_rst.assert_not_called()
                    self.assertEqual(sup.saved_cfg.tools_disable, [])

    def test_hot_reload_undo_failure_never_restarts_and_preserves_pending(self):
        """When hot-reload undo fails, keep undone config pending and NEVER call restart_all()."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-undo-1")
                # First apply a valid hot-reload
                with mock.patch.object(sup, "reload_tools", return_value={"ok": True, "notified": False}):
                    p1 = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    a1 = client.post(
                        "/api/config/apply",
                        json={"revision": rev, "plan": p1["plan"]},
                        headers=hdrs,
                    ).json()
                self.assertEqual(sup.cfg.tools_disable, ["ssh_x5"])
                rev2 = a1["config"]["revision"]
                self.assertTrue(a1["config"]["can_undo"])

                # Now undo, but reload_tools fails
                with mock.patch.object(
                    sup, "reload_tools", return_value={"ok": False, "error": "connection refused"}
                ) as m_rel, mock.patch.object(sup, "restart_all") as m_rst:
                    p_undo = client.post(
                        "/api/config/preview",
                        json={"revision": rev2, "undo": True},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(p_undo["ok"], p_undo)
                    self.assertTrue(p_undo["hot_reload"])
                    self.assertFalse(p_undo["restart"])
                    a_undo = client.post(
                        "/api/config/apply",
                        json={"revision": rev2, "plan": p_undo["plan"]},
                        headers=hdrs,
                    ).json()
                    self.assertTrue(a_undo["ok"], a_undo)
                    m_rel.assert_called_once_with([], expected_instance="inst-undo-1")
                    m_rst.assert_not_called()
                    self.assertTrue(a_undo["warnings"])
                    self.assertFalse(a_undo["action"]["ok"])
                    self.assertTrue(a_undo["action"]["hot_reload_failed"])
                    self.assertTrue(a_undo["action"]["pending"])
                    self.assertTrue(a_undo["action"]["needs_restart"])
                    self.assertEqual(sup.saved_cfg.tools_disable, [])
                    self.assertEqual(sup.cfg.tools_disable, ["ssh_x5"])

    def test_hot_reload_lost_reply_reconciles_applied_and_bidirectional_unknown_undo(self):
        """Lost HTTP reply after server applied toggle must reconcile or keep unverified so undo restores live tools."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                # 1. Lost reply, immediate GET reconcile confirms server actually applied ["ssh_x5"]
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-rec-1")
                live_disabled: list[str] = []

                def lost_reply_apply(target, expected_instance=""):
                    live_disabled[:] = list(target)
                    return {"ok": False, "error": "timed out"}

                def query_live(expected_instance=""):
                    return {"ok": True, "disabled": list(live_disabled), "known_tools": ["ssh_x5", "read_file"]}

                with mock.patch.object(sup, "reload_tools", side_effect=lost_reply_apply), \
                     mock.patch.object(sup, "query_live_disabled_tools", side_effect=query_live), \
                     mock.patch.object(sup, "restart_all") as m_rst:
                    p1 = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    a1 = client.post("/api/config/apply", json={"revision": rev, "plan": p1["plan"]}, headers=hdrs).json()
                    self.assertTrue(a1["ok"], a1)
                    self.assertTrue(a1["action"]["ok"])
                    self.assertTrue(a1["action"]["hot_reloaded"])
                    self.assertTrue(a1["action"]["reconciled"])
                    self.assertEqual(a1["action"]["hot_reload_state"], "applied")
                    self.assertTrue(a1["warnings"])
                    m_rst.assert_not_called()
                    self.assertFalse(sup.tools_state_unverified)
                    self.assertEqual(sup.cfg.tools_disable, ["ssh_x5"])
                    self.assertEqual(sup._applied_generation, sup._generation)

                # Undo after reconciled apply MUST actively call reload_tools([]) and restore live_disabled=[]
                rev2 = a1["config"]["revision"]
                def ok_reload(target, expected_instance=""):
                    live_disabled[:] = list(target)
                    return {"ok": True, "notified": False}

                with mock.patch.object(sup, "reload_tools", side_effect=ok_reload) as m_rel_u, \
                     mock.patch.object(sup, "restart_all") as m_rst_u:
                    pu = client.post("/api/config/preview", json={"revision": rev2, "undo": True}, headers=hdrs).json()
                    self.assertTrue(pu["hot_reload"])
                    self.assertFalse(pu["restart"])
                    au = client.post("/api/config/apply", json={"revision": rev2, "plan": pu["plan"]}, headers=hdrs).json()
                    self.assertTrue(au["action"]["hot_reloaded"])
                    m_rel_u.assert_called_once_with([], expected_instance="inst-rec-1")
                    m_rst_u.assert_not_called()
                    self.assertEqual(live_disabled, [])

        # 2. Lost reply + failed reconcile (unknown state) -> undo MUST push restored tools to live server
        #    Test BOTH directions: enable->disable->undo AND disable->enable->undo.
        for initial, target_next in (([], ["ssh_x5"]), (["ssh_x5"], [])):
            with self.subTest(initial=initial, target_next=target_next):
                with tempfile.TemporaryDirectory() as tmp2:
                    with mock.patch.dict(
                        os.environ, {"AGENTDOCK_CONFIG_DIR": tmp2, "AGENTDOCK_DATA_DIR": tmp2}, clear=False
                    ):
                        sup2, client2, rev_a, hdrs2 = self._make_harness(tmp2, running=True, instance="inst-unk-1")
                        if initial:
                            sup2.cfg = sup2.saved_cfg = dataclasses.replace(sup2.cfg, tools_disable=list(initial))
                            sup2._applied_generation = sup2._generation
                            # Recreate control app with initial tools_disable
                            from starlette.testclient import TestClient
                            client2 = TestClient(create_control_app(sup2), base_url="http://127.0.0.1")
                            b = client2.get("/api/bootstrap").json()
                            rev_a = b["config"]["revision"]
                            hdrs2 = {"X-AgentDock-CSRF": b["csrf_token"], "Origin": "http://127.0.0.1"}

                        live_state = list(initial)

                        def lost_apply(disabled, expected_instance=""):
                            live_state[:] = list(disabled)
                            return {"ok": False, "error": "timed out"}

                        with mock.patch.object(sup2, "reload_tools", side_effect=lost_apply), \
                             mock.patch.object(
                                 sup2, "query_live_disabled_tools", return_value={"ok": False, "error": "timed out"}
                             ), mock.patch.object(sup2, "restart_all") as m_rst2:
                            p_a = client2.post(
                                "/api/config/preview",
                                json={"revision": rev_a, "tools_disable": target_next, "restart_now": True},
                                headers=hdrs2,
                            ).json()
                            self.assertTrue(p_a["hot_reload"])
                            a_a = client2.post(
                                "/api/config/apply", json={"revision": rev_a, "plan": p_a["plan"]}, headers=hdrs2
                            ).json()
                            m_rst2.assert_not_called()
                            self.assertEqual(a_a["action"]["hot_reload_state"], "unknown")
                            self.assertTrue(a_a["action"]["unverified"])
                            self.assertTrue(sup2.tools_state_unverified)
                            self.assertEqual(sup2._applied_generation, 0)
                            self.assertEqual(live_state, target_next)

                        # Now undo: MUST preview hot_reload=True and explicitly push `initial` back to live server
                        rev_b = a_a["config"]["revision"]

                        def undo_ok(disabled, expected_instance=""):
                            live_state[:] = list(disabled)
                            return {"ok": True, "notified": False}

                        with mock.patch.object(sup2, "reload_tools", side_effect=undo_ok) as m_rel_b, \
                             mock.patch.object(sup2, "restart_all") as m_rst_b:
                            p_u = client2.post(
                                "/api/config/preview", json={"revision": rev_b, "undo": True}, headers=hdrs2
                            ).json()
                            self.assertTrue(p_u["hot_reload"], p_u)
                            self.assertFalse(p_u["restart"])
                            a_u = client2.post(
                                "/api/config/apply", json={"revision": rev_b, "plan": p_u["plan"]}, headers=hdrs2
                            ).json()
                            self.assertTrue(a_u["ok"], a_u)
                            self.assertTrue(a_u["action"]["hot_reloaded"])
                            m_rel_b.assert_called_once_with(initial, expected_instance="inst-unk-1")
                            m_rst_b.assert_not_called()
                            self.assertEqual(live_state, initial)
                            self.assertFalse(sup2.tools_state_unverified)
                            self.assertEqual(sup2._applied_generation, sup2._generation)

    def test_hot_reload_unverified_undo_failure_stays_unverified_and_reconciles_mismatch(self):
        """If both initial hot-reload and undo fail without verification, never falsely confirm generation."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-unv-1")
                live_state: list[str] = []

                def lost_disable(disabled, expected_instance=""):
                    live_state[:] = list(disabled)
                    return {"ok": False, "error": "timed out"}

                # Step 1: disable executes on server, reply lost + reconcile unreachable -> unknown/unverified
                with mock.patch.object(sup, "reload_tools", side_effect=lost_disable), \
                     mock.patch.object(
                         sup, "query_live_disabled_tools", return_value={"ok": False, "error": "timed out"}
                     ), mock.patch.object(sup, "restart_all") as m_rst1:
                    p1 = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    a1 = client.post("/api/config/apply", json={"revision": rev, "plan": p1["plan"]}, headers=hdrs).json()
                    m_rst1.assert_not_called()
                    self.assertTrue(sup.tools_state_unverified)
                    self.assertEqual(sup._applied_generation, 0)
                    self.assertEqual(live_state, ["ssh_x5"])

                # Step 2: undo also fails without touching live_state, reconcile also fails -> MUST stay unverified
                rev2 = a1["config"]["revision"]
                with mock.patch.object(sup, "reload_tools", return_value={"ok": False, "error": "timed out"}), \
                     mock.patch.object(
                         sup, "query_live_disabled_tools", return_value={"ok": False, "error": "timed out"}
                     ), mock.patch.object(sup, "restart_all") as m_rst2:
                    pu = client.post("/api/config/preview", json={"revision": rev2, "undo": True}, headers=hdrs).json()
                    self.assertTrue(pu["hot_reload"])
                    au = client.post("/api/config/apply", json={"revision": rev2, "plan": pu["plan"]}, headers=hdrs).json()
                    m_rst2.assert_not_called()
                    self.assertEqual(au["action"]["hot_reload_state"], "unknown")
                    self.assertTrue(au["action"]["unverified"])
                    self.assertTrue(sup.tools_state_unverified)
                    self.assertEqual(sup._applied_generation, 0)
                    self.assertEqual(sup.saved_cfg.tools_disable, [])

                # Step 3: later reconciliation discovers server STILL has ["ssh_x5"] -> syncs cfg & keeps pending!
                with mock.patch.object(
                    sup,
                    "query_live_disabled_tools",
                    return_value={"ok": True, "disabled": ["ssh_x5"], "known_tools": ["ssh_x5"]},
                ):
                    rec = sup.reconcile_live_tools(expected_instance="inst-unv-1")
                    self.assertEqual(rec["status"], "not_applied")
                    self.assertFalse(sup.tools_state_unverified)
                    self.assertEqual(sup.cfg.tools_disable, ["ssh_x5"])
                    self.assertEqual(sup.saved_cfg.tools_disable, [])
                    self.assertNotEqual(sup._generation, sup._saved_generation)
                    self.assertEqual(sup._applied_generation, 0)

    def test_hot_reload_not_applied_and_instance_replacement_during_unverified(self):
        """Verified not_applied keeps clean pending state; instance replacement invalidates unverified undo plan."""
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AGENTDOCK_CONFIG_DIR": tmp, "AGENTDOCK_DATA_DIR": tmp}, clear=False):
                sup, client, rev, hdrs = self._make_harness(tmp, running=True, instance="inst-na-1")

                # 1. Server reachable & confirms request was NOT executed -> hot_reload_state == "not_applied"
                with mock.patch.object(sup, "reload_tools", return_value={"ok": False, "error": "400 bad request"}), \
                     mock.patch.object(
                         sup, "query_live_disabled_tools", return_value={"ok": True, "disabled": [], "known_tools": ["ssh_x5"]}
                     ), mock.patch.object(sup, "restart_all") as m_rst:
                    p1 = client.post(
                        "/api/config/preview",
                        json={"revision": rev, "tools_disable": ["ssh_x5"], "restart_now": True},
                        headers=hdrs,
                    ).json()
                    a1 = client.post("/api/config/apply", json={"revision": rev, "plan": p1["plan"]}, headers=hdrs).json()
                    m_rst.assert_not_called()
                    self.assertEqual(a1["action"]["hot_reload_state"], "not_applied")
                    self.assertFalse(a1["action"]["unverified"])
                    self.assertFalse(sup.tools_state_unverified)
                    self.assertEqual(sup.cfg.tools_disable, [])
                    self.assertEqual(sup.saved_cfg.tools_disable, ["ssh_x5"])

                # 2. Enter unverified state, preview undo, replace server instance -> apply MUST return 409
                sup.mark_tools_state_unverified()
                rev2 = a1["config"]["revision"]
                pu = client.post("/api/config/preview", json={"revision": rev2, "undo": True}, headers=hdrs).json()
                self.assertTrue(pu["hot_reload"])
                sup._instance = "inst-na-2"
                with mock.patch.object(sup, "reload_tools") as m_rel2, mock.patch.object(sup, "restart_all") as m_rst2:
                    res_409 = client.post("/api/config/apply", json={"revision": rev2, "plan": pu["plan"]}, headers=hdrs)
                    self.assertEqual(res_409.status_code, 409)
                    m_rel2.assert_not_called()
                    m_rst2.assert_not_called()
                    # Reconcile with stale expected_instance must refuse and report unknown
                    rec_stale = sup.reconcile_live_tools(expected_instance="inst-na-1")
                    self.assertEqual(rec_stale["status"], "unknown")


class P1NativeTrayAndConfigTests(unittest.TestCase):
    def test_tray_icon_rasterizer_dimensions_and_config_env_vars(self):
        for st in tray_icons.STATE_COLORS:
            self.assertEqual(len(tray_icons.render_status_rgba(st, 32)), 32 * 32 * 4)
            self.assertEqual(len(tray_icons.render_status_argb_be(st, 32)), 32 * 32 * 4)
            self.assertEqual(len(tray_icons.render_status_bgra_premul(st, 32)), 32 * 32 * 4)

        items = tray_linux_sni.build_menu_items("Healthy", tray._RESTART_ACTIONS)
        self.assertEqual(len(items), 10)

        cfg = AgentDockConfig(
            secret="TestSecretValue123456",
            sensitive_read_guard=False,
            sensitive_read_allow=["/tmp/.env"],
            privacy_mask_enabled=True,
            privacy_mask_personal=True,
            privacy_mask_unmask_inbound=False,
            privacy_mask_words=["SecretCodename"],
            privacy_mask_allow=["sk-allow"],
            tools_disable=["ssh_x5"],
        )
        env = agentdock_env_vars(cfg, include_sandbox=True)
        self.assertEqual(env["AGENTDOCK_SENSITIVE_READ_GUARD"], "0")
        self.assertEqual(env["AGENTDOCK_SENSITIVE_READ_ALLOW"], "/tmp/.env")
        self.assertEqual(env["AGENTDOCK_PRIVACY_MASK"], "1")
        self.assertEqual(env["AGENTDOCK_PRIVACY_MASK_PERSONAL"], "1")
        self.assertEqual(env["AGENTDOCK_PRIVACY_MASK_UNMASK"], "0")
        self.assertEqual(json.loads(env["AGENTDOCK_PRIVACY_MASK_WORDS"]), ["SecretCodename"])
        self.assertEqual(json.loads(env["AGENTDOCK_PRIVACY_MASK_ALLOW"]), ["sk-allow"])
        self.assertEqual(env["AGENTDOCK_TOOLS_DISABLE"], "ssh_x5")

    @unittest.skipUnless(platform_compat.IS_WINDOWS, "requires Windows Win32 tray APIs")
    def test_real_win32_tray_probe_roundtrip(self):
        from agentdock_desktop import tray_win32

        ok, detail = tray_win32.probe_win32_tray()
        self.assertTrue(ok, detail)
        self.assertIn("win32", detail)

    @unittest.skipUnless(platform_compat.IS_LINUX and shutil.which("dbus-run-session"), "requires Linux + dbus-run-session")
    def test_real_dbus_sni_tray_probe_roundtrip(self):
        env = dict(os.environ, DISPLAY=":0")
        env.pop("PYTHONPATH", None)
        r = subprocess.run(
            ["dbus-run-session", "--", sys.executable, "-m", "agentdock_desktop", "--probe-tray-backend"],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r.returncode, 0, msg=f"stdout={r.stdout}\nstderr={r.stderr}")
        self.assertIn("TRAY_BACKEND=sni (sni verified over D-Bus", r.stdout)

    def test_all_tray_restart_actions_dispatch_to_real_supervisor_methods(self):
        cfg = AgentDockConfig(onboarding_completed=True, secret="TrayDispatchSecret12345", tunnel_mode="off")
        sup = supervisor.AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        with mock.patch.object(sup, "restart_tunnel", return_value={"ok": True}) as m_tun, \
             mock.patch.object(sup, "restart_server", return_value={"ok": True}) as m_srv, \
             mock.patch.object(sup, "restart_all", return_value={"ok": True}) as m_all:
            for _label, action in tray._RESTART_ACTIONS:
                desktop_app.dispatch_tray_action(sup, action)
            m_tun.assert_called_once_with()
            m_srv.assert_called_once_with()
            m_all.assert_called_once_with()

    @unittest.skipUnless(platform_compat.IS_LINUX and shutil.which("dbus-run-session"), "requires Linux + dbus-run-session")
    def test_linux_sni_runtime_dbus_disconnect_returns_nonzero_without_user_quit(self):
        script = (
            "import threading, time, socket\n"
            "from agentdock_desktop import tray_linux_sni, tray\n"
            "ready = threading.Event()\n"
            "class C:\n"
            "    dashboard_url = 'http://127.0.0.1:18322/'\n"
            "    _stop_flag = threading.Event()\n"
            "    _notify_fn = None\n"
            "    _quit_fn = None\n"
            "    def get_status(self): return {'overall': 'green', 'headline': 'ok'}\n"
            "    def on_copy_endpoint(self, _w): return ''\n"
            "    def notify(self, _t, _m): pass\n"
            "    def on_quit(self): pass\n"
            "    def _action_slot(self, a): return lambda *_: None\n"
            "c = C()\n"
            "orig_open = __import__('jeepney.io.blocking', fromlist=['open_dbus_connection']).open_dbus_connection\n"
            "conns = []\n"
            "def wrapped_open(*a, **kw):\n"
            "    cn = orig_open(*a, **kw); conns.append(cn); return cn\n"
            "import jeepney.io.blocking as jb\n"
            "jb.open_dbus_connection = wrapped_open\n"
            "def kill_bus():\n"
            "    ready.wait(5)\n"
            "    time.sleep(0.15)\n"
            "    conns[0].sock.shutdown(socket.SHUT_RDWR)\n"
            "    conns[0].sock.close()\n"
            "threading.Thread(target=kill_bus, daemon=True).start()\n"
            "rc = tray_linux_sni.run_linux_sni_tray(c, tray._RESTART_ACTIONS, lambda _u: True, on_ready=lambda _n: ready.set())\n"
            "print(f'RC={rc} STOP={c._stop_flag.is_set()}')\n"
        )
        env = dict(os.environ, DISPLAY=":0")
        env.pop("PYTHONPATH", None)
        r = subprocess.run(
            ["dbus-run-session", "--", sys.executable, "-c", script],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        self.assertIn("RC=1 STOP=False", r.stdout)


class LiveMcpP0P1IntegrationTests(unittest.TestCase):
    """Cross-platform end-to-end tests against a real scripts/server.py subprocess."""

    def test_sensitive_guard_bidirectional_masking_and_real_list_changed_push(self):
        from fastmcp import Client
        from fastmcp.client.messages import MessageHandler

        port = supervisor._find_free_port(29722)
        secret = secrets.token_urlsafe(24)
        inst_tok = secrets.token_hex(16)
        with tempfile.TemporaryDirectory(prefix="ad-p0p1-") as tmp_s:
            tmp = pathlib.Path(tmp_s)
            ws = tmp / "ws"
            data = tmp / "data"
            ws.mkdir()
            data.mkdir()
            (ws / ".env").write_text("DB_PASS=TopSecretDotEnvValue\n", encoding="utf-8")
            (ws / ".env.example").write_text("DB_PASS=example\n", encoding="utf-8")
            real_key = "sk-proj-LiveRoundTripSecretKey1234567890"
            pem_key = "-----BEGIN PRIVATE KEY-----\nLINE1\"Q\"\\S\nLINE2ABCDEFGHIJKL\n-----END PRIVATE KEY-----"
            (ws / "notes.txt").write_text(f"token={real_key}\n{pem_key}\n", encoding="utf-8")
            (ws / "edit_target.txt").write_text("SLOT=PLACEHOLDER\n", encoding="utf-8")

            env = {
                **os.environ,
                "HOME": str(tmp),
                "USERPROFILE": str(tmp),
                "PYTHONUSERBASE": site.getuserbase(),
                "AGENTDOCK_SECRET": secret,
                "AGENTDOCK_PORT": str(port),
                "AGENTDOCK_WORKSPACE": str(ws),
                "AGENTDOCK_ROOTS": str(ws),
                "AGENTDOCK_LOG_DIR": str(data / "logs"),
                "AGENTDOCK_BACKUP_DIR": str(data / "backups"),
                "AGENTDOCK_MEMORY_DIR": str(data / "memory"),
                "AGENTDOCK_NO_CONFIRM": "1",
                "AGENTDOCK_STATELESS": "0",
                "AGENTDOCK_SENSITIVE_READ_GUARD": "1",
                "AGENTDOCK_PRIVACY_MASK": "1",
                "AGENTDOCK_PRIVACY_MASK_UNMASK": "1",
                "AGENTDOCK_INSTANCE": inst_tok,
                "PYTHONUNBUFFERED": "1",
            }
            env.pop("PYTHONPATH", None)
            proc = subprocess.Popen(
                [sys.executable, str(ROOT / "scripts" / "server.py")],
                cwd=str(ws),
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                **platform_compat.subprocess_kwargs(detached=True),
            )
            base = f"http://127.0.0.1:{port}"
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                deadline = time.monotonic() + 15.0
                while time.monotonic() < deadline:
                    try:
                        with opener.open(f"{base}/healthz", timeout=1.0) as r:
                            if r.status == 200:
                                break
                    except OSError:
                        time.sleep(0.1)
                else:
                    self.fail("server did not become healthy in time")

                push_events: list[str] = []
                push_signal = asyncio.Event()

                class _PushHandler(MessageHandler):
                    async def on_tool_list_changed(self, _message):
                        push_events.append("tools/list_changed")
                        push_signal.set()

                def _post_reload(disabled: list[str], token: str = inst_tok) -> dict:
                    req = urllib.request.Request(
                        f"{base}/_agentdock/reload_tools",
                        data=json.dumps({"disabled": disabled}).encode(),
                        headers={"Content-Type": "application/json", "X-AgentDock-Instance": token},
                        method="POST",
                    )
                    with opener.open(req, timeout=3.0) as resp:
                        return json.loads(resp.read().decode())

                # Before any client connects, reload_tools must honestly report notified=False (0 sessions)
                cold = _post_reload([])
                self.assertTrue(cold["ok"])
                self.assertFalse(cold["notified"])
                self.assertEqual(cold["notified_sessions"], 0)

                async def exercise():
                    async with Client(
                        f"{base}/{secret}/mcp", message_handler=_PushHandler(), mode="legacy", timeout=15
                    ) as c:
                        # 1. Read-side sensitive path guard
                        r_env = await c.call_tool("read_file", {"path": ".env"}, raise_on_error=False)
                        self.assertIn("ERROR [DENIED]", r_env.content[0].text)
                        r_ex = await c.call_tool("read_file", {"path": ".env.example"})
                        self.assertIn("DB_PASS=example", r_ex.content[0].text)
                        r_search = await c.call_tool("search_files", {"pattern": "env", "root": "."})
                        self.assertIn(".env.example", r_search.content[0].text)
                        self.assertNotIn("\n.env\n", "\n" + r_search.content[0].text + "\n")
                        self.assertIn("敏感路径保护已跳过", r_search.content[0].text)

                        # 2. Bidirectional privacy masking + JSON-safe edit_file + fail-closed stale placeholder
                        r_notes = await c.call_tool("read_file", {"path": "notes.txt"})
                        masked_text = r_notes.content[0].text
                        self.assertNotIn(real_key, masked_text)
                        self.assertNotIn('LINE1"Q"', masked_text)
                        found = privacy_mask.PLACEHOLDER_RE.findall(masked_text)
                        ph_key = next(f"⟦AD_SECRET:{k}:{t}⟧" for k, t in found if k == "OPENAI_KEY")
                        ph_pem = next(f"⟦AD_SECRET:{k}:{t}⟧" for k, t in found if k == "PRIVATE_KEY")

                        await c.call_tool("write_file", {"path": "copied.txt", "content": f"COPIED={ph_key}\n"})
                        self.assertEqual((ws / "copied.txt").read_text(encoding="utf-8"), f"COPIED={real_key}\n")

                        # Structured JSON edit_file with multiline/quoted PEM secret
                        edits_payload = json.dumps([
                            {"path": "edit_target.txt", "old_string": "PLACEHOLDER", "new_string": ph_pem}
                        ])
                        r_edit = await c.call_tool("edit_file", {"edits": edits_payload})
                        self.assertFalse(r_edit.is_error, r_edit.content[0].text)
                        self.assertEqual((ws / "edit_target.txt").read_text(encoding="utf-8"), f"SLOT={pem_key}\n")

                        # Expired / unknown placeholder MUST abort write_file without corrupting file
                        bad_write = await c.call_tool(
                            "write_file",
                            {"path": "corrupt_check.txt", "content": "KEY=⟦AD_SECRET:OPENAI_KEY:00000000⟧"},
                            raise_on_error=False,
                        )
                        self.assertTrue(bad_write.is_error)
                        self.assertIn("已失效或不存在", bad_write.content[0].text)
                        self.assertFalse((ws / "corrupt_check.txt").exists())

                        # 3. Subprocess env audit (cross-platform script file; avoids PowerShell stdin piping quirks)
                        (ws / "env_check.py").write_text(
                            'import os; print(os.environ.get("AGENTDOCK_SECRET", "STRIPPED"), '
                            'os.environ.get("AGENTDOCK_INSTANCE", "STRIPPED"))\n',
                            encoding="utf-8",
                        )
                        py_cmd = f'& "{sys.executable}" env_check.py' if platform_compat.IS_WINDOWS else f'"{sys.executable}" env_check.py'
                        r_cmd = await c.call_tool("run_command", {"command": py_cmd})
                        self.assertIn("STRIPPED STRIPPED", r_cmd.content[0].text)

                        # 4. Hot tool reload rejects bad token with 403 (both POST and GET)
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            await asyncio.to_thread(_post_reload, ["ssh_x5"], "wrong")
                        self.assertEqual(ctx.exception.code, 403)
                        bad_get = urllib.request.Request(
                            f"{base}/_agentdock/reload_tools",
                            headers={"X-AgentDock-Instance": "wrong"},
                            method="GET",
                        )
                        with self.assertRaises(urllib.error.HTTPError) as ctx_g:
                            await asyncio.to_thread(opener.open, bad_get, timeout=3.0)
                        self.assertEqual(ctx_g.exception.code, 403)

                        def _get_tools_state() -> dict:
                            req = urllib.request.Request(
                                f"{base}/_agentdock/reload_tools",
                                headers={"X-AgentDock-Instance": inst_tok},
                                method="GET",
                            )
                            with opener.open(req, timeout=3.0) as resp:
                                return json.loads(resp.read().decode())

                        st0 = await asyncio.to_thread(_get_tools_state)
                        self.assertTrue(st0["ok"])
                        self.assertEqual(st0["disabled"], [])
                        self.assertIn("ssh_x5", st0["known_tools"])

                        # 5. code_diagnostics dry-run & nonexistent path rejection
                        r_dry = await c.call_tool("code_diagnostics", {"path": ".", "session": "smoke_diag"})
                        self.assertIn("[DRYRUN]", r_dry.content[0].text)
                        r_missing = await c.call_tool(
                            "code_diagnostics", {"path": "no_such_subdir_xyz"}, raise_on_error=False
                        )
                        self.assertIn("ERROR [NOT_FOUND]", r_missing.content[0].text)

                        # 6. Multi-client (2 legacy SSE + 1 default auto) hot-reload, disconnect, reconnect
                        push2: list[str] = []
                        sig2 = asyncio.Event()

                        class _PushHandler2(MessageHandler):
                            async def on_tool_list_changed(self, _m):
                                push2.append("tools/list_changed")
                                sig2.set()

                        async with Client(
                            f"{base}/{secret}/mcp", message_handler=_PushHandler2(), mode="legacy", timeout=15
                        ) as c_leg2, Client(f"{base}/{secret}/mcp", timeout=15) as c_auto:
                            await c_leg2.list_tools()
                            await c_auto.list_tools()

                            # Both legacy SSE clients get pushed; default auto client gets updated list on refresh
                            push_signal.clear()
                            sig2.clear()
                            body = await asyncio.to_thread(_post_reload, ["ssh_x5"])
                            self.assertTrue(body["ok"])
                            self.assertEqual(body["sse_subscribers"], 2)
                            self.assertEqual(body["notified_sessions"], 2)
                            self.assertTrue(body["notified"])
                            await asyncio.wait_for(push_signal.wait(), timeout=3.0)
                            await asyncio.wait_for(sig2.wait(), timeout=3.0)
                            self.assertNotIn("ssh_x5", {t.name for t in await c.list_tools()})
                            self.assertNotIn("ssh_x5", {t.name for t in await c_leg2.list_tools()})
                            self.assertNotIn("ssh_x5", {t.name for t in await c_auto.list_tools()})
                            st_dis = await asyncio.to_thread(_get_tools_state)
                            self.assertEqual(st_dis["disabled"], ["ssh_x5"])

                        # After c_leg2 disconnected, only 1 legacy SSE client remains
                        await asyncio.sleep(0.1)
                        push_signal.clear()
                        body2 = await asyncio.to_thread(_post_reload, [])
                        self.assertTrue(body2["ok"])
                        self.assertEqual(body2["sse_subscribers"], 1)
                        self.assertEqual(body2["notified_sessions"], 1)
                        self.assertTrue(body2["notified"])
                        await asyncio.wait_for(push_signal.wait(), timeout=3.0)
                        self.assertIn("ssh_x5", {t.name for t in await c.list_tools()})

                    # After all legacy clients disconnect, ONLY a default `auto` client connects:
                    # server must honestly report sse_subscribers=0, notified=False (no false positive!)
                    # while `auto` client still sees updated tools immediately via list_tools().
                    await asyncio.sleep(0.1)
                    async with Client(f"{base}/{secret}/mcp", timeout=15) as c_auto_only:
                        await c_auto_only.list_tools()
                        body3 = await asyncio.to_thread(_post_reload, ["ssh_x5"])
                        self.assertTrue(body3["ok"])
                        self.assertEqual(body3["sse_subscribers"], 0)
                        self.assertEqual(body3["notified_sessions"], 0)
                        self.assertFalse(body3["notified"])
                        self.assertNotIn("ssh_x5", {t.name for t in await c_auto_only.list_tools()})

                    # Fresh legacy client reconnects -> notifications resume cleanly
                    push_re: list[str] = []
                    sig_re = asyncio.Event()

                    class _PushHandlerRe(MessageHandler):
                        async def on_tool_list_changed(self, _m):
                            push_re.append("tools/list_changed")
                            sig_re.set()

                    async with Client(
                        f"{base}/{secret}/mcp", message_handler=_PushHandlerRe(), mode="legacy", timeout=15
                    ) as c_re:
                        await c_re.list_tools()
                        body4 = await asyncio.to_thread(_post_reload, [])
                        self.assertTrue(body4["ok"])
                        self.assertEqual(body4["sse_subscribers"], 1)
                        self.assertEqual(body4["notified_sessions"], 1)
                        self.assertTrue(body4["notified"])
                        await asyncio.wait_for(sig_re.wait(), timeout=3.0)
                        self.assertEqual(len(push_re), 1)
                        self.assertIn("ssh_x5", {t.name for t in await c_re.list_tools()})

                with mock.patch.dict(os.environ, {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}):
                    asyncio.run(exercise())

                with opener.open(f"{base}/_agentdock/masking_stats", timeout=2.0) as resp:
                    stats = json.loads(resp.read().decode())
                self.assertTrue(stats["ok"])
                self.assertGreaterEqual(stats["total_hits"], 2)
                self.assertGreaterEqual(stats["total_unmasks"], 2)
                self.assertNotIn(real_key, json.dumps(stats))
            finally:
                platform_compat.kill_process_tree(proc.pid, force=True)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass

    def test_real_browser_hot_reload_restart_and_undo_e2e(self):
        require_e2e = os.environ.get("AGENTDOCK_REQUIRE_BROWSER_E2E") == "1"
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            if require_e2e:
                self.fail("playwright is required when AGENTDOCK_REQUIRE_BROWSER_E2E=1")
            self.skipTest("playwright not installed")
        chrome = platform_compat.find_chromium_app_browser()

        import uvicorn
        from fastmcp import Client
        from agentdock_desktop.config import save_config

        with tempfile.TemporaryDirectory(prefix="ad-pw-") as tmp_s:
            tmp = pathlib.Path(tmp_s)
            ws, cfg_d, data_d = tmp / "ws", tmp / "cfg", tmp / "data"
            ws.mkdir()
            cfg_d.mkdir()
            data_d.mkdir()
            ctrl_port = supervisor._find_free_port(29822)
            gw_port = supervisor._find_free_port(ctrl_port + 5)
            secret = secrets.token_urlsafe(24)

            with mock.patch.dict(
                os.environ,
                {
                    "AGENTDOCK_CONFIG_DIR": str(cfg_d),
                    "AGENTDOCK_DATA_DIR": str(data_d),
                    "PYTHONUSERBASE": site.getuserbase(),
                    "NO_PROXY": "127.0.0.1,localhost",
                    "no_proxy": "127.0.0.1,localhost",
                },
                clear=False,
            ):
                cfg = AgentDockConfig(
                    onboarding_completed=True,
                    secret=secret,
                    port=gw_port,
                    ctrl_port=ctrl_port,
                    workspace=str(ws),
                    roots=[str(ws)],
                    stateless_http=False,
                    tunnel_mode="off",
                    runtime_backend="managed",
                    no_confirm=True,
                )
                save_config(cfg)
                sup = supervisor.AgentDockSupervisor(cfg, enable_watchdog_loop=False, desktop_port=ctrl_port)
                start_res = sup.start_all()
                self.assertTrue(start_res["ok"], start_res)
                app = create_control_app(sup)
                srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=ctrl_port, log_level="error"))
                t = threading.Thread(target=srv.run, daemon=True)
                t.start()
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                try:
                    for _ in range(60):
                        try:
                            with opener.open(f"http://127.0.0.1:{ctrl_port}/api/health", timeout=1.0) as r:
                                if r.status == 200:
                                    break
                        except OSError:
                            time.sleep(0.1)

                    async def run_browser():
                        async def mcp_tools() -> set[str]:
                            async with Client(f"http://127.0.0.1:{gw_port}/{secret}/mcp", timeout=12) as c:
                                return {x.name for x in await c.list_tools()}

                        self.assertIn("ssh_x5", await mcp_tools())
                        async with async_playwright() as p:
                            launch_kw = {"headless": True}
                            if chrome:
                                launch_kw["executable_path"] = chrome
                            try:
                                browser = await p.chromium.launch(**launch_kw)
                            except Exception as exc:
                                if require_e2e:
                                    raise
                                self.skipTest(f"no runnable Chromium browser: {exc}")
                            try:
                                page = await browser.new_page(viewport={"width": 1280, "height": 900})
                                await page.goto(f"http://127.0.0.1:{ctrl_port}/", wait_until="networkidle")
                                await page.locator('[data-nav="settings"]').first.click()
                                await page.locator('[data-cat="security"]').click()
                                await page.wait_for_selector('[data-tool-toggle="ssh_x5"]')
                                self.assertEqual(await page.locator('[data-chip-in="sensitive_read_allow"]').count(), 1)
                                self.assertEqual(await page.locator("#maskStatsBox").count(), 1)

                                # Disable ssh_x5 and verify preview shows hot-reload (no restart)
                                await page.locator('[data-tool-toggle="ssh_x5"]').click()
                                await page.locator('#saveBar [data-sb="restart"]').click()
                                dlg = page.locator('.modal, [role="dialog"]').first
                                await dlg.wait_for(state="visible")
                                dlg_text = await dlg.inner_text()
                                self.assertIn("热切换（无需重启）", dlg_text)
                                self.assertIn("确认热切换", dlg_text)
                                pid_before = sup._server_proc.pid
                                await dlg.get_by_role("button", name="确认热切换").click()
                                await page.wait_for_timeout(800)

                                # Verify hot-reload disabled ssh_x5 without changing server PID
                                self.assertEqual(sup._server_proc.pid, pid_before)
                                self.assertNotIn("ssh_x5", await mcp_tools())

                                # Restart ONLY the server and verify ssh_x5 STAYS disabled!
                                r_srv = await asyncio.to_thread(sup.restart_server)
                                self.assertTrue(r_srv["ok"], r_srv)
                                self.assertNotEqual(sup._server_proc.pid, pid_before)
                                self.assertNotIn("ssh_x5", await mcp_tools())

                                # Undo via browser UI and verify ssh_x5 is restored
                                await page.locator("#undoSettings").wait_for(state="visible")
                                await page.locator("#undoSettings").click()
                                dlg2 = page.locator('.modal, [role="dialog"]').first
                                await dlg2.wait_for(state="visible")
                                await dlg2.get_by_role("button", name="确认撤销").click()
                                await page.wait_for_timeout(800)
                                self.assertIn("ssh_x5", await mcp_tools())

                                # Hot-reload failure path: MUST NOT restart server; MUST show pending failure dialog
                                pid_fail_before = sup._server_proc.pid
                                with mock.patch.object(
                                    sup, "reload_tools", return_value={"ok": False, "error": "simulated timeout"}
                                ):
                                    await page.locator('[data-tool-toggle="ssh_x5"]').click()
                                    await page.locator('#saveBar [data-sb="restart"]').click()
                                    dlg3 = page.locator('.modal, [role="dialog"]').first
                                    await dlg3.wait_for(state="visible")
                                    await dlg3.get_by_role("button", name="确认热切换").click()
                                    fail_dlg = page.locator('.modal, [role="dialog"]').first
                                    await fail_dlg.wait_for(state="visible")
                                    fail_text = await fail_dlg.inner_text()
                                    self.assertIn("工具开关热切换失败", fail_text)
                                    self.assertIn("simulated timeout", fail_text)
                                    self.assertIn("预演完整重启", fail_text)
                                    await fail_dlg.get_by_role("button", name="保持待生效").click()
                                    await page.wait_for_timeout(500)
                                self.assertEqual(sup._server_proc.pid, pid_fail_before)
                                self.assertIn("待应用", await page.locator("#configPhase").inner_text())
                            finally:
                                await browser.close()

                    asyncio.run(run_browser())
                finally:
                    srv.should_exit = True
                    sup.close()
                    t.join(timeout=3.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
