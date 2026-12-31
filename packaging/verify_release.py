"""Exercise the installed desktop, managed MCP child and bundled shims in a fresh profile."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

from fastmcp import Client


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def check_shims(scripts, interpreter, ws, env):
    wrappers = list((scripts / "shim_bin").iterdir())
    check(len(wrappers) == 3 and all(p.is_file() and os.access(p, os.X_OK) for p in wrappers),
          "missing executable trash wrappers")
    # Exercise the interpreter dispatch with no targets, even in release CI.
    result = subprocess.run([str(interpreter), str(scripts / "trash_shim.py")],
                            cwd=ws, env=env, capture_output=True, timeout=20)
    check(result.returncode == 2 and b"trash_shim:" in result.stderr, "trash shim dispatch failed")
    # Verify each shipped entry point dispatches the intended command, without moving anything.
    log = ws / "shim.jsonl"
    dry = dict(env, AGENTDOCK_SHIM_PY=str(interpreter), AGENTDOCK_SHIM_WORKSPACE=str(ws),
               AGENTDOCK_SHIM_ROOTS=str(ws), AGENTDOCK_SHIM_DRYRUN="1", AGENTDOCK_TRASH_LOG=str(log))
    for name in ("rm", "rmdir", "unlink"):
        sample = ws / ("sample-" + name)
        sample.mkdir() if name == "rmdir" else sample.touch()
        subprocess.run([str(scripts / "shim_bin" / name), str(sample)], cwd=ws, env=dry, check=True, timeout=20)
        event = json.loads(log.read_text(encoding="utf-8").splitlines()[-1])
        check(event["dry"] and event["head"] == name and event["moved"] == [str(sample)] and sample.exists(),
              f"incorrect {name} dispatch")
    print("PASS bundled shim dispatch and dry runs of rm, rmdir and unlink")


async def roundtrip(endpoint, review, item):
    async with Client(endpoint, timeout=25) as client:
        result = await client.call_tool("write_file", {"path": str(item), "content": "after"})
        bid = re.search(r"[0-9]{8}-[0-9]{6}-[a-f0-9]{6}", result.content[0].text)
        check(bid and item.read_text() == "after", "MCP write or receipt failed")
        other = item.with_name("second.txt")
        other.write_text("after")
        edits = [dict(path=str(p), old_string="after", new_string="edited") for p in (item, other)]
        result = await client.call_tool("edit_file", {"edits": json.dumps(edits)})
        batch = re.search(r"工作回执 ([0-9]{8}-[0-9]{6}-[a-f0-9]{6})", result.content[0].text)
        check(batch and item.read_text() == other.read_text() == "edited", "MCP batch edit failed")
    async with Client(review, timeout=25) as client:
        check({t.name for t in await client.list_tools()} == {"list_shared_files", "read_shared_file"},
              "unexpected review tool set")
        result = await client.call_tool("read_shared_file", {"name": "sample.txt"})
        check(result.content[0].text == "snapshot", "wrong review snapshot")
    return bid.group(), batch.group(1)


def verify(args, root):
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        os.environ.pop(key, None)
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTDOCK_", "PYTHONPATH"))}
    config, data, ws = (root / n for n in ("config", "data", "work space"))
    for path in (config, data, ws):
        path.mkdir()
    (data / ".desktop_shortcut_done").touch()
    env.update(HOME=str(root), USERPROFILE=str(root), AGENTDOCK_DATA_DIR=str(data),
               AGENTDOCK_CONFIG_DIR=str(config), XDG_CONFIG_HOME=str(config), XDG_DATA_HOME=str(data),
               XDG_CACHE_HOME=str(root / "cache"), LOCALAPPDATA=str(data), APPDATA=str(config),
               PYTHONUTF8="1", TMPDIR=str(root), TEMP=str(root), TMP=str(root))
    if args.wheel_python:
        interpreter = args.wheel_python.absolute()
        cmd = [str(interpreter), "-m", "agentdock_desktop"]
        if args.target:
            env["PYTHONPATH"] = str(args.target.resolve())
        probe = "from agentdock_desktop.platform_compat import server_script_path;print(server_script_path())"
        server = Path(subprocess.check_output([str(interpreter), "-c", probe], cwd=ws, env=env,
                                               text=True, timeout=20).strip())
        check(server.is_file() and server.parent.name == "_server", "wheel loaded source tree")
        if args.target:
            check(server.is_relative_to(args.target.resolve()), "unexpected wheel location")
        scripts = server.parent
    else:
        interpreter = args.frozen.resolve()
        cmd = [str(args.launcher.resolve() if args.launcher else interpreter)]
        scripts = interpreter.parent / "_internal" / "scripts"
    if sys.platform.startswith("linux"):
        check_shims(scripts, interpreter, ws, env)
    if args.frozen:
        probe_res = subprocess.run(
            cmd + ["--probe-tray-backend"], cwd=ws, env=env, capture_output=True, text=True, timeout=30
        )
        if probe_res.stdout.strip():
            print(probe_res.stdout.strip())
        if probe_res.returncode != 0:
            raise RuntimeError(
                f"native tray backend probe failed (rc={probe_res.returncode}): "
                f"stdout={probe_res.stdout!r} stderr={probe_res.stderr!r}"
            )
        print("PASS native tray backend probe")
    ctrl, gateway = port(), port()
    while gateway == ctrl:
        gateway = port()
    secret = secrets.token_urlsafe(32)
    cfg = dict(port=gateway, ctrl_port=ctrl, secret=secret, tunnel_mode="off", workspace=str(ws),
               roots=[str(ws)], onboarding_completed=False, runtime_backend="managed")
    (config / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
    base = f"http://127.0.0.1:{ctrl}"
    local = f"http://127.0.0.1:{gateway}"
    http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    headers = {"Content-Type": "application/json"}

    def api(route, body=None):
        payload = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base + "/api/" + route, data=payload, headers=headers)
        with http.open(req, timeout=30) as res:
            return json.load(res)

    proc = subprocess.Popen(cmd + ["--no-tray", "--no-open"], cwd=ws, env=env)
    owned = False
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            check(proc.poll() is None, f"control process exited ({proc.returncode})")
            try:
                boot = api("bootstrap")
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise RuntimeError("control startup timed out")
        check(Path(boot["config"]["workspace"]) == ws and boot["config"]["port"] == gateway,
              "wrong control instance")
        owned = True
        headers["X-AgentDock-CSRF"] = boot["csrf_token"]
        with http.open(base, timeout=10) as res:
            check(b"grantPreview" in res.read(), "missing packaged UI")
        check(secret not in json.dumps(boot), "unmasked bootstrap")
        plan = api("config/preview", {"revision": boot["config"]["revision"], "start_now": True})
        saved = api("config/apply", {"revision": boot["config"]["revision"], "plan": plan["plan"]})
        if not saved["action"]["ok"]:
            print(api("logs?source=server&lines=25")["lines"], file=sys.stderr)
            raise RuntimeError("managed child not ready")
        status = api("status?public=0&clash=0")["status"]
        check(status["configuration"]["phase"] == "applied", "unverified running config")
        print("PASS isolated control, UI, preview, apply and managed child")
        issue = api("grants", dict(action="issue", role="read", name="review", minutes=15,
                                   files={"sample.txt": "snapshot"}))
        item = ws / "demo.txt"
        item.write_text("before", encoding="utf-8")
        bid, batch = asyncio.run(roundtrip(f"{local}/{secret}/mcp", issue["endpoints"]["local"], item))
        check(api("receipts", dict(action="detail", id=bid))["receipt"]["can_undo"] is False,
              "earlier receipt should conflict with the later edit")
        restored = api("receipts", dict(action="undo", id=batch, confirm=batch))["receipt"]
        check(restored["status"] == "undone" and restored["restored"] == 2
              and item.read_text(encoding="utf-8") == (ws / "second.txt").read_text(encoding="utf-8") == "after",
              "batch undo failed")
        grant = api("grants", {})["grants"][0]
        check(not api("grants", dict(action="revoke", id=grant["id"]))["grants"], "revoke failed")
        try:
            with http.open(issue["endpoints"]["local"], timeout=10):
                raise RuntimeError("revoked link still active")
        except urllib.error.HTTPError as exc:
            check(exc.code == 404, "revoked link did not return 404")
        print("PASS real MCP write, conflict, two-file undo, restricted read and revoked link 404")
        if args.browser:
            browser_test = Path(__file__).resolve().with_name("browser_smoke.py")
            subprocess.run([str(args.browser.absolute()), str(browser_test), base], cwd=ws, check=True, timeout=120)
    finally:
        try:
            if owned and proc.poll() is None:
                check(api("action/stop", {})["ok"], "shutdown failed")
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--wheel-python", type=Path)
    mode.add_argument("--frozen", type=Path)
    parser.add_argument("--launcher", type=Path, help="AppRun from the extracted AppImage")
    parser.add_argument("--target", type=Path, help="isolated pip --target directory")
    parser.add_argument("--browser", type=Path, help="optional Python with Playwright and Chromium")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="agentdock-release-") as folder:
        verify(args, Path(folder).resolve())
