"""Stage 7: golden-master (characterization) tests for scripts/server.py over real MCP.

The test starts scripts/server.py in a subprocess the same way the desktop supervisor does
(config.build_server_env + [sys.executable, server.py], cwd = workspace, new session) on a
random free port with a random secret. HOME, the XDG dirs, the data/log/backup/memory dirs,
the trash, TMPDIR, the workspace and the write roots all live inside one temp dir, so the
user's real AgentDock instance and data are never touched.

Through fastmcp.Client it records tools/list, the initialize metadata, a few HTTP endpoints
and ~150 deterministic calls covering all 17 tools (success paths plus the main error and
guard paths), normalizes the volatile values listed in Normalizer.RULES and compares the
result with tests/golden/mcp/*.json.

Regenerate the goldens from the *baseline* code, not from the working tree:
    git -C <repo> archive <baseline-commit> scripts agentdock_desktop | tar -x -C /tmp/agentdock-baseline
    AGENTDOCK_GOLDEN_SERVER=/tmp/agentdock-baseline/scripts/server.py UPDATE_GOLDEN=1 \
        python3 -m unittest tests.test_stage7_mcp_golden
Debugging: KEEP_GOLDEN_TMP=1 keeps the temp dir (server output is in <tmp>/server.log).

Environment-dependent output that is deliberately NOT compared byte for byte:
  * get_system_info lines describing the host (distro, CPU, memory, disk, tool versions,
    user, network interfaces, log sizes, today's call counts) are reduced to their label.
  * grep_files: ripgrep is optional (GitHub runners do not ship it). The Python fallback
    appends a fixed note; that note is stripped and its presence is asserted separately.
    Multi-file line-mode searches are avoided because file order is not stable in either
    backend.
  * tools/list: raw JSON Schemas, server version and protocol version come from fastmcp, so
    they are compared only when the installed fastmcp version equals the recorded one. The
    parameter view (names, types, defaults, required) is always compared.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import pathlib
import re
import secrets
import shutil
import signal
import site
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    import fastmcp
    from fastmcp import Client
except ImportError:  # pragma: no cover - dependency missing
    fastmcp = None
    Client = None

GOLDEN_DIR = ROOT / "tests" / "golden" / "mcp"
SERVER = pathlib.Path(os.environ.get("AGENTDOCK_GOLDEN_SERVER") or (ROOT / "scripts" / "server.py")).resolve()
UPDATE = os.environ.get("UPDATE_GOLDEN", "") == "1"
KEEP_TMP = os.environ.get("KEEP_GOLDEN_TMP", "") == "1"

TOOLS = (
    "run_command", "run_background", "process", "ssh_x5", "read_file", "write_file", "edit_file",
    "apply_patch", "list_dir", "search_files", "grep_files", "recycle_delete", "git_restore",
    "code_diagnostics", "get_system_info", "memory", "view_image", "computer_use",
)

# 2×3 RGB PNG and 1×1 GIF, embedded as constants so the bytes never depend on the zlib build.
PNG_B64 = ("iVBORw0KGgoAAAANSUhEUgAAAAIAAAADCAIAAAA2iEnWAAAAEElEQVR42mP4z8AARAwoFABE0AX7TM5xDwAAAABJRU5ErkJggg==")
GIF_B64 = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"

# The Python fallback of grep_files appends this note; ripgrep does not (see module docstring).
GREP_PY_NOTE = "（rg 不可用，已回退 Python 实现）"

# get_system_info lines that describe the host machine: only the label is recorded.
SYSINFO_HOST_LINES = (
    "系统:", "CPU:", "内存:", "磁盘:", "工具:", "docker ", "用户:", "防自断连接 NETGUARD:", "占用:", "今日调用:",
)

# Inherited variables that would leak the developer's desktop session into the server.
STRIP_ENV = {"DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "SSH_AUTH_SOCK",
             "BASH_ENV", "ENV", "LANG", "LANGUAGE", "http_proxy", "https_proxy", "all_proxy",
             "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}

FAKE_CUA = r"""#!/bin/sh
# Fake cua-driver used by the golden test: fixed replies, never touches a GUI.
cmd="$1"; shift
case "$cmd" in
  list-tools) printf 'click\ntype_text\nget_window_state\n' ;;
  describe) printf 'tool: %s\nparams: {"x": "int", "y": "int"}\n' "$1" ;;
  doctor) echo "doctor: all checks passed"; echo "doctor: one warning on stderr" >&2 ;;
  status) echo "fake cua-driver: running ($1 $2)" ;;
  call)
    if [ "$1" = "--socket" ]; then shift 2; fi
    tool="$1"; payload="$2"
    case "$tool" in
      fail_me) echo "boom: $tool exploded" >&2; exit 3 ;;
      daemon_down) echo "connect: connection refused" >&2; exit 1 ;;
      check_permissions) echo '{"accessibility": true, "screen_recording": false}' ;;
      get_window_state) printf '{"tool": "%s", "screenshot_png_b64": "%s"}\n' "$tool" "@PNG@" ;;
      *) printf '{"tool": "%s", "payload": %s}\n' "$tool" "$payload" ;;
    esac ;;
  *) echo "unknown subcommand: $cmd" >&2; exit 64 ;;
esac
"""


class Normalizer:
    """Replace volatile values with placeholders. Keep this list short and explicit:
    anything not listed here must be identical between runs."""

    RULES = [
        (re.compile(r"inb-\d{8}-\d{6}-[0-9a-f]{4}\b"), "inb-<ID>"),                  # memory inbox id (clock + uuid)
        (re.compile(r"(?<![\w-])\d{6}-\d{6}(?:-\d+)?-[0-9a-f]{8}-"), "<SNAP>-"),     # snapshot file: clock + sha1(path)
        (re.compile(r"\b\d{8}-\d{6}(?:-[0-9a-f]{6})?\b"), "<STAMP>"),                # log/backup stamps, batch ids
        (re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})?"), "<TS>"),
        (re.compile(r"\b\d{4}-\d{2}-\d{2}\b"), "<DATE>"),                            # backup day dir
        (re.compile(r"(· |总耗时 )\d+\.\d+s"), r"\1<DUR>s"),                          # command durations
        (re.compile(r"(已跑 |运行约 )-?\d+s"), r"\1<N>s"),                             # background task age
        (re.compile(r"(PID |进程组 |pid=)\d+"), r"\1<PID>"),
        (re.compile(r"/(dl|img)/[A-Za-z0-9_-]{16,}"), r"/\1/<TOKEN>"),               # download tokens
    ]

    def __init__(self, tmp: str, port: int, secret: str):
        self.tmp, self.port, self.secret = tmp, port, secret

    def text(self, s: str) -> str:
        s = s.replace(self.tmp, "<TMP>").replace(f"127.0.0.1:{self.port}", "127.0.0.1:<PORT>")
        s = s.replace(self.secret, "<SECRET>")
        for rx, rep in self.RULES:
            s = rx.sub(rep, s)
        return s

    def args(self, args: dict) -> dict:
        out = {}
        for k, v in args.items():
            if k == "pid":
                out[k] = "<PID>"
            elif isinstance(v, str):
                out[k] = self.text(v)
            else:
                out[k] = v
        return out


def _free_port() -> int:
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        if port not in (8322, 18322):  # never collide with a live AgentDock instance
            return port
    raise RuntimeError("no free port")


def _http(url: str, headers: dict | None = None) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with opener.open(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _write(p: pathlib.Path, text: str) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _git_env(home: pathlib.Path) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(HOME=str(home), GIT_CONFIG_NOSYSTEM="1", LC_ALL="C.UTF-8",
               GIT_AUTHOR_NAME="Golden", GIT_AUTHOR_EMAIL="golden@example.invalid",
               GIT_COMMITTER_NAME="Golden", GIT_COMMITTER_EMAIL="golden@example.invalid",
               GIT_AUTHOR_DATE="2026-01-01T00:00:00+00:00", GIT_COMMITTER_DATE="2026-01-01T00:00:00+00:00")
    return env


def _git_repo(path: pathlib.Path, files: dict, home: pathlib.Path) -> None:
    for name, text in files.items():
        _write(path / name, text)
    env = _git_env(home)
    for args in (["-c", "init.defaultBranch=main", "init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "init"]):
        subprocess.run(["git", *args], cwd=path, env=env, check=True, capture_output=True)


def _make_docx(path: pathlib.Path) -> None:
    w = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    doc = (
        f'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="{w}"><w:body>'
        '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Golden Title</w:t></w:r></w:p>'
        '<w:p><w:r><w:t>Body paragraph.</w:t></w:r></w:p>'
        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>k</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>v</w:t></w:r></w:p></w:tc></w:tr>'
        '<w:tr><w:tc><w:p><w:r><w:t>a|b</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>1</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
        '</w:body></w:document>'
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(zipfile.ZipInfo("word/document.xml", date_time=(2026, 1, 1, 0, 0, 0)), doc)


def build_fixtures(tmp: pathlib.Path) -> None:
    home, ws = tmp / "home", tmp / "ws"
    for d in (home / ".local/share", home / ".config", home / ".cache", home / ".local/state",
              tmp / "data", tmp / "config", tmp / "tmpdir", tmp / "run", ws):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp / "run", 0o700)
    _write(ws / "fixtures/hello.txt", "hello world\nsecond line\nthird line\n")
    _write(ws / "fixtures/lines50.txt", "".join(f"line {i}\n" for i in range(1, 51)))
    big = []
    for i in range(1, 451):
        if i % 100 == 1:
            big.append(f"class Section{i // 100}:")
        elif i % 25 == 0:
            big.append(f"    def method_{i}(self):")
        else:
            big.append(f"        value_{i} = {i}")
    _write(ws / "fixtures/big.py", "\n".join(big) + "\n")
    _write(ws / "fixtures/rm_me.txt", "trash me\n")
    _make_docx(ws / "fixtures/doc.docx")
    _write(tmp / "outside/note.txt", "outside the roots\n")
    _write(ws / "listing/sub/inner.txt", "inner\n")
    _write(ws / "listing/b.txt", "bee\n")
    _write(ws / "listing/c.md", "# c\n")
    _write(ws / "grep/one.txt", "first line\nfind the needle here\nmiddle\nanother needle line\ncommon word\n")
    _write(ws / "grep/two.md", "# two\ncommon word\ncommon again\n")
    _write(ws / "edit/e1.txt", "alpha\nbeta\ngamma\nbeta\n")
    _write(ws / "edit/e2.txt", "one\ntwo\nthree\n")
    _write(ws / "edit/e3.txt", "red\ngreen\n")
    _write(ws / "write/existing.txt", "old content\n")
    _write(ws / "write/log.txt", "start\n")
    _write(ws / "patch/p.txt", "a\nb\nc\n")
    _write(ws / "rd/rd_one.txt", "one\n")
    _write(ws / "rd/rd_two.txt", "two\n")
    _write(ws / "rb/rb_target.txt", "version 1\n")
    (ws / "img").mkdir(parents=True, exist_ok=True)
    (ws / "img/tiny.png").write_bytes(base64.b64decode(PNG_B64))
    (ws / "img/tiny.gif").write_bytes(base64.b64decode(GIF_B64))
    _write(ws / "img/fake.png", "not really a png\n")
    _git_repo(ws / "patchrepo", {"g.txt": "x\ny\nz\n"}, home)
    _git_repo(ws / "repo", {"r1.txt": "orig1\n", "r2.txt": "orig2\n"}, home)
    _write(ws / "repo/r1.txt", "changed1\n")
    _write(ws / "repo/r2.txt", "changed2\n")


def server_env(tmp: pathlib.Path, port: int, secret: str) -> dict:
    """Same env the desktop app passes (config.build_server_env), rooted in the temp dir."""
    from agentdock_desktop.config import AgentDockConfig, build_server_env

    home, ws = tmp / "home", tmp / "ws"
    base = {k: v for k, v in os.environ.items()
            if not k.startswith(("AGENTDOCK_", "LC_", "GIT_")) and k not in STRIP_ENV}
    base.update({
        "HOME": str(home),
        "XDG_DATA_HOME": str(home / ".local/share"),
        "XDG_CONFIG_HOME": str(home / ".config"),
        "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_STATE_HOME": str(home / ".local/state"),
        "XDG_RUNTIME_DIR": str(tmp / "run"),
        "AGENTDOCK_DATA_DIR": str(tmp / "data"),     # build_server_env derives logs/backups/memory from it
        "AGENTDOCK_CONFIG_DIR": str(tmp / "config"),
        "TMPDIR": str(tmp / "tmpdir"),
        "LC_ALL": "C.UTF-8",                         # bash messages must not follow the developer's locale
        "NO_PROXY": "127.0.0.1,localhost",
        "no_proxy": "127.0.0.1,localhost",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CEILING_DIRECTORIES": str(tmp),  # TMPDIR may be inside a checkout
        "PYTHONUSERBASE": site.getuserbase(),        # HOME moved: keep user-site packages importable
    })
    cfg = AgentDockConfig(onboarding_completed=True, secret=secret, port=port,
                          workspace=str(ws), roots=[str(ws)])
    with mock.patch.dict(os.environ, base, clear=True):
        env = build_server_env(cfg)
    env.update({
        # ~120 throttled calls in a burst; the default bucket (30, +5/s) would make results timing-dependent.
        "AGENTDOCK_RATE_BURST": "1000",
        "AGENTDOCK_NO_CONFIRM": "1",  # 全部允许：golden 里所有工具都应声明为只读。
        # TEST-NET-1 address: exercises the credential/guard paths; every case fails before connecting.
        "AGENTDOCK_SSH_HOST": "192.0.2.1",
        # Fake driver inside the temp dir; an explicit socket keeps the failure path away from
        # `systemctl --user start cua-driver.service`.
        "AGENTDOCK_CUA_BIN": str(tmp / "fakebin" / "cua-driver"),
        "AGENTDOCK_CUA_SOCKET": str(tmp / "run" / "cua.sock"),
    })
    return env


class Recorder:
    def __init__(self, client, norm: Normalizer):
        self.client, self.norm = client, norm
        self.cases: dict[str, list] = {t: [] for t in TOOLS}
        self.grep_py_notes = 0

    def _content(self, tool: str, res) -> dict:
        blocks = []
        for b in res.content:
            kind = getattr(b, "type", "")
            if kind == "text":
                text = b.text
                if tool == "grep_files":
                    self.grep_py_notes += text.count(GREP_PY_NOTE)
                    text = text.replace(GREP_PY_NOTE, "")
                if tool == "get_system_info":
                    lines = []
                    for ln in text.split("\n"):
                        label = next((p for p in SYSINFO_HOST_LINES if ln.strip().startswith(p)), None)
                        lines.append(f"{label} <HOST>" if label else self.norm.text(ln))
                    blocks.append({"type": "text", "lines": lines})
                    continue
                blocks.append({"type": "text", "lines": self.norm.text(text).split("\n")})
            elif kind == "image":
                raw = base64.b64decode(b.data)
                blocks.append({"type": "image", "mimeType": _field(b, "mime_type", "mimeType"), "bytes": len(raw),
                               "sha256": hashlib.sha256(raw).hexdigest()})
            else:
                blocks.append({"type": kind, "repr": self.norm.text(repr(b))})
        return {"is_error": bool(res.is_error), "content": blocks}

    async def call(self, tool: str, case: str, **args) -> str:
        assert all(c["case"] != case for c in self.cases[tool]), f"duplicate case {tool}/{case}"
        res = await self.client.call_tool(tool, args, raise_on_error=False)
        self.cases[tool].append({"case": case, "args": self.norm.args(args), **self._content(tool, res)})
        return "\n".join(getattr(b, "text", "") for b in res.content if getattr(b, "type", "") == "text")


def _pid(text: str) -> int:
    m = re.search(r"PID (\d+)", text)
    if not m:
        raise AssertionError(f"no PID in output: {text!r}")
    return int(m.group(1))


def _field(obj, new: str, old: str):
    """MCP SDK v2 renamed camelCase fields (input_schema, mime_type); v1 only has the old name."""
    val = getattr(obj, new, None)
    return val if val is not None else getattr(obj, old, None)


def _canonical_params(schema: dict) -> dict:
    props = {}
    for name, prop in (schema.get("properties") or {}).items():
        typ = prop.get("type") or sorted(x.get("type", "?") for x in prop.get("anyOf", []))
        props[name] = {"type": typ, "default": prop.get("default", "<required>")}
    return {"properties": props, "required": sorted(schema.get("required") or [])}


async def run_scenario(url: str, tmp: pathlib.Path, norm: Normalizer, port: int, secret: str) -> dict:
    ws, out = tmp / "ws", str(tmp / "outside")
    result: dict = {}
    async with Client(url) as c:
        # ── discovery / initialize ────────────────────────────────────────────
        tools = await c.list_tools()
        init = getattr(c, "initialize_result", None)
        info = getattr(c, "server_info", None) or getattr(init, "serverInfo", None)
        instructions = getattr(c, "instructions", None) or getattr(init, "instructions", None)
        protocol = getattr(c, "protocol_version", None) or getattr(init, "protocolVersion", None)
        stable_tools, raw_schemas = [], {}
        for t in sorted(tools, key=lambda x: x.name):
            ann = t.annotations.model_dump(by_alias=True, exclude_none=True) if t.annotations else None
            schema = _field(t, "input_schema", "inputSchema") or {}
            stable_tools.append({
                "name": t.name,
                "description": norm.text(t.description or "").split("\n"),
                "annotations": ann,
                "params": _canonical_params(schema),
            })
            raw_schemas[t.name] = schema
        result["tools_list"] = {
            "server": {"name": getattr(info, "name", None),
                       "instructions": norm.text(instructions or "").split("\n")},
            "tools": stable_tools,
            "fastmcp_dependent": {
                "fastmcp_version": fastmcp.__version__,
                "server_version": getattr(info, "version", None),
                "protocol_version": str(protocol),
                "input_schemas": raw_schemas,
            },
        }
        pw_param = next(k for k in raw_schemas["ssh_x5"]["properties"] if k not in ("command", "timeout", "session"))

        r = Recorder(c, norm)
        S = r.call

        # ── get_system_info (fresh state) ────────────────────────────────────
        await S("get_system_info", "fresh_state")

        # ── process (empty registry) ─────────────────────────────────────────
        await S("process", "list_empty", action="list")
        await S("process", "tail_unknown_pid", action="tail", pid=999999)
        await S("process", "kill_unknown_pid", action="kill", pid=999999)
        await S("process", "unknown_action", action="pause")

        # ── read_file ────────────────────────────────────────────────────────
        await S("read_file", "small_file", path="fixtures/hello.txt")
        await S("read_file", "offset_limit", path="fixtures/lines50.txt", offset=10, limit=5)
        await S("read_file", "large_file_outline", path="fixtures/big.py", max_chars=3000)
        await S("read_file", "large_file_offset", path="fixtures/big.py", offset=200, limit=3)
        await S("read_file", "char_budget", path="fixtures/lines50.txt", max_chars=200)
        await S("read_file", "multi_paths_one_missing", paths="fixtures/hello.txt|fixtures/missing.txt")
        await S("read_file", "docx_extract", path="fixtures/doc.docx")
        await S("read_file", "outside_roots_read_allowed", path=f"{out}/note.txt")
        await S("read_file", "missing_with_suggestion", path="fixtures/helo.txt")
        await S("read_file", "empty_path", path="")
        dl_text = await S("read_file", "download_link", path="fixtures/hello.txt", download_link=True)

        # ── list_dir / search_files / grep_files ─────────────────────────────
        await S("list_dir", "depth_1", path="listing")
        await S("list_dir", "depth_2", path="listing", depth=2)
        await S("list_dir", "multi_paths", paths="listing|listing/sub")
        await S("list_dir", "not_a_dir", path="listing/b.txt")
        await S("list_dir", "missing_dir", path="listing/nope")

        await S("search_files", "regex", pattern=r"\.txt$", root="listing")
        await S("search_files", "substring", pattern="inner", root="listing")
        await S("search_files", "no_match", pattern="zzz_nomatch", root="listing")
        await S("search_files", "max_results_stop", pattern=".", root="listing", max_results=1)
        await S("search_files", "missing_root", pattern="x", root="listing/nope")

        await S("grep_files", "single_file_matches", pattern="needle", root="grep")
        await S("grep_files", "file_root_context", pattern="needle", root="grep/one.txt", context=1)
        await S("grep_files", "glob_filter", pattern="common", root="grep", glob="*.md")
        await S("grep_files", "files_only", pattern="common", root="grep", files_only=True)
        await S("grep_files", "multi_patterns", patterns="needle|zzz_nomatch", root="grep")
        await S("grep_files", "multi_patterns_paths", patterns="needle|common", paths="grep/one.txt|grep/two.md")
        await S("grep_files", "no_match", pattern="zzz_nomatch", root="grep")
        await S("grep_files", "missing_root", pattern="needle", root="grep/nope")
        await S("grep_files", "empty_pattern", pattern="")

        # ── write_file / edit_file / apply_patch ─────────────────────────────
        await S("write_file", "create", path="write/new.txt", content="fresh\n")
        await S("write_file", "create_nested_dirs", path="write/deep/er/file.txt", content="deep\n")
        await S("write_file", "overwrite_with_snapshot", path="write/existing.txt", content="new content\n")
        await S("write_file", "append", path="write/log.txt", content="more\n", mode="append")
        await S("write_file", "bad_mode", path="write/x.txt", content="x", mode="prepend")
        await S("write_file", "outside_roots_denied", path=f"{out}/evil.txt", content="x")
        await S("write_file", "traversal_denied", path="../outside/evil2.txt", content="x")

        await S("edit_file", "replace_once", path="edit/e2.txt", old_string="two", new_string="TWO")
        await S("edit_file", "no_match_hint", path="edit/e2.txt", old_string="tree", new_string="x")
        await S("edit_file", "multiple_matches", path="edit/e1.txt", old_string="beta", new_string="B")
        await S("edit_file", "replace_all", path="edit/e1.txt", old_string="beta", new_string="B", replace_all=True)
        await S("edit_file", "batch_two_files", edits=json.dumps([
            {"path": "edit/e2.txt", "old_string": "one", "new_string": "ONE"},
            {"path": "edit/e3.txt", "old_string": "red", "new_string": "RED"}]))
        await S("edit_file", "batch_atomic_failure", edits=json.dumps([
            {"path": "edit/e3.txt", "old_string": "green", "new_string": "GREEN"},
            {"path": "edit/e3.txt", "old_string": "missing", "new_string": "x"}]))
        await S("edit_file", "batch_bad_json", edits="[not json")
        await S("edit_file", "outside_roots_denied", path=f"{out}/note.txt", old_string="outside", new_string="x")
        await S("edit_file", "missing_old_string", path="edit/e2.txt")
        await S("read_file", "after_edits", paths="edit/e1.txt|edit/e2.txt|edit/e3.txt")

        p_ok = "--- a/p.txt\n+++ b/p.txt\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n"
        p_git = "--- a/g.txt\n+++ b/g.txt\n@@ -1,3 +1,3 @@\n x\n-y\n+Y\n z\n"
        await S("apply_patch", "dry_run", patch=p_ok, root="patch", dry_run=True)
        await S("apply_patch", "patch_tool", patch=p_ok, root="patch")
        await S("apply_patch", "new_file", patch="--- /dev/null\n+++ b/created.txt\n@@ -0,0 +1 @@\n+created\n", root="patch")
        await S("apply_patch", "path_escape_denied",
                patch="--- a/../escape.txt\n+++ b/../escape.txt\n@@ -0,0 +1 @@\n+x\n", root="patch")
        await S("apply_patch", "absolute_path_denied",
                patch="--- /etc/hostname\n+++ /etc/hostname\n@@ -1 +1 @@\n-a\n+b\n", root="patch")
        await S("apply_patch", "delete_file_denied", patch="--- a/p.txt\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-a\n-B\n-c\n", root="patch")
        await S("apply_patch", "not_a_diff", patch="hello", root="patch")
        await S("apply_patch", "git_apply", patch=p_git, root="patchrepo")
        await S("apply_patch", "git_apply_mismatch", patch=p_git, root="patchrepo")
        await S("apply_patch", "missing_root", patch=p_ok, root="patch/nope")
        await S("read_file", "after_patches", paths="patch/p.txt|patch/created.txt|patchrepo/g.txt")

        # ── run_command ──────────────────────────────────────────────────────
        await S("run_command", "echo", command="echo hello && printf 'a\\nb\\n'")
        await S("run_command", "cwd_relative", command="pwd", cwd="fixtures")
        await S("run_command", "nonzero_exit", command="echo out; echo err >&2; exit 3")
        await S("run_command", "stdin_python", command="python3 -", stdin="print(6 * 7)")
        await S("run_command", "long_output_clipped", command="seq 1 2000")
        await S("run_command", "long_output_truncated", command="seq 1 20000")
        await S("run_command", "batch_serial", commands='["echo one", "echo two"]')
        await S("run_command", "batch_guard_denies_all", commands='["echo ok", "shred -u fixtures/hello.txt"]', dry_run=True)
        await S("run_command", "dry_run", command="echo should-not-run", dry_run=True)
        await S("run_command", "dry_run_session_prefix", command="echo via-session", session="probe_golden")
        await S("run_command", "guard_shred", command="shred -u fixtures/hello.txt", dry_run=True)
        await S("run_command", "guard_git_reset_hard", command="git reset --hard", cwd="repo", dry_run=True)
        await S("run_command", "guard_absolute_rm", command="/bin/rm fixtures/hello.txt", dry_run=True)
        await S("run_command", "guard_rm_workspace", command="rm -rf .", dry_run=True)
        await S("run_command", "rm_goes_to_trash", command="rm fixtures/rm_me.txt && echo after-rm")
        await S("run_command", "rm_outside_roots", command=f"rm {out}/note.txt; echo rc=$?")
        await S("run_command", "command_not_found_hint", command="nosuchcmd_golden")
        await S("run_command", "timeout", command="sleep 5", timeout=1)
        detached = await S("run_command", "detach_after", command="sleep 2; echo detached-done", detach_after=1)
        await S("run_command", "cwd_not_a_dir", command="pwd", cwd="fixtures/hello.txt")
        await S("run_command", "empty_command", command="")
        await S("run_command", "unknown_env_preset", command="echo x", env="idf")
        await S("run_command", "git_checkout_routed_to_git_restore", command="git checkout -- r2.txt", cwd="repo")

        # ── run_background + process ─────────────────────────────────────────
        bg1 = await S("run_background", "with_log_path", command="echo bg-start; sleep 0.3; echo bg-end", log_path="bg/out.log")
        bg2 = await S("run_background", "default_log_path", command="sleep 30")
        await S("run_background", "guard_denied", command="shred -u fixtures/hello.txt")
        await S("run_background", "log_outside_roots_denied", command="echo hi", log_path=f"{out}/bg.log")
        await S("run_background", "missing_cwd", command="echo hi", cwd="nope_dir")
        await S("process", "wait_finished", action="wait", pid=_pid(bg1), timeout=10)
        await S("process", "wait_detached_command", action="wait", pid=_pid(detached), timeout=10)
        await S("process", "tail_running", action="tail", pid=_pid(bg2), lines=5)
        await S("process", "kill_running", action="kill", pid=_pid(bg2))
        await S("process", "kill_already_exited", action="kill", pid=_pid(bg2))
        await S("process", "list_after", action="list")

        # ── recycle_delete ───────────────────────────────────────────────────
        await S("recycle_delete", "delete_one", path="rd/rd_one.txt")
        await S("recycle_delete", "delete_multi_with_missing", path="rd/rd_two.txt|rd/missing.txt")
        await S("recycle_delete", "outside_roots_denied", path=f"{out}/x.txt")
        await S("recycle_delete", "list", action="list", limit=10)
        await S("recycle_delete", "restore_one", action="restore", path="rd_one.txt")
        await S("recycle_delete", "restore_not_in_trash", action="restore", path="never_deleted.txt")
        _write(ws / "rd/rd_two.txt", "two again\n")
        await S("recycle_delete", "restore_conflict", action="restore", path="rd_two.txt")
        await S("recycle_delete", "snapshots_filtered", action="snapshots", path="existing.txt")
        # g.txt: the failed git_apply_mismatch call above still left a snapshot batch behind
        await S("recycle_delete", "snapshots_after_failed_patch", action="snapshots", path="g.txt")
        await S("write_file", "overwrite_for_rollback", path="rb/rb_target.txt", content="version 2\n", session="golden-rb")
        await S("recycle_delete", "rollback_latest", action="rollback", path="latest", session="golden-rb")
        await S("read_file", "after_rollback", path="rb/rb_target.txt")
        await S("recycle_delete", "rollback_unknown_batch", action="rollback", path="20000101-000000-abcdef")
        await S("recycle_delete", "unknown_action", action="purge")

        # ── git_restore ──────────────────────────────────────────────────────
        await S("git_restore", "restore_file", paths="r1.txt", root="repo")
        await S("git_restore", "nothing_to_restore", paths="r1.txt", root="repo")
        await S("git_restore", "not_a_repo", root="fixtures")
        await S("git_restore", "bad_ref", paths="r1.txt", ref="no-such-ref", root="repo")
        await S("git_restore", "path_escape_denied", paths="../fixtures/hello.txt", root="repo")
        await S("read_file", "after_git_restore", paths="repo/r1.txt|repo/r2.txt")

        # ── ssh_x5 (host configured, no credentials, nothing reaches the network) ──
        await S("ssh_x5", "empty_command", command="")
        await S("ssh_x5", "no_credentials", command="uname -a")
        await S("ssh_x5", "hard_delete_blocked", command="rm -rf /tmp/x", **{pw_param: "golden-dummy"})
        await S("ssh_x5", "timeout_out_of_range", command="uname -a", timeout=999, **{pw_param: "golden-dummy"})

        # ── memory ───────────────────────────────────────────────────────────
        M = {"source_client": "golden-test"}
        await S("memory", "index_empty", action="index", **M)
        await S("memory", "upsert_missing_summary", action="upsert", topic_id="golden_topic", content="first fact", **M)
        await S("memory", "upsert_create", action="upsert", topic_id="golden_topic", content="first fact\nsecond fact",
                summary="Golden topic", tags="golden,test", **M)
        await S("memory", "upsert_replace_without_version", action="upsert", topic_id="golden_topic", content="replaced", **M)
        await S("memory", "upsert_version_conflict", action="upsert", topic_id="golden_topic", content="replaced",
                expected_version=5, **M)
        await S("memory", "upsert_replace", action="upsert", topic_id="golden_topic", content="replaced fact",
                expected_version=1, **M)
        await S("memory", "upsert_append", action="upsert", topic_id="golden_topic", content="appended fact", mode="append", **M)
        await S("memory", "get_with_missing", action="get", ids="golden_topic|missing_topic", **M)
        await S("memory", "search_hit", action="search", query="fact", **M)
        await S("memory", "search_miss", action="search", query="zzz_nomatch", **M)
        await S("memory", "inbox", action="inbox", fact="The golden test runs on Linux", topic_hint="golden_topic", **M)
        await S("memory", "inbox_secret_rejected", action="inbox", fact="api_key=abcd1234efgh5678", **M)
        await S("get_system_info", "with_memory_and_trash")
        await S("memory", "consolidate_list", action="consolidate", **M)
        await S("memory", "consolidate_mark_all", action="consolidate", mark_done="all", **M)
        await S("memory", "index_after", action="index", **M)
        await S("memory", "invalid_topic_id", action="get", ids="Bad Id!", **M)
        await S("memory", "archive", action="archive", topic_id="golden_topic", **M)
        await S("memory", "archive_missing", action="archive", topic_id="golden_topic", **M)
        await S("memory", "unknown_action", action="drop", **M)

        # ── view_image ───────────────────────────────────────────────────────
        img_text = await S("view_image", "png", path="img/tiny.png")
        await S("view_image", "gif", path="img/tiny.gif")
        await S("view_image", "not_an_image", path="img/fake.png")
        await S("view_image", "missing", path="img/none.png")
        await S("view_image", "clipboard_without_display", path="clipboard")

        # ── computer_use (fake cua-driver) ───────────────────────────────────
        await S("computer_use", "driver_missing", action="status")
        await S("computer_use", "empty_action", action="")
        fake = tmp / "fakebin" / "cua-driver"
        fake.parent.mkdir(parents=True, exist_ok=True)
        fake.write_text(FAKE_CUA.replace("@PNG@", PNG_B64), encoding="utf-8")
        fake.chmod(0o755)
        await S("computer_use", "list_tools", action="list_tools")
        await S("computer_use", "describe", action="describe", args='{"tool": "click"}')
        await S("computer_use", "describe_without_name", action="describe", args="")
        await S("computer_use", "status", action="status")
        await S("computer_use", "doctor", action="doctor")
        await S("computer_use", "call_injects_session", action="list_windows", args='{"pid": 42}')
        await S("computer_use", "call_no_session_tool", action="get_screen_size")
        await S("computer_use", "call_with_screenshot", action="get_window_state", args='{"pid": 42}')
        await S("computer_use", "call_failure", action="fail_me")
        await S("computer_use", "daemon_not_running", action="daemon_down")
        await S("computer_use", "bad_args_json", action="click", args="{bad")
        await S("computer_use", "args_not_object", action="click", args="[1, 2]")

        # ── code_diagnostics ─────────────────────────────────────────────────
        empty_diag = ws / "diag_empty"
        empty_diag.mkdir(exist_ok=True)
        await S("code_diagnostics", "empty_dir_auto", path="diag_empty")
        await S("code_diagnostics", "invalid_linter", path="diag_empty", linters="nonexistent_linter")

        await S("get_system_info", "final_state")

        # ── plain HTTP endpoints ─────────────────────────────────────────────
        base = f"http://127.0.0.1:{port}"
        http = {}
        for name, path, hdrs in (("healthz", "/healthz", None), ("public_healthz", "/_agentdock/healthz", {"X-Forwarded-For": "203.0.113.9"})):
            code, body = _http(base + path, hdrs)
            http[name] = {"status": code, "keys": sorted(json.loads(body))}
        code, _ = _http(base + "/healthz", {"X-Forwarded-For": "203.0.113.9"})
        http["healthz_via_proxy_header"] = {"status": code}
        code, body = _http(f"{base}/dl/invalid-token")
        http["download_invalid_token"] = {"status": code, "body": body.decode("utf-8")}
        dl_url = re.search(r"下载: (\S+)", dl_text).group(1)
        code, body = _http(dl_url)
        http["download_valid_token"] = {"status": code, "body": body.decode("utf-8")}
        img_url = re.search(r"临时直链（[^）]*）: (\S+)", img_text).group(1)
        code, body = _http(img_url)
        http["image_link"] = {"status": code, "sha256": hashlib.sha256(body).hexdigest()}
        code, body = _http(base + "/clients")
        http["clients"] = {"status": code, "keys": sorted(json.loads(body))}
        result["tools_list"]["http"] = http
        checks = result["_checks"] = {}
        checks["public"] = json.loads(_http(base + "/_agentdock/healthz")[1])
        checks["private"] = [_http(base + path, {"Forwarded": "for=192.0.2.1"})[0]
                             for path in ("/healthz", "/clients")]
        checks["wrong_route"] = [_http(dl_url.replace("/dl/", "/img/"))[0],
                                 _http(img_url.replace("/img/", "/dl/"))[0]]
        (ws / "fixtures/hello.txt").write_text("new content", encoding="utf-8")
        checks["changed"] = _http(dl_url)[0]
        checks["links_clean"] = secret not in dl_url and secret not in img_url
        checks["credentials"] = (secret, dl_url.rsplit("/", 1)[1], img_url.rsplit("/", 1)[1].split(".")[0])

        # Exercise the real tools after recording goldens, so the extra calls don't change their counts.
        async def invoke(tool, **args):
            response = await c.call_tool(tool, args)
            return "\n".join(b.text for b in response.content if b.type == "text")

        _write(ws / "patch/markers.txt", "-- old\n")
        checks["marker_patch"] = await invoke(
            "apply_patch", root="patch",
            patch="--- a/markers.txt\n+++ b/markers.txt\n@@ -1 +1 @@\n--- old\n+++ new\n")

        # Both lists exceed the head/tail budget. The lookup ID must remain visible.
        edits = []
        for i in range(42):
            rel = f"bulk/{i:02d}-{'批量' * 24}.txt"
            _write(ws / rel, "before")
            edits.append(dict(path=rel, old_string="before", new_string="after"))
        checks["bulk_edit"] = await invoke("edit_file", edits=json.dumps(edits, ensure_ascii=False))

        kept = ws / "rd/kept.txt"
        _write(kept, "keep")
        checks["denied"] = await invoke("recycle_delete", path=f"{kept}|{ws}")
        checks["intact"] = kept.is_file()
        link = ws / "rd/link.txt"
        link.symlink_to(pathlib.Path(out) / "note.txt")
        checks["moved"] = await invoke("recycle_delete", path=str(link))
        checks["link_only"] = not os.path.lexists(link) and (pathlib.Path(out) / "note.txt").is_file()
        # A second entry targeting the workspace must block the first restore as well.
        trash = tmp / "home/.local/share/Trash"
        _write(trash / "info/protected.trashinfo", f"[Trash Info]\nPath={ws}\n")
        _write(trash / "files/protected", "fixture")
        checks["restore_denied"] = await invoke("recycle_delete", action="restore",
                                                path=f"{link.name}|protected")
        checks["still_trashed"] = not os.path.lexists(link)
        checks["restored"] = await invoke("recycle_delete", action="restore", path=link.name)
        checks["roundtrip"] = link.is_symlink() and link.read_text() == "outside the roots\n"

        for label in ("alpha", "beta"):
            rel = f"rb/{label}.txt"
            _write(ws / rel, "original")
            await invoke("write_file", path=rel, content="edited", session=f"private-{label}")
        checks["filtered"] = await invoke("recycle_delete", action="snapshots", path="private-alpha")
        await invoke("recycle_delete", action="rollback", path="latest", session="private-alpha")
        await invoke("recycle_delete", action="rollback", path="latest", session="no-snapshots")
        checks["files"] = [(ws / f"rb/{name}.txt").read_text() for name in ("alpha", "beta")]

        checks["guard"] = await invoke("run_command", command=f"rm {out}/guard-private-marker", dry_run=True)
        checks["telemetry"] = json.loads(_http(base + "/clients")[1])["recent_calls"]

    result.update(r.cases)
    result["_grep_py_notes"] = r.grep_py_notes
    return result


@unittest.skipUnless(sys.platform.startswith("linux"),
                     "goldens are recorded from the Linux/bash server path (Windows uses PowerShell and another trash backend)")
@unittest.skipUnless(Client is not None, "fastmcp is not installed")
class Stage7McpGoldenTests(unittest.TestCase):
    maxDiff = None
    results: dict = {}
    env: dict = {}

    @classmethod
    def setUpClass(cls):
        for exe in ("git", "patch", "bash"):
            if not shutil.which(exe):
                raise unittest.SkipTest(f"`{exe}` is required to replay the golden scenario")
        if not SERVER.is_file():
            raise unittest.SkipTest(f"server script not found: {SERVER}")
        cls.tmp = pathlib.Path(os.path.realpath(tempfile.mkdtemp(prefix="agentdock-golden-")))
        cls.proc = None
        try:
            cls._start_and_record()
        except BaseException:
            cls._shutdown()
            raise

    @classmethod
    def _start_and_record(cls):
        tmp = cls.tmp
        build_fixtures(tmp)
        port, secret = _free_port(), secrets.token_urlsafe(24)
        cls.env = env = server_env(tmp, port, secret)
        cls.log = open(tmp / "server.log", "wb")
        cls.proc = subprocess.Popen(
            [sys.executable, str(SERVER)], cwd=str(tmp / "ws"), env=env,
            stdin=subprocess.DEVNULL, stdout=cls.log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        deadline = time.monotonic() + 40
        while True:
            if cls.proc.poll() is not None:
                raise RuntimeError(f"server exited with {cls.proc.returncode}:\n{cls._log_tail()}")
            try:
                if _http(f"http://127.0.0.1:{port}/healthz")[0] == 200:
                    break
            except OSError:
                pass
            if time.monotonic() > deadline:
                raise RuntimeError(f"server did not become healthy:\n{cls._log_tail()}")
            time.sleep(0.1)
        norm = Normalizer(str(tmp), port, secret)
        url = f"http://127.0.0.1:{port}/{secret}/mcp"
        with mock.patch.dict(os.environ, {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}):
            cls.results = asyncio.run(run_scenario(url, tmp, norm, port, secret))

    @classmethod
    def _log_tail(cls) -> str:
        try:
            return (cls.tmp / "server.log").read_text(encoding="utf-8", errors="replace")[-4000:]
        except OSError:
            return ""

    @classmethod
    def _shutdown(cls):
        proc = getattr(cls, "proc", None)
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                proc.wait(timeout=5)
        log = getattr(cls, "log", None)
        if log is not None:
            log.close()
        if KEEP_TMP:
            print(f"\n[golden] kept temp dir: {cls.tmp}", file=sys.stderr)
        else:
            shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls._shutdown()

    # ── golden plumbing ──────────────────────────────────────────────────
    def _golden(self, name: str, actual):
        path = GOLDEN_DIR / f"{name}.json"
        if UPDATE:
            GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(actual, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return None
        if not path.is_file():
            self.fail(f"missing golden {path}; regenerate with UPDATE_GOLDEN=1 (see module docstring)")
        return json.loads(path.read_text(encoding="utf-8"))

    def _check_tool(self, tool: str):
        actual = {"tool": tool, "cases": self.results[tool]}
        golden = self._golden(tool, actual)
        if golden is None:
            return
        want = {c["case"]: c for c in golden["cases"]}
        got = {c["case"]: c for c in actual["cases"]}
        self.assertEqual(list(want), list(got), f"{tool}: recorded case list changed")
        for case, exp in want.items():
            with self.subTest(tool=tool, case=case):
                self.assertEqual(exp, got[case])

    def test_isolated_review_registries(self):
        from scripts import connector_grants as grants

        db = pathlib.Path(self.env["AGENTDOCK_GRANTS_DB"])
        base = "http://127.0.0.1:" + self.env["AGENTDOCK_PORT"]
        tokens = [grants.issue(db, role, role, 15, {"note.txt": role}) for role in ("read", "comment")]

        async def check(token, role):
            async with Client(f"{base}/{token}/mcp") as client:
                tools = {t.name for t in await client.list_tools()}
                expected = {"read_shared_file", "list_shared_files"}
                if role == "comment":
                    expected.add("submit_feedback")
                    await client.call_tool("submit_feedback", {"message": "已阅"})
                self.assertEqual(tools, expected)
                result = await client.call_tool("read_shared_file", {"name": "note.txt"})
                self.assertEqual(result.content[0].text, role)

        async def run():
            await asyncio.gather(check(tokens[0], "read"), check(tokens[1], "comment"))

        clean_proxy = {k: "" for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")}
        clean_proxy.update({"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"})
        with mock.patch.dict(os.environ, clean_proxy):
            asyncio.run(run())
            rows = {r["role"]: r for r in grants.manage(db)}
            self.assertEqual(rows["comment"]["notes"], ["已阅"])
            self.assertEqual(rows["read"]["calls"], 1)
            grants.manage(db, rows["read"]["id"])
            self.assertEqual(_http(f"{base}/{tokens[0]}/mcp")[0], 404)
            self.assertNotIn(tokens[0], (self.tmp / "server.log").read_text(errors="replace"))
            asyncio.run(check(tokens[1], "comment"))

    def test_permission_confirmation_on_http(self):
        async def exercise(url, direct, legacy):
            requests = []

            async def confirm(message, *args):
                requests.append(message)
                return {"value": len(requests) > 1}

            target = self.tmp / "ws" / f"permission-{direct}-{legacy}.txt"
            args = {"path": str(target), "content": "ok"}
            options = {"mode": "legacy"} if legacy else {}
            async with Client(url, elicitation_handler=confirm, timeout=10, **options) as client:
                mode = "全部允许（读写）" if direct else "标准分级确认"
                self.assertIn(mode, getattr(client, "instructions", None) or client.initialize_result.instructions)
                tools = {t.name: t.annotations for t in await client.list_tools()}
                read_only = {name for name, ann in tools.items()
                             if _field(ann, "read_only_hint", "readOnlyHint")}
                if direct:
                    self.assertEqual(read_only, set(tools))
                    self.assertFalse(any(_field(a, "destructive_hint", "destructiveHint") for a in tools.values()))
                else:
                    self.assertEqual(read_only, {"read_file", "list_dir", "search_files", "grep_files",
                                                 "get_system_info", "view_image"})
                    self.assertTrue(_field(tools["run_command"], "destructive_hint", "destructiveHint"))
                    self.assertTrue(_field(tools["code_diagnostics"], "destructive_hint", "destructiveHint"))
                await client.call_tool("list_dir", {})
                self.assertFalse(requests)
                if not direct:
                    denied = await client.call_tool("write_file", args, raise_on_error=False)
                    self.assertTrue(denied.is_error)
                    self.assertIn("未获确认", denied.content[0].text)
                    self.assertFalse(target.exists())
                await client.call_tool("write_file", args)
                self.assertEqual(target.read_text(), "ok")
                self.assertEqual(len(requests), 0 if direct else 2)

        for direct, legacy in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(direct=direct, legacy=legacy):
                port, secret = _free_port(), secrets.token_urlsafe(24)
                env = dict(server_env(self.tmp, port, secret), AGENTDOCK_STATELESS="0" if legacy else "1",
                           AGENTDOCK_NO_CONFIRM="1" if direct else "0")
                with subprocess.Popen([sys.executable, str(SERVER)], cwd=self.tmp / "ws", env=env,
                                      stdout=self.log, stderr=subprocess.STDOUT) as proc:
                    try:
                        base = f"http://127.0.0.1:{port}"
                        for _ in range(200):
                            try:
                                if _http(base + "/healthz")[0] == 200:
                                    break
                            except OSError:
                                time.sleep(.1)
                            self.assertIsNone(proc.poll(), self._log_tail())
                        else:
                            self.fail("permission test server did not start")
                        self.assertIs(json.loads(_http(base + "/healthz")[1])["no_confirm"], direct)
                        asyncio.run(exercise(f"{base}/{secret}/mcp", direct, legacy))
                    finally:
                        proc.terminate()

    def test_capabilities_and_private_http(self):
        checks = self.results["_checks"]
        self.assertEqual(checks["public"], {"ok": True, "service": "agentdock-mcp"})
        self.assertEqual(checks["private"], [404, 404])
        self.assertEqual(checks["wrong_route"], [404, 404])
        self.assertEqual(checks["changed"], 404)
        self.assertTrue(checks["links_clean"])
        tools = {t["name"]: t["annotations"] for t in self.results["tools_list"]["tools"]}
        self.assertEqual([n for n, a in tools.items() if not a["readOnlyHint"] or a["destructiveHint"]], [])

    def test_trash_batch_and_symlink_roundtrip(self):
        checks = self.results["_checks"]
        self.assertIn("ERROR [DENIED]", checks["denied"])
        self.assertTrue(checks["intact"])
        self.assertIn("OK 已移入回收站", checks["moved"])
        self.assertTrue(checks["link_only"])
        self.assertIn("ERROR [DENIED]", checks["restore_denied"])
        self.assertTrue(checks["still_trashed"])
        self.assertIn("OK 已还原", checks["restored"])
        self.assertTrue(checks["roundtrip"])

    def test_runtime_shim_rejects_whole_batch(self):
        ws = self.tmp / "ws"
        kept = ws / "shim-kept.txt"
        kept.write_text("original")
        log = self.tmp / "shim.jsonl"
        env = {**self.env, "AGENTDOCK_SHIM_ROOTS": str(ws), "AGENTDOCK_SHIM_WORKSPACE": str(ws),
               "AGENTDOCK_TRASH_LOG": str(log), "AGENTDOCK_SHIM_DRYRUN": "1"}
        cmd = [sys.executable, str(ROOT / "scripts/trash_shim.py"), "rm", str(kept)]
        for extra, expected in (([str(ws)], 1), ([], 0)):
            result = subprocess.run(cmd + extra, cwd=ws, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, expected, result.stderr)
        denied, allowed = log.read_text().splitlines()
        record = json.loads(denied)
        self.assertTrue(record["denied"])
        self.assertEqual(record["moved"], [])
        self.assertNotIn("argv", record)
        self.assertNotIn("cwd", record)
        self.assertNotIn(str(ws), denied)
        self.assertEqual(json.loads(allowed)["moved"], [str(kept)])
        self.assertEqual(log.stat().st_mode & 0o777, 0o600)

    def test_runtime_shim_protects_sensitive_directory_links(self):
        home = self.tmp / "ws" / "shim-home"
        store = home / "keys"
        store.mkdir(parents=True)
        (home / ".ssh").symlink_to(store, target_is_directory=True)
        env = {**self.env, "HOME": str(home), "AGENTDOCK_SHIM_ROOTS": str(home),
               "AGENTDOCK_SHIM_WORKSPACE": str(home), "AGENTDOCK_SHIM_DRYRUN": "1"}
        for target in (home / ".ssh", store, home / ".config"):
            with self.subTest(target=target):
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/trash_shim.py"), "rm", "-rf", str(target)],
                    cwd=home, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn("敏感目录", result.stderr)

    def test_patch_content_resembling_headers_has_one_receipt_target(self):
        from scripts import work_receipts

        reply = self.results["_checks"]["marker_patch"]
        match = re.search(r"工作回执 (\S+?)（", reply)
        self.assertIsNotNone(match, reply)
        path = work_receipts.location((self.tmp / "data/backups").resolve(), match.group(1))
        record = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(record["status"], "done")
        target = self.tmp / "ws/patch/markers.txt"
        self.assertEqual([item["target"] for item in record["files"]], [str(target)])
        self.assertEqual(target.read_text(), "++ new\n")

    def test_clipped_batch_keeps_searchable_receipt(self):
        from scripts import work_receipts

        reply = self.results["_checks"]["bulk_edit"]
        self.assertIn("中间省略", reply)
        match = re.search(r"工作回执 (\S+?)（", reply)
        self.assertIsNotNone(match, reply[:300])
        path = work_receipts.location((self.tmp / "data/backups").resolve(), match.group(1))
        record = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(record["status"], "done")
        self.assertEqual(len(record["files"]), 42)

    def test_mcp_receipts_survive_disconnect(self):
        from agentdock_desktop.config import AgentDockConfig
        from agentdock_desktop.receipts import query_receipts
        from types import SimpleNamespace

        cfg = AgentDockConfig(workspace=str(self.tmp / "ws"))
        sup = SimpleNamespace(cfg=cfg, saved_cfg=cfg)
        with mock.patch.dict(os.environ, self.env):
            rows = query_receipts(sup, {"more": True})["receipts"]
            for name, tool, count in (("existing.txt", "write_file", 1), ("log.txt", "write_file", 1),
                                      ("e3.txt", "edit_file", 2), ("p.txt", "apply_patch", 1),
                                      ("created.txt", "apply_patch", 1), ("g.txt", "apply_patch", 1)):
                matching = [r for r in rows if any(f["name"] == name for f in r["files"])]
                self.assertEqual(len(matching), 1, name)
                row = matching[0]
                self.assertEqual((row["tool"], len(row["files"])), (tool, count))
                detail = query_receipts(sup, {"action": "detail", "id": row["id"]})["receipt"]
                self.assertTrue(detail["can_undo"], detail)
                self.assertIn("@@", detail["files"][0]["diff"])
            self.assertNotIn("private-alpha", str(rows))

    def test_rollback_respects_session(self):
        checks = self.results["_checks"]
        self.assertIn("alpha.txt", checks["filtered"])
        self.assertNotIn("beta.txt", checks["filtered"])
        self.assertEqual(checks["files"], ["original", "edited"])

    def test_guard_and_credential_redaction(self):
        checks = self.results["_checks"]
        self.assertIn("guard-private-marker", checks["guard"])
        logs = self.tmp / "data/logs"
        for directory, pattern in ((logs, "agentdock-*.jsonl"), (logs / "audit", "audit-*.jsonl")):
            records = [json.loads(line) for p in sorted(directory.glob(pattern))
                       for line in p.read_text().splitlines()]
            self.assertTrue(records)
            self.assertEqual(records[-1]["code"], "DENIED")
            self.assertEqual(records[-1]["rule"], "rm")
        self.assertEqual(checks["telemetry"][0]["rule"], "rm")
        texts = [(self.tmp / "server.log").read_text(errors="replace"), json.dumps(checks["telemetry"])]
        texts.extend(p.read_text() for p in (self.tmp / "data").rglob("*.jsonl"))
        for value in (*checks["credentials"], "guard-private-marker", "private-alpha", "private-beta"):
            self.assertFalse(any(value in text for text in texts))

    def test_tools_list(self):
        actual = self.results["tools_list"]
        golden = self._golden("tools_list", actual)
        self.assertEqual(sorted(t["name"] for t in actual["tools"]), sorted(TOOLS))
        if golden is None:
            return
        self.assertEqual(golden["server"], actual["server"])
        self.assertEqual(golden["http"], actual["http"])
        want = {t["name"]: t for t in golden["tools"]}
        for t in actual["tools"]:
            with self.subTest(tool=t["name"]):
                self.assertEqual(want.get(t["name"]), t)
        dep_want, dep_got = golden["fastmcp_dependent"], actual["fastmcp_dependent"]
        if dep_want["fastmcp_version"] == dep_got["fastmcp_version"]:
            self.assertEqual(dep_want, dep_got)

    def test_grep_backend_note(self):
        # The Python fallback appends GREP_PY_NOTE to every grep_files section; ripgrep never does.
        has_rg = shutil.which("rg", path=self.env.get("PATH")) is not None
        notes = self.results["_grep_py_notes"]
        if has_rg:
            self.assertEqual(notes, 0)
        else:
            self.assertGreater(notes, 0)

    def test_run_command(self):
        self._check_tool("run_command")

    def test_run_background(self):
        self._check_tool("run_background")

    def test_process(self):
        self._check_tool("process")

    def test_ssh_x5(self):
        self._check_tool("ssh_x5")

    def test_read_file(self):
        self._check_tool("read_file")

    def test_write_file(self):
        self._check_tool("write_file")

    def test_edit_file(self):
        self._check_tool("edit_file")

    def test_apply_patch(self):
        self._check_tool("apply_patch")

    def test_list_dir(self):
        self._check_tool("list_dir")

    def test_search_files(self):
        self._check_tool("search_files")

    def test_grep_files(self):
        self._check_tool("grep_files")

    def test_recycle_delete(self):
        self._check_tool("recycle_delete")

    def test_git_restore(self):
        self._check_tool("git_restore")

    def test_code_diagnostics(self):
        self._check_tool("code_diagnostics")

    def test_get_system_info(self):
        self._check_tool("get_system_info")

    def test_memory(self):
        self._check_tool("memory")

    def test_view_image(self):
        self._check_tool("view_image")

    def test_computer_use(self):
        self._check_tool("computer_use")


if __name__ == "__main__":
    unittest.main()
