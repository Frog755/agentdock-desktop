"""Cross-platform process supervisor, tunnel manager, Clash probe, and watchdog."""

from __future__ import annotations

import collections
import http.client
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional

from .config import (
    AgentDockConfig,
    build_server_env,
    mask_secret,
    resolve_runtime_backend,
)
from .platform_compat import (
    IS_LINUX,
    cloudflared_download_spec,
    find_cloudflared,
    get_bin_dir,
    get_config_dir,
    get_data_dir,
    get_default_workspace,
    kill_process_tree,
    repo_root,
    server_script_path,
    subprocess_kwargs,
)

_QUICK_TUNNEL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com\b")
_READY_CONN_RE = re.compile(r"(?:readyConnections|ha_connections)\s+(\d+)")
_EDGE_LOC_RE = re.compile(
    r'cloudflared_tunnel_server_locations\{[^}]*connection_id="(\d+)"[^}]*edge_location="([^"]+)"[^}]*\}\s+1(?:\.0+)?\b'
)
_REG_CONN_RE = re.compile(
    r"(?:(?P<ts>\d{4}-\d{2}-\d{2}T[\d:]+Z)\s+)?.*Registered tunnel connection\s+"
    r"connIndex=(?P<idx>\d+).*?ip=(?P<ip>[^\s]+).*?location=(?P<loc>[^\s]+).*?protocol=(?P<proto>[^\s]+)"
)
_IATA_CITIES: dict[str, str] = {
    "sjc": "圣何塞 (San Jose)",
    "lax": "洛杉矶 (Los Angeles)",
    "sea": "西雅图 (Seattle)",
    "sfo": "旧金山 (San Francisco)",
    "nrt": "东京成田 (Tokyo)",
    "hnd": "东京羽田 (Tokyo)",
    "kix": "大阪 (Osaka)",
    "hkg": "香港 (Hong Kong)",
    "sin": "新加坡 (Singapore)",
    "tpe": "台北 (Taipei)",
    "icn": "首尔 (Seoul)",
    "fra": "法兰克福 (Frankfurt)",
    "lhr": "伦敦 (London)",
    "ams": "阿姆斯特丹 (Amsterdam)",
    "cdg": "巴黎 (Paris)",
    "ord": "芝加哥 (Chicago)",
    "iad": "阿什本 (Ashburn)",
    "ewr": "纽瓦克 (Newark)",
    "dfw": "达拉斯 (Dallas)",
    "syd": "悉尼 (Sydney)",
}


def _edge_city(location: str) -> str:
    code = (location or "")[:3].lower()
    return _IATA_CITIES.get(code, "")


def classify_mcp_client(user_agent: str = "", client_info: str = "", origin: str = "") -> dict[str, str]:
    """Identify AI platform from MCP clientInfo / User-Agent / Origin."""
    blob = f"{client_info} {user_agent} {origin}".lower()
    if any(k in blob for k in ("openai-mcp", "chatgpt", "openai")):
        return {"id": "chatgpt", "name": "ChatGPT 网页端", "category": "ai", "badge": "OpenAI"}
    if any(k in blob for k in ("gemini", "google")):
        return {"id": "gemini", "name": "Gemini / Google", "category": "ai", "badge": "Google"}
    if any(k in blob for k in ("quicksuite", "amazon", "aws", "java-http-client")):
        return {"id": "aws_quick", "name": "AWS Quick 网页端", "category": "ai", "badge": "AWS"}
    if any(k in blob for k in ("claude", "anthropic")):
        return {"id": "claude", "name": "Claude", "category": "ai", "badge": "Anthropic"}
    if "antigravity" in blob:
        return {"id": "antigravity", "name": "Antigravity", "category": "ai", "badge": "IDE"}
    if "cursor" in blob:
        return {"id": "cursor", "name": "Cursor", "category": "ai", "badge": "IDE"}
    if "windsurf" in blob:
        return {"id": "windsurf", "name": "Windsurf", "category": "ai", "badge": "IDE"}
    if any(k in blob for k in ("curl/", "python-httpx", "python-urllib", "smoke", "watchdog")):
        return {"id": "local_script", "name": "本地脚本 / 探活", "category": "tool", "badge": "Local"}
    label = (client_info or user_agent or origin or "未知 MCP 客户端").strip()[:40]
    return {"id": f"other:{label.lower()}", "name": label, "category": "ai", "badge": "MCP"}


AlertCallback = Callable[[str, str, str], None]


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 2.5) -> None:
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s


def _unix_http_request(sock_path: str, method: str, path: str, body: Optional[bytes] = None, timeout: float = 2.5) -> tuple[int, dict[str, Any]]:
    """Minimal HTTP/1.1 client over POSIX Unix domain socket (handles chunked responses)."""
    if not hasattr(socket, "AF_UNIX"):
        return 0, {"error": "AF_UNIX unsupported"}
    conn = None
    try:
        conn = _UnixHTTPConnection(sock_path, timeout=timeout)
        hdrs = {"Connection": "close"}
        if body is not None:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace").strip()
        if raw.startswith("{"):
            return resp.status, json.loads(raw)
        return resp.status, {"raw": raw}
    except Exception as e:
        return 0, {"error": str(e)}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _clash_api_candidates(configured: str) -> list[str]:
    cands: list[str] = []
    if configured:
        cands.append(configured.strip())
    if IS_LINUX and hasattr(os, "getuid"):
        sock = f"/run/clash-verge-service/users/{os.getuid()}/verge-mihomo.sock"
        if pathlib.Path(sock).exists():
            uri = f"unix://{sock}"
            if uri not in cands:
                cands.append(uri)
    for fallback in ("http://127.0.0.1:9097", "http://127.0.0.1:9090"):
        if fallback not in cands:
            cands.append(fallback)
    return cands


def _http_get_json(url: str, timeout: float = 2.5, headers: Optional[dict[str, str]] = None) -> tuple[int, dict[str, Any], float]:
    """Perform a direct HTTP GET without inheriting system proxies."""
    t0 = time.perf_counter()
    if url.startswith("unix://"):
        without_scheme = url[7:]
        sock_path, _, rel_path = without_scheme.partition(":")
        if not rel_path:
            # support unix:///path/to.sock|/proxies
            sock_path, _, rel_path = without_scheme.partition("|")
        code, data = _unix_http_request(sock_path, "GET", rel_path or "/", timeout=timeout)
        return code, data, round((time.perf_counter() - t0) * 1000, 1)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            ms = round((time.perf_counter() - t0) * 1000, 1)
            data = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}
            return resp.status, data, ms
    except urllib.error.HTTPError as e:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return e.code, {"error": str(e)}, ms
    except Exception as e:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return 0, {"error": str(e)}, ms


def _probe_public_healthz(url: str, secret: str = "", timeout: float = 4.5) -> tuple[int, float, str]:
    """Probe public /<SECRET>/healthz URL using HEAD first to minimize tunnel traffic."""
    t0 = time.perf_counter()
    base = url.rstrip("/")
    target = f"{base}/{secret}/healthz" if secret else f"{base}/healthz"
    for method in ("HEAD", "GET"):
        req = urllib.request.Request(target, headers={"Cache-Control": "no-cache"}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                return resp.status, ms, ""
        except urllib.error.HTTPError as e:
            if method == "HEAD" and e.code in (405, 501):
                continue
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return e.code, ms, str(e)
        except Exception as e:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return 0, ms, str(e)
    return 0, round((time.perf_counter() - t0) * 1000, 1), "probe failed"


def _find_free_port(preferred: int = 20241) -> int:
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    return preferred


def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.4)
        return s.connect_ex((host, port)) == 0


def sync_legacy_env(cfg: AgentDockConfig) -> Optional[pathlib.Path]:
    """Update managed AGENTDOCK_* keys inside ~/.config/agentdock/env in-place if systemd backend is used."""
    env_file = get_config_dir() / "env"
    if not env_file.is_file():
        return None
    updates = {
        "AGENTDOCK_SECRET": cfg.secret,
        "AGENTDOCK_PORT": str(cfg.port),
        "AGENTDOCK_WORKSPACE": cfg.workspace,
        "AGENTDOCK_ROOTS": os.pathsep.join(cfg.roots),
        "AGENTDOCK_GUARD_MODE": cfg.guard_mode,
        "AGENTDOCK_NO_CONFIRM": "1" if cfg.no_confirm else "0",
        "AGENTDOCK_STATELESS": "1" if cfg.stateless_http else "0",
        "AGENTDOCK_MAX_CHARS": str(cfg.max_chars),
        "AGENTDOCK_DOMAIN": cfg.public_domain or "",
    }
    lines = env_file.read_text(encoding="utf-8", errors="replace").splitlines()
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in updates:
                out.append(f"{k}={updates[k]}")
                seen.add(k)
                continue
        out.append(line)
    for k, v in updates.items():
        if k not in seen and v != "":
            out.append(f"{k}={v}")
    env_file.write_text("\n".join(out) + "\n", encoding="utf-8")
    return env_file


class AgentDockSupervisor:
    """Manages AgentDock server & cloudflared tunnel across Windows and Linux."""

    def __init__(
        self,
        cfg: AgentDockConfig,
        on_alert: Optional[AlertCallback] = None,
        enable_watchdog_loop: bool = True,
    ) -> None:
        self.cfg = cfg
        self._lock = threading.RLock()
        self._on_alert = on_alert
        self._server_proc: Optional[subprocess.Popen] = None
        self._tunnel_proc: Optional[subprocess.Popen] = None
        self._metrics_port: int = 20241
        self._live_quick_url: str = ""
        self._conn_meta: dict[int, dict[str, str]] = {}
        self._wanted_running: bool = False
        self._stop_event = threading.Event()
        self._last_overall: str = ""
        self._fail_streak: int = 0
        self._last_probe: dict[str, Any] = {}
        self._pub_cache: Optional[tuple[float, str, tuple[int, float, str]]] = None
        self._logs: dict[str, collections.deque[str]] = {
            "server": collections.deque(maxlen=600),
            "tunnel": collections.deque(maxlen=600),
            "watchdog": collections.deque(maxlen=400),
        }
        self._watchdog_thread: Optional[threading.Thread] = None
        if enable_watchdog_loop:
            self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True)
            self._watchdog_thread.start()

    def update_config(self, cfg: AgentDockConfig) -> None:
        with self._lock:
            self.cfg = cfg
            self._pub_cache = None

    def backend(self) -> str:
        return resolve_runtime_backend(self.cfg)

    def _redact_text(self, text: str) -> str:
        out = text
        sec = (self.cfg.secret or "").strip()
        if len(sec) >= 4:
            out = out.replace(sec, mask_secret(sec))
        tok = (self.cfg.tunnel_token or "").strip()
        if len(tok) >= 8:
            out = out.replace(tok, mask_secret(tok))
        out = re.sub(r"(--token(?:=|\s+))([^\s\"']+)", r"\1[REDACTED]", out)
        return out

    def _emit_log(self, source: str, line: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        msg = f"[{stamp}] {self._redact_text(line.rstrip())}"
        with self._lock:
            dq = self._logs.setdefault(source, collections.deque(maxlen=400))
            dq.append(msg)

    def _alert(self, level: str, title: str, message: str) -> None:
        self._emit_log("watchdog", f"[{level.upper()}] {title}: {message}")
        if self._on_alert is not None:
            try:
                self._on_alert(level, title, message)
            except Exception:
                pass

    def _pump_output(self, proc: subprocess.Popen, source: str) -> None:
        stream = proc.stdout
        if stream is None:
            return
        try:
            for raw in stream:
                text = raw.rstrip("\r\n")
                if not text:
                    continue
                self._emit_log(source, text)
                if source == "tunnel":
                    m = _QUICK_TUNNEL_RE.search(text)
                    if m:
                        with self._lock:
                            self._live_quick_url = m.group(0)
                    cm = _REG_CONN_RE.search(text)
                    if cm:
                        with self._lock:
                            self._conn_meta[int(cm.group("idx"))] = {
                                "ip": cm.group("ip"),
                                "location": cm.group("loc"),
                                "protocol": cm.group("proto"),
                                "connected_at": cm.group("ts") or time.strftime("%H:%M:%S"),
                            }
        except Exception:
            pass

    def _start_managed_server(self) -> tuple[bool, str]:
        with self._lock:
            if self._server_proc is not None and self._server_proc.poll() is None:
                return True, f"server already running (pid={self._server_proc.pid})"
            srv_path = server_script_path()
            if not srv_path.is_file():
                return False, f"server script not found: {srv_path}"
            env = build_server_env(self.cfg)
            if getattr(sys, "frozen", False):
                cmd = [sys.executable, "--run-mcp-server"]
            else:
                cmd = [sys.executable, str(srv_path)]
            work_dir = pathlib.Path(self.cfg.workspace) if self.cfg.workspace else get_default_workspace()
            if not work_dir.is_dir():
                work_dir = get_default_workspace()
            self._server_proc = subprocess.Popen(
                cmd,
                cwd=str(work_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                **subprocess_kwargs(detached=True),
            )
            pid = self._server_proc.pid
            threading.Thread(target=self._pump_output, args=(self._server_proc, "server"), daemon=True).start()
        self._emit_log("watchdog", f"started managed agentdock-server (pid={pid}, port={self.cfg.port})")
        return True, f"started server pid={pid}"

    def _build_tunnel_argv(self, cf_bin: pathlib.Path, protocol: str) -> list[str]:
        mode = self.cfg.tunnel_mode
        metrics_port = _find_free_port(20241)
        self._metrics_port = metrics_port
        common = ["--metrics", f"127.0.0.1:{metrics_port}", "--no-autoupdate", "--grace-period", "3s"]
        if mode == "named_token":
            return [
                str(cf_bin), "tunnel", *common,
                "--protocol", protocol, "--edge-ip-version", "4",
                "run", "--token", self.cfg.tunnel_token,
            ]
        if mode == "named_config":
            args = [str(cf_bin), "tunnel", *common, "--protocol", protocol, "--edge-ip-version", "4", "run"]
            if self.cfg.tunnel_name:
                args.append(self.cfg.tunnel_name)
            return args
        # quick tunnel
        return [
            str(cf_bin), "tunnel", *common,
            "--protocol", protocol, "--edge-ip-version", "4",
            "--url", f"http://127.0.0.1:{self.cfg.port}",
        ]

    def _start_managed_tunnel(self) -> tuple[bool, str]:
        with self._lock:
            if self.cfg.tunnel_mode == "off":
                return True, "tunnel_mode=off"
            if self._tunnel_proc is not None and self._tunnel_proc.poll() is None:
                return True, f"tunnel already running (pid={self._tunnel_proc.pid})"
            if self.cfg.tunnel_mode == "named_token" and not self.cfg.tunnel_token.strip():
                return False, "tunnel_mode=named_token 但未填写 Tunnel Token"
            cf = find_cloudflared()
            if cf is None:
                return False, "未找到 cloudflared，请先在向导/设置中点击一键安装"

            self._live_quick_url = ""
            proto = "http2" if self.cfg.tunnel_protocol in ("auto", "http2") else "quic"
            argv = self._build_tunnel_argv(cf, proto)
            self._tunnel_proc = subprocess.Popen(
                argv,
                cwd=str(get_config_dir()),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                **subprocess_kwargs(detached=True),
            )
            pid = self._tunnel_proc.pid
            threading.Thread(target=self._pump_output, args=(self._tunnel_proc, "tunnel"), daemon=True).start()
        self._emit_log("watchdog", f"started managed cloudflared (pid={pid}, mode={self.cfg.tunnel_mode}, proto={proto})")
        return True, f"started tunnel pid={pid}"

    def _stop_managed_proc(self, attr: str) -> None:
        with self._lock:
            proc: Optional[subprocess.Popen] = getattr(self, attr)
            setattr(self, attr, None)
        if proc is None:
            return
        try:
            if proc.poll() is None:
                kill_process_tree(proc.pid, force=False)
                try:
                    proc.wait(timeout=3.5)
                except subprocess.TimeoutExpired:
                    kill_process_tree(proc.pid, force=True)
                    try:
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
        finally:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass

    def _systemctl(self, *args: str, timeout: float = 15.0) -> tuple[int, str]:
        try:
            r = subprocess.run(
                ["systemctl", "--user", *args],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return r.returncode, (r.stdout + r.stderr).strip()
        except Exception as e:
            return 1, str(e)

    def _wait_server_ready(self, timeout_sec: float = 6.0, check_proc: bool = True) -> bool:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if check_proc:
                with self._lock:
                    proc = self._server_proc
                if proc is not None and proc.poll() is not None:
                    return False
            code, data, _ = _http_get_json(f"http://127.0.0.1:{self.cfg.port}/healthz", timeout=0.6)
            if code == 200 and bool(data.get("ok")):
                return True
            time.sleep(0.15)
        return False

    def start_all(self) -> dict[str, Any]:
        self._wanted_running = True
        with self._lock:
            self._pub_cache = None
        if self.backend() == "systemd":
            rc1, out1 = self._systemctl("start", "agentdock-server.service")
            rc2, out2 = self._systemctl("start", "agentdock-tunnel.service")
            self._systemctl("start", "agentdock-watchdog.timer")
            ready = self._wait_server_ready(4.0, check_proc=False) if rc1 == 0 else False
            ok = (rc1 == 0 and rc2 == 0 and ready)
            self._emit_log("watchdog", f"systemd start_all ok={ok} ready={ready} ({out1}; {out2})")
            return {"ok": ok, "backend": "systemd", "ready": ready, "detail": f"{out1} {out2}".strip()}

        ok1, msg1 = self._start_managed_server()
        ok2, msg2 = self._start_managed_tunnel()
        ready = self._wait_server_ready(6.0, check_proc=True) if ok1 else False
        detail = f"{msg1}; {msg2}" + ("" if ready or not ok1 else "; server healthz pending/failed")
        return {"ok": ok1 and ok2 and ready, "backend": "managed", "ready": ready, "detail": detail}

    def stop_all(self) -> dict[str, Any]:
        self._wanted_running = False
        with self._lock:
            self._pub_cache = None
        if self.backend() == "systemd":
            self._systemctl("stop", "agentdock-watchdog.timer")
            rc2, out2 = self._systemctl("stop", "agentdock-tunnel.service")
            rc1, out1 = self._systemctl("stop", "agentdock-server.service")
            ok = (rc1 == 0 and rc2 == 0)
            self._emit_log("watchdog", f"systemd stop_all ok={ok}")
            return {"ok": ok, "backend": "systemd", "detail": f"{out1} {out2}".strip()}

        self._stop_managed_proc("_tunnel_proc")
        self._stop_managed_proc("_server_proc")
        self._emit_log("watchdog", "managed stop_all completed")
        return {"ok": True, "backend": "managed", "detail": "stopped"}

    def restart_server(self) -> dict[str, Any]:
        with self._lock:
            self._pub_cache = None
        if self.backend() == "systemd":
            rc, out = self._systemctl("restart", "agentdock-server.service", timeout=20.0)
            ready = self._wait_server_ready(4.0, check_proc=False) if rc == 0 else False
            self._emit_log("watchdog", f"systemd restart server rc={rc} ready={ready}")
            return {"ok": rc == 0 and ready, "backend": "systemd", "ready": ready, "detail": out or "restarted"}
        self._stop_managed_proc("_server_proc")
        ok, msg = self._start_managed_server()
        ready = self._wait_server_ready(6.0, check_proc=True) if ok else False
        return {"ok": ok and ready, "backend": "managed", "ready": ready, "detail": msg}

    def restart_tunnel(self) -> dict[str, Any]:
        with self._lock:
            self._pub_cache = None
        if self.backend() == "systemd":
            rc, out = self._systemctl("restart", "agentdock-tunnel.service", timeout=20.0)
            self._emit_log("watchdog", f"systemd restart tunnel rc={rc}")
            return {"ok": rc == 0, "backend": "systemd", "detail": out or "restarted"}
        self._stop_managed_proc("_tunnel_proc")
        ok, msg = self._start_managed_tunnel()
        return {"ok": ok, "backend": "managed", "detail": msg}

    def restart_all(self) -> dict[str, Any]:
        with self._lock:
            self._pub_cache = None
        if self.backend() == "systemd":
            rc1, out1 = self._systemctl("restart", "agentdock-server.service", timeout=20.0)
            rc2, out2 = self._systemctl("restart", "agentdock-tunnel.service", timeout=20.0)
            ready = self._wait_server_ready(4.0, check_proc=False) if rc1 == 0 else False
            return {"ok": rc1 == 0 and rc2 == 0 and ready, "backend": "systemd", "ready": ready, "detail": f"{out1} {out2}".strip()}
        self._stop_managed_proc("_tunnel_proc")
        self._stop_managed_proc("_server_proc")
        return self.start_all()

    def _read_tunnel_log_conn_meta(self) -> dict[int, dict[str, str]]:
        """Parse most recent Registered tunnel connection lines per connIndex from tunnel log."""
        with self._lock:
            meta: dict[int, dict[str, str]] = {k: dict(v) for k, v in self._conn_meta.items()}
        log_candidates = [repo_root() / "logs" / "tunnel.log"]
        for lp in log_candidates:
            if not lp.is_file():
                continue
            try:
                size = lp.stat().st_size
                with open(lp, "rb") as fh:
                    if size > 65536:
                        fh.seek(size - 65536)
                    tail = fh.read().decode("utf-8", errors="replace")
                for line in tail.splitlines():
                    cm = _REG_CONN_RE.search(line)
                    if cm:
                        meta[int(cm.group("idx"))] = {
                            "ip": cm.group("ip"),
                            "location": cm.group("loc"),
                            "protocol": cm.group("proto"),
                            "connected_at": cm.group("ts") or "",
                        }
            except OSError:
                continue
        return meta

    def _probe_cloudflared_metrics(self) -> tuple[Optional[int], list[dict[str, Any]]]:
        ports = [self._metrics_port] if self.backend() == "managed" else [20241, 20242]
        for port in ports:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                with opener.open(f"http://127.0.0.1:{port}/metrics", timeout=1.0) as resp:
                    text = resp.read().decode("utf-8", errors="replace")
                m = _READY_CONN_RE.search(text)
                count = int(m.group(1)) if m else None
                meta_map = self._read_tunnel_log_conn_meta()
                conns: list[dict[str, Any]] = []
                for idx_s, loc in _EDGE_LOC_RE.findall(text):
                    idx = int(idx_s)
                    info = meta_map.get(idx, {})
                    loc_match = (info.get("location") == loc)
                    conns.append({
                        "id": idx,
                        "location": loc,
                        "city": _edge_city(loc),
                        "ip": info.get("ip", "") if loc_match else "",
                        "protocol": info.get("protocol", "") if loc_match else "",
                        "connected_at": info.get("connected_at", "") if loc_match else "",
                    })
                conns.sort(key=lambda x: x["id"])
                if count is not None or conns:
                    return (count if count is not None else len(conns)), conns
            except Exception:
                continue
        return None, []

    def _resolve_clash_endpoint(self) -> Optional[str]:
        for cand in _clash_api_candidates(self.cfg.clash_api):
            if cand.startswith("unix://"):
                sock = cand[7:]
                st, data, _ = _http_get_json(f"unix://{sock}|/proxies", timeout=1.0)
            else:
                st, data, _ = _http_get_json(f"{cand.rstrip('/')}/proxies", timeout=1.0)
            if st == 200 and "proxies" in data:
                return cand
        return None

    def _probe_clash(self) -> dict[str, Any]:
        if not self.cfg.clash_enabled:
            return {"enabled": False, "reachable": False, "api": "", "group": "", "current": "", "nodes": []}
        endpoint = self._resolve_clash_endpoint()
        if not endpoint:
            return {"enabled": True, "reachable": False, "api": self.cfg.clash_api, "group": self.cfg.clash_group, "current": "", "nodes": []}
        if endpoint.startswith("unix://"):
            st, data, _ = _http_get_json(f"unix://{endpoint[7:]}|/proxies", timeout=1.5)
        else:
            st, data, _ = _http_get_json(f"{endpoint.rstrip('/')}/proxies", timeout=1.5)
        if st != 200 or "proxies" not in data:
            return {"enabled": True, "reachable": False, "api": endpoint, "group": self.cfg.clash_group, "current": "", "nodes": []}
        proxies = data["proxies"]
        group_name = self.cfg.clash_group
        if not group_name or group_name not in proxies:
            for candidate in proxies:
                if "AgentDock" in candidate or "隧道" in candidate:
                    group_name = candidate
                    break
        if not group_name or group_name not in proxies:
            return {"enabled": True, "reachable": True, "api": endpoint, "group": "", "current": "", "nodes": []}
        grp = proxies[group_name]
        nodes = []
        for name in grp.get("all", []):
            pinfo = proxies.get(name, {})
            hist = pinfo.get("history") or []
            delay = hist[-1].get("delay", 0) if hist else 0
            nodes.append({"name": name, "delay": delay, "type": pinfo.get("type", "")})
        return {
            "enabled": True,
            "reachable": True,
            "api": endpoint,
            "group": group_name,
            "current": grp.get("now", ""),
            "nodes": nodes,
        }

    def switch_clash_node(self, node_name: str, group_name: str = "") -> tuple[bool, str]:
        clash = self._probe_clash()
        if not clash["reachable"]:
            return False, "Clash/Mihomo API 不可达"
        grp = group_name or clash["group"]
        if not grp:
            return False, "未找到可用的代理策略组"
        endpoint = clash["api"]
        body = json.dumps({"name": node_name}).encode("utf-8")
        rel_path = f"/proxies/{urllib.parse.quote(grp, safe='')}"
        if endpoint.startswith("unix://"):
            st, _ = _unix_http_request(endpoint[7:], "PUT", rel_path, body=body, timeout=2.5)
            if st in (200, 204):
                self._emit_log("watchdog", f"switched Clash group [{grp}] -> {node_name}")
                return True, f"已切换到 {node_name}"
            return False, f"HTTP {st}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        url = f"{endpoint.rstrip('/')}{rel_path}"
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="PUT")
        try:
            with opener.open(req, timeout=2.5) as resp:
                if resp.status in (200, 204):
                    self._emit_log("watchdog", f"switched Clash group [{grp}] -> {node_name}")
                    return True, f"已切换到 {node_name}"
                return False, f"HTTP {resp.status}"
        except Exception as e:
            return False, str(e)

    @staticmethod
    def _summarize_args(tool: str, args: dict[str, Any] | None) -> str:
        if not isinstance(args, dict) or not args:
            return tool
        if tool in ("read_file", "write_file", "edit_file", "list_dir", "recycle_delete", "view_image"):
            target = str(args.get("path") or args.get("paths") or args.get("action") or "").strip()
            if tool == "read_file" and (args.get("offset") or args.get("limit")):
                off = args.get("offset", 1)
                lim = args.get("limit", "")
                target = f"{target} · L{off}" + (f"+{lim}" if lim else "")
            return (target or tool)[:120]
        if tool in ("run_command", "run_background", "ssh_x5"):
            cmd = str(args.get("command") or "").strip().replace("\n", " ")
            return (cmd or tool)[:120]
        if tool in ("grep_files", "search_files"):
            pat = str(args.get("pattern") or "")
            root = str(args.get("path") or args.get("root") or ".")
            return (f"{pat} ({root})" if pat else root)[:120]
        if tool in ("computer_use", "memory", "process"):
            act = str(args.get("action") or "")
            detail = args.get("query") or args.get("key") or args.get("text") or args.get("pid") or ""
            if args.get("x") is not None and args.get("y") is not None:
                detail = f"({args['x']}, {args['y']})"
            return (f"{act} {detail}".strip() or tool)[:120]
        parts = [f"{k}={v}" for k, v in list(args.items())[:3] if v not in ("", None)]
        return (" · ".join(parts) or tool)[:120]

    def _probe_connected_clients(self, local_ok: bool = True) -> list[dict[str, Any]]:
        return self._probe_activity(local_ok=local_ok)[0]

    def _probe_activity(
        self, local_ok: bool = True
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
        """Combine live /clients endpoint with recent agentdock-*.jsonl logs for clients & tool telemetry."""
        now = time.time()
        grouped: dict[str, dict[str, Any]] = {}
        active_calls: list[dict[str, Any]] = []
        live_recent_calls: list[dict[str, Any]] = []
        jsonl_calls: list[dict[str, Any]] = []
        skip_tools = {"", "startup", "auto_trash", "guard_compat"}

        def _plat_of(ua: str, cinfo: str = "", origin: str = "") -> dict[str, str]:
            info = classify_mcp_client(ua or "local", cinfo, origin)
            return {
                "id": info["id"],
                "name": info["name"],
                "category": info["category"],
                "badge": info["badge"],
            }

        def _merge(ua: str, cinfo: str, origin: str, last_ts: float, calls: int, last_tool: str, via_tunnel: bool) -> None:
            if not (ua or cinfo or origin):
                return
            info = classify_mcp_client(ua, cinfo, origin)
            pid = info["id"]
            cur = grouped.get(pid)
            if cur is None:
                grouped[pid] = {
                    "id": pid,
                    "name": info["name"],
                    "category": info["category"],
                    "badge": info["badge"],
                    "calls": calls,
                    "last_seen": last_ts,
                    "last_tool": last_tool,
                    "client_info": cinfo,
                    "user_agent": ua,
                    "via_tunnel": via_tunnel,
                }
            else:
                cur["calls"] += calls
                if last_ts >= cur["last_seen"]:
                    cur["last_seen"] = last_ts
                    if last_tool:
                        cur["last_tool"] = last_tool
                    if ua:
                        cur["user_agent"] = ua
                    if cinfo:
                        cur["client_info"] = cinfo
                cur["via_tunnel"] = cur["via_tunnel"] or via_tunnel

        # 1) Live in-memory tracker from server.py (/clients) if available
        live_seen_keys: set[str] = set()
        if local_ok:
            st, data, _ = _http_get_json(f"http://127.0.0.1:{self.cfg.port}/clients", timeout=0.8)
            if st == 200 and isinstance(data.get("clients"), list):
                for item in data["clients"]:
                    ua = str(item.get("user_agent", "") or "")
                    cinfo = str(item.get("client_info", "") or "")
                    origin = str(item.get("origin", "") or "")
                    last_ts = float(item.get("last_seen", 0) or 0)
                    calls = int(item.get("calls", 1) or 1)
                    last_tool = str(item.get("last_tool", "") or "")
                    via_tunnel = bool(item.get("via_tunnel", False))
                    _merge(ua, cinfo, origin, last_ts, calls, last_tool, via_tunnel)
                    live_seen_keys.add(classify_mcp_client(ua, cinfo, origin)["id"])
                for ac in (data.get("active_calls") or []):
                    if not isinstance(ac, dict):
                        continue
                    ua = str(ac.get("client", "") or "")
                    active_calls.append({
                        "id": str(ac.get("id", "") or ""),
                        "tool": str(ac.get("tool", "") or ""),
                        "platform": _plat_of(ua),
                        "summary": self._redact_text(str(ac.get("summary", "") or "")),
                        "started_ts": float(ac.get("started_ts", 0) or 0),
                        "elapsed_ms": int(ac.get("elapsed_ms", 0) or 0),
                    })
                for rc in (data.get("recent_calls") or []):
                    if not isinstance(rc, dict):
                        continue
                    tool_name = str(rc.get("tool", "") or "")
                    if tool_name in skip_tools:
                        continue
                    ua = str(rc.get("client", "") or "")
                    ts_val = float(rc.get("ts", 0) or 0)
                    args_obj = rc.get("args") if isinstance(rc.get("args"), dict) else {}
                    live_recent_calls.append({
                        "id": str(rc.get("id", "") or ""),
                        "ts": ts_val,
                        "time_str": time.strftime("%H:%M:%S", time.localtime(ts_val)) if ts_val > 0 else "-",
                        "tool": tool_name,
                        "ok": bool(rc.get("ok", True)),
                        "duration_ms": int(rc.get("duration_ms", 0) or 0),
                        "platform": _plat_of(ua),
                        "summary": self._redact_text(str(rc.get("summary", "") or tool_name)),
                        "args": {str(k): self._redact_text(str(v)) for k, v in args_obj.items()},
                        "code": str(rc.get("code", "") or ""),
                        "rule": str(rc.get("rule", "") or ""),
                    })

        # 2) Recent JSONL audit logs (last 3 files) for historical / pre-restart visibility
        log_dirs = [repo_root() / "logs", get_data_dir() / "logs"]
        seen_paths: set[pathlib.Path] = set()
        jsonl_files: list[pathlib.Path] = []
        for d in log_dirs:
            if d.is_dir():
                for p in sorted(d.glob("agentdock-*.jsonl"), reverse=True)[:3]:
                    rp = p.resolve()
                    if rp not in seen_paths:
                        seen_paths.add(rp)
                        jsonl_files.append(p)

        from datetime import datetime

        for p in sorted(jsonl_files):
            try:
                size = p.stat().st_size
                with open(p, "rb") as fh:
                    if size > 262144:
                        fh.seek(size - 262144)
                        fh.readline()
                    raw_lines = fh.read().decode("utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for ln in raw_lines:
                if '"client"' not in ln:
                    continue
                try:
                    rec = json.loads(ln)
                except ValueError:
                    continue
                ua = str(rec.get("client", "") or "")
                if not ua:
                    continue
                ts_str = str(rec.get("ts", "") or "")
                ts_val = 0.0
                if ts_str:
                    try:
                        ts_val = datetime.fromisoformat(ts_str).timestamp()
                    except ValueError:
                        ts_val = 0.0
                tool = str(rec.get("tool", "") or "")
                cid = classify_mcp_client(ua)["id"]
                # Avoid double-counting calls already counted live from /clients if same timestamp window
                add_calls = 0 if cid in live_seen_keys else 1
                _merge(ua, "", "", ts_val, add_calls, tool, False)
                if tool not in skip_tools and ts_val > 0:
                    args_obj = rec.get("args") if isinstance(rec.get("args"), dict) else {}
                    jsonl_calls.append({
                        "id": f"jsonl-{int(ts_val * 1000)}-{tool}",
                        "ts": ts_val,
                        "time_str": time.strftime("%H:%M:%S", time.localtime(ts_val)),
                        "tool": tool,
                        "ok": bool(rec.get("ok", True)),
                        "duration_ms": int(rec.get("duration_ms", 0) or 0),
                        "platform": _plat_of(ua),
                        "summary": self._redact_text(self._summarize_args(tool, args_obj)),
                        "args": {str(k): self._redact_text(str(v)) for k, v in args_obj.items()},
                        "code": str(rec.get("code", "") or ""),
                        "rule": str(rec.get("rule", "") or ""),
                    })

        result: list[dict[str, Any]] = []
        for item in grouped.values():
            idle = max(0, int(now - item["last_seen"])) if item["last_seen"] > 0 else 999999
            if idle <= 600:
                status = "active"
            elif idle <= 86400:
                status = "recent"
            else:
                status = "history"
            item["idle_sec"] = idle
            item["status"] = status
            item["last_seen_str"] = time.strftime("%m-%d %H:%M:%S", time.localtime(item["last_seen"])) if item["last_seen"] > 0 else "-"
            result.append(item)

        result.sort(key=lambda x: (0 if x["category"] == "ai" else 1, -x["last_seen"]))

        # Combine live recent calls + JSONL fallback (newest first, max 40)
        tool_history = list(live_recent_calls)
        oldest_live_ts = min((c["ts"] for c in live_recent_calls if c["ts"] > 0), default=float("inf"))
        for jc in sorted(jsonl_calls, key=lambda x: x["ts"], reverse=True):
            if len(tool_history) >= 40:
                break
            if jc["ts"] < oldest_live_ts - 0.5:
                tool_history.append(jc)
        tool_history.sort(key=lambda x: x["ts"], reverse=True)
        return result, active_calls, tool_history[:40]

    def probe_status(
        self,
        include_public: bool = True,
        include_clash: bool = True,
        public_max_age: float = 0.0,
    ) -> dict[str, Any]:
        backend = self.backend()
        local_code, local_data, local_ms = _http_get_json(f"http://127.0.0.1:{self.cfg.port}/healthz", timeout=0.8)
        local_ok = (local_code == 200 and bool(local_data.get("ok")))

        if backend == "systemd":
            srv_rc, _ = self._systemctl("is-active", "--quiet", "agentdock-server.service")
            tun_rc, _ = self._systemctl("is-active", "--quiet", "agentdock-tunnel.service")
            wd_rc, _ = self._systemctl("is-active", "--quiet", "agentdock-watchdog.timer")
            srv_running = (srv_rc == 0)
            tun_running = (tun_rc == 0)
            wd_running = (wd_rc == 0)
            srv_pid = local_data.get("pid") if local_ok else None
        else:
            with self._lock:
                srv_running = bool(self._server_proc and self._server_proc.poll() is None) or local_ok
                tun_running = bool(self._tunnel_proc and self._tunnel_proc.poll() is None)
                srv_pid = (self._server_proc.pid if (self._server_proc and self._server_proc.poll() is None) else local_data.get("pid"))
                wd_running = True

        ready_conns, tunnel_conns = self._probe_cloudflared_metrics() if tun_running else (None, [])
        with self._lock:
            if self.cfg.tunnel_mode == "off":
                pub_base = ""
            elif self.cfg.tunnel_mode == "quick":
                pub_base = self._live_quick_url
            else:
                pub_base = self.cfg.public_domain.strip()
                if pub_base and not pub_base.startswith(("http://", "https://")):
                    pub_base = f"https://{pub_base}"
                if not pub_base and self._live_quick_url:
                    pub_base = self._live_quick_url

        pub_code = 0
        pub_ms = 0.0
        pub_err = ""
        pub_ok = False
        if include_public and pub_base and self.cfg.tunnel_mode != "off":
            cached_hit = False
            if public_max_age > 0.0:
                if not tun_running or ready_conns == 0:
                    cached_hit = True
                    pub_err = "tunnel not ready"
                else:
                    with self._lock:
                        cached = self._pub_cache
                    if cached is not None:
                        c_ts, c_base, c_res = cached
                        ttl = public_max_age if c_res[0] == 200 else min(public_max_age, 15.0)
                        if c_base == pub_base and (time.monotonic() - c_ts) < ttl:
                            pub_code, pub_ms, pub_err = c_res
                            pub_ok = (pub_code == 200)
                            cached_hit = True
            if not cached_hit:
                pub_code, pub_ms, pub_err = _probe_public_healthz(pub_base, secret=self.cfg.secret, timeout=4.0)
                pub_ok = (pub_code == 200)
                with self._lock:
                    self._pub_cache = (time.monotonic(), pub_base, (pub_code, pub_ms, pub_err))

        clash_info = self._probe_clash() if include_clash else {"enabled": self.cfg.clash_enabled, "reachable": False, "group": "", "current": "", "nodes": []}
        connected_clients, active_calls, tool_history = self._probe_activity(local_ok=local_ok)

        # Overall health classification
        if not self.cfg.onboarding_completed:
            overall = "setup"
            headline = "等待完成初次配置向导"
        elif not srv_running and not tun_running:
            overall = "stopped"
            headline = "服务未启动"
        elif not local_ok:
            overall = "red"
            headline = "MCP Server 无响应"
        elif self.cfg.tunnel_mode != "off" and not tun_running:
            overall = "red"
            headline = "隧道未运行（仅本机可用）"
        elif self.cfg.tunnel_mode != "off" and pub_base and not pub_ok:
            overall = "yellow" if (ready_conns and ready_conns >= 1) else "red"
            headline = f"公网探测异常 (HTTP {pub_code or 'timeout'})"
        elif self.cfg.tunnel_mode != "off" and ready_conns == 0:
            overall = "yellow"
            headline = "隧道正在建立连接..."
        else:
            overall = "green"
            if self.cfg.tunnel_mode == "off":
                headline = f"仅本机运行 ({local_ms}ms)"
            elif pub_ok:
                headline = f"全链路畅通 · 公网200 ({pub_ms}ms)"
            else:
                headline = f"运行中 · 本机正常 ({local_ms}ms)"

        sec = self.cfg.secret
        live_mcp_url = f"{pub_base.rstrip('/')}/{sec}/mcp" if (pub_base and sec) else ""
        local_mcp_url = self.cfg.mcp_local_url() if sec else ""

        snap = {
            "overall": overall,
            "headline": headline,
            "backend": backend,
            "onboarding_completed": self.cfg.onboarding_completed,
            "cloudflared_installed": find_cloudflared() is not None,
            "server": {
                "running": srv_running,
                "pid": srv_pid,
                "uptime_sec": local_data.get("uptime_sec"),
                "local_ok": local_ok,
                "local_code": local_code,
                "latency_ms": local_ms,
                "port": self.cfg.port,
            },
            "tunnel": {
                "running": tun_running,
                "mode": self.cfg.tunnel_mode,
                "protocol": self.cfg.tunnel_protocol,
                "ready_connections": ready_conns,
                "connections": tunnel_conns,
                "public_base": pub_base,
                "public_ok": pub_ok,
                "public_code": pub_code,
                "public_latency_ms": pub_ms,
                "public_error": pub_err,
            },
            "watchdog": {
                "running": wd_running,
            },
            "clash": clash_info,
            "clients": connected_clients,
            "active_calls": active_calls,
            "tool_history": tool_history,
            "endpoints": {
                "local_mcp": local_mcp_url,
                "public_mcp": live_mcp_url,
            },
        }
        with self._lock:
            self._last_probe = snap
        return snap

    def get_logs(self, source: str = "all", lines: int = 120) -> list[str]:
        limit = max(10, min(500, int(lines)))
        if self.backend() == "systemd" and IS_LINUX:
            if source == "watchdog":
                st = get_config_dir() / "watchdog.status"
                if st.is_file():
                    return [self._redact_text(x) for x in st.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]]
            unit_map = {
                "server": ["agentdock-server.service"],
                "tunnel": ["agentdock-tunnel.service"],
                "watchdog": ["agentdock-watchdog.service"],
                "all": ["agentdock-server.service", "agentdock-tunnel.service", "agentdock-watchdog.service"],
            }
            units = unit_map.get(source, unit_map["all"])
            cmd = ["journalctl", "--user", "--no-pager", "-n", str(limit)]
            for u in units:
                cmd += ["-u", u]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=3.0)
                if r.returncode == 0 and r.stdout.strip():
                    return [self._redact_text(x) for x in r.stdout.splitlines()[-limit:]]
            except Exception:
                pass

        with self._lock:
            if source in self._logs:
                return [self._redact_text(x) for x in list(self._logs[source])[-limit:]]
            merged: list[str] = []
            for k in ("watchdog", "tunnel", "server"):
                for item in self._logs[k]:
                    merged.append(self._redact_text(f"[{k}] {item}"))
            return merged[-limit:]

    def install_cloudflared(self) -> tuple[bool, str]:
        """Download official cloudflared binary into managed bin dir."""
        existing = find_cloudflared()
        if existing is not None:
            return True, f"已存在: {existing}"
        spec = cloudflared_download_spec()
        dest_dir = get_bin_dir()
        dest_path = dest_dir / spec.filename
        tmp_path = dest_dir / (spec.filename + ".part")
        self._emit_log("watchdog", f"downloading cloudflared from {spec.url}")
        try:
            ctx = ssl.create_default_context()
            req = urllib.request.Request(spec.url, headers={"User-Agent": "AgentDock-Desktop/3.0"})
            with urllib.request.urlopen(req, timeout=60, context=ctx) as resp:
                data = resp.read()
            if spec.archive_type == "tgz":
                tgz = dest_dir / "cloudflared.tgz"
                tgz.write_bytes(data)
                with tarfile.open(tgz, "r:gz") as tf:
                    tf.extractall(dest_dir)
                tgz.unlink(missing_ok=True)
            else:
                tmp_path.write_bytes(data)
                shutil.move(str(tmp_path), str(dest_path))
            if os.name == "posix" and dest_path.is_file():
                os.chmod(dest_path, 0o755)
            self._emit_log("watchdog", f"cloudflared installed at {dest_path}")
            return True, f"安装成功: {dest_path}"
        except Exception as e:
            tmp_path.unlink(missing_ok=True)
            self._emit_log("watchdog", f"cloudflared install failed: {e}")
            return False, f"下载失败: {e}"

    def _watchdog_loop(self) -> None:
        while not self._stop_event.wait(30.0 if self.backend() == "systemd" else 15.0):
            try:
                if not self.cfg.onboarding_completed:
                    continue
                is_sysd = (self.backend() == "systemd")
                snap = self.probe_status(
                    include_public=True,
                    include_clash=False,
                    public_max_age=120.0 if is_sysd else 60.0,
                )
                overall = snap["overall"]

                # Self-healing in managed mode when service should be kept up
                if self.backend() == "managed" and self._wanted_running:
                    if not snap["server"]["running"]:
                        self._alert("warn", "AgentDock Server 已退出", "正在自动重启本地 MCP 服务...")
                        self._start_managed_server()
                    if self.cfg.tunnel_mode != "off" and not snap["tunnel"]["running"]:
                        self._alert("warn", "Cloudflare 隧道断开", "正在自动重连隧道...")
                        self._start_managed_tunnel()

                if overall == "red":
                    self._fail_streak += 1
                    if self._fail_streak == 1 or self._last_overall != "red":
                        self._alert("error", "AgentDock 连接异常", snap["headline"])
                else:
                    if self._last_overall == "red" and overall == "green":
                        self._alert("info", "AgentDock 已恢复", snap["headline"])
                    self._fail_streak = 0
                self._last_overall = overall
            except Exception as e:
                self._emit_log("watchdog", f"loop error: {e}")

    def close(self) -> None:
        self._stop_event.set()
        if self.backend() == "managed" and self._wanted_running:
            self.stop_all()
