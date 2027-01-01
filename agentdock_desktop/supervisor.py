"""Cross-platform process supervisor, tunnel manager, Clash probe, and watchdog."""

from __future__ import annotations

import collections
import dataclasses
import functools
import hmac
import http.client
import json
import math
import os
import pathlib
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Any, Callable, Optional

from .tunnel_routes import edge_args
from .net_probe import (
    CancelStormTracker,
    host_resolves_fakeip,
    probe_https_direct_ip,
    resolve_public_ipv4_doh,
)
from .changes import DESKTOP, IMMEDIATE, differences
from .config import (
    AgentDockConfig,
    agentdock_env_vars,
    public_base_url,
    build_server_env,
    write_private_file,
    resolve_runtime_backend,
)
from .platform_compat import (
    ChildJobHandle,
    IS_LINUX,
    IS_WINDOWS,
    bind_child_job_with_error,
    cloudflared_download_spec,
    find_cloudflared,
    get_bin_dir,
    get_config_dir,
    get_data_dir,
    get_default_workspace,
    kill_process_tree,
    kill_single_process,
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
    return dict(_classify_cached(user_agent, client_info, origin))


@functools.lru_cache(maxsize=1024)
def _classify_cached(user_agent: str, client_info: str, origin: str) -> tuple[tuple[str, str], ...]:
    return tuple(_classify(user_agent, client_info, origin).items())


def _classify(user_agent: str, client_info: str, origin: str) -> dict[str, str]:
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

# Restart policy modeled on kubelet's CrashLoopBackOff: the first restart is immediate, later
# ones wait 10s, 20s, 40s ... capped at 5 minutes; 10 minutes of uptime clears the count.
_BACKOFF_INITIAL = 10.0
_BACKOFF_MAX = 300.0
_BACKOFF_RESET_AFTER = 600.0
_CRASHLOOP_AFTER = 3
_STARTING_GRACE = 15.0
# Named tunnels: zero edge connections for this long while cloudflared is still running -> restart it.
_EDGE_LOSS_RESTART = 90.0
_CF_RELEASE_API = "https://api.github.com/repos/cloudflare/cloudflared/releases/latest"


class _Restarter:
    """Restart bookkeeping for one managed process (server or tunnel)."""

    def __init__(self) -> None:
        self.failures = 0
        self.next_at = 0.0
        self.started_at = 0.0

    def reset(self) -> None:
        self.failures = 0
        self.next_at = 0.0

    def record_start(self, now: float) -> None:
        self.started_at = now

    def record_exit(self, now: float) -> None:
        if self.started_at and now - self.started_at >= _BACKOFF_RESET_AFTER:
            self.failures = 0
        self.started_at = 0.0
        self.failures += 1
        # A machine may stay offline for days. Bound the exponent before converting to float.
        delay = 0.0 if self.failures == 1 else min(_BACKOFF_MAX, _BACKOFF_INITIAL * 2 ** min(self.failures - 2, 30))
        self.next_at = now + delay

    def view(self, now: float) -> dict[str, Any]:
        return {
            "failures": self.failures,
            "crashloop": self.failures >= _CRASHLOOP_AFTER,
            "retry_in": max(0, math.ceil(self.next_at - now)),
            "uptime": (now - self.started_at) if self.started_at else None,
        }


def _cloudflared_release_pin(asset: str) -> tuple[str, str]:
    """Return (download_url, sha256) of *asset* in the latest cloudflared release, or ("", "") if unavailable."""
    req = urllib.request.Request(
        _CF_RELEASE_API,
        headers={"Accept": "application/vnd.github+json", "User-Agent": "AgentDock-Desktop"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0, context=ssl.create_default_context()) as resp:
            rel = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        return "", ""
    for item in rel.get("assets") or []:
        if item.get("name") != asset:
            continue
        digest = str(item.get("digest") or "")
        sha = digest[7:] if digest.startswith("sha256:") else ""
        if not sha:  # older API responses: checksums are listed in the release notes as "<asset>: <hex>"
            m = re.search(rf"^{re.escape(asset)}:\s*([0-9a-fA-F]{{64}})\s*$", str(rel.get("body") or ""), re.M)
            sha = m.group(1) if m else ""
        return str(item.get("browser_download_url") or ""), sha.lower()
    return "", ""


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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _gateway_ok(code: int, data: dict) -> bool:
    return code == 200 and data.get("service") == "agentdock-mcp" and data.get("ok") is True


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
    health = url.endswith("/healthz")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), *([_NoRedirect()] if health else []))
    try:
        req = urllib.request.Request(url, headers=headers or {}, method="GET")
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(8193 if health else -1)
            if health and len(raw) > 8192:
                raise ValueError("健康响应过大")
            raw = raw.decode("utf-8", errors="replace")
            ms = round((time.perf_counter() - t0) * 1000, 1)
            data = json.loads(raw) if raw.strip().startswith("{") else {"raw": raw}
            return resp.status, data, ms
    except urllib.error.HTTPError as e:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return e.code, {"error": str(e)}, ms
    except Exception as e:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return 0, {"error": str(e)}, ms


def _probe_public_healthz(url: str, timeout: float = 4.5) -> tuple[int, float, str]:
    """Require the gateway's response, not a redirect or generic HTTP success page.

    When system DNS resolves the public host to a Clash/Mihomo FakeIP (198.18.0.0/15),
    resolve a real public IPv4 via DoH and probe it directly with TLS SNI so TUN/FakeIP
    routing does not cause false-negative health alerts.
    """
    base = url.rstrip("/")
    parsed = urllib.parse.urlparse(base)
    host = parsed.hostname or ""
    port = parsed.port or (80 if parsed.scheme == "http" else 443)
    if parsed.scheme == "https" and host and host_resolves_fakeip(host, port):
        ips = resolve_public_ipv4_doh(host, timeout=min(3.0, timeout))
        if ips:
            path = (parsed.path.rstrip("/") or "") + "/_agentdock/healthz"
            code, data, ms = probe_https_direct_ip(
                ips[0], host, port, path, timeout=timeout, headers={"Cache-Control": "no-cache"},
            )
            if _gateway_ok(code, data):
                return code, ms, ""
            return code, ms, str(data.get("error") or "未收到 AgentDock 网关的健康响应")[:160]

    code, data, ms = _http_get_json(base + "/_agentdock/healthz", timeout=timeout,
                                    headers={"Cache-Control": "no-cache"})
    if _gateway_ok(code, data):
        return code, ms, ""
    return code, ms, str(data.get("error") or "未收到 AgentDock 网关的健康响应")[:160]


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


_OPTIONAL_LEGACY_ENV_KEYS = frozenset({
    "AGENTDOCK_SENSITIVE_READ_GUARD",
    "AGENTDOCK_SENSITIVE_READ_ALLOW",
    "AGENTDOCK_PRIVACY_MASK",
    "AGENTDOCK_PRIVACY_MASK_PERSONAL",
    "AGENTDOCK_PRIVACY_MASK_UNMASK",
    "AGENTDOCK_PRIVACY_MASK_WORDS",
    "AGENTDOCK_PRIVACY_MASK_ALLOW",
    "AGENTDOCK_TOOLS_DISABLE",
})


def sync_legacy_env(cfg: AgentDockConfig) -> Optional[pathlib.Path]:
    """Update managed AGENTDOCK_* keys inside ~/.config/agentdock/env in-place if systemd backend is used."""
    env_file = get_config_dir() / "env"
    if not env_file.is_file():
        return None
    updates = agentdock_env_vars(cfg, include_sandbox=False)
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
            if k in _OPTIONAL_LEGACY_ENV_KEYS:
                out.append(f"{k}=")
                seen.add(k)
                continue
        out.append(line)
    for k, v in updates.items():
        if k not in seen and v != "":
            out.append(f"{k}={v}")
    return write_private_file(env_file, "\n".join(out) + "\n")


def _serialized(method):
    """Single writer for service lifecycle. Never hold the log reader lock across a wait."""
    @functools.wraps(method)
    def run(self, *args, **kwargs):
        with self.control_lock:
            return method(self, *args, **kwargs)
    return run


class AgentDockSupervisor:
    """Manages AgentDock server & cloudflared tunnel across Windows and Linux."""

    def __init__(
        self,
        cfg: AgentDockConfig,
        on_alert: Optional[AlertCallback] = None,
        enable_watchdog_loop: bool = True,
        desktop_port: Optional[int] = None,
    ) -> None:
        self.cfg = self.saved_cfg = cfg
        self.control_lock = threading.RLock()
        self._instance = ""
        self._generation = self._saved_generation = 1
        self._applied_generation = 0
        self._tools_state_unverified = False
        self.desktop_port = desktop_port or cfg.ctrl_port
        self._all_logs: collections.deque[str] = collections.deque(maxlen=1600)
        self._lock = threading.RLock()
        self._on_alert = on_alert
        self._server_proc: Optional[subprocess.Popen] = None
        self._tunnel_proc: Optional[subprocess.Popen] = None
        self._jobs: dict[str, ChildJobHandle] = {}
        self._metrics_port: int = 20241
        self._live_quick_url: str = ""
        self._conn_meta: dict[int, dict[str, str]] = {}
        self._wanted_running: bool = False
        self._stop_event = threading.Event()
        self._wake = threading.Event()
        self._changed = threading.Condition(self._lock)
        self._version = 0
        self._status_fp: tuple = ()
        self._restart = {"server": _Restarter(), "tunnel": _Restarter()}
        self._conditions: dict[str, dict[str, Any]] = {}
        self._red_streak = 0
        self._incident = False
        self._edge_lost_since: Optional[float] = None
        self._cf_storm = CancelStormTracker()
        self._storm_rebuild_pending = False
        self._clash_last = ""
        self._jsonl_cache: dict[pathlib.Path, tuple[tuple[int, int], list]] = {}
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

    @staticmethod
    def _same_disabled_tools(live: list[str], target: list[str], known: Optional[list[str]] = None) -> bool:
        target_set = {str(x).strip() for x in target if str(x).strip()}
        if known:
            target_set &= {str(x).strip() for x in known if str(x).strip()}
        live_set = {str(x).strip() for x in live if str(x).strip()}
        return live_set == target_set

    @property
    def tools_state_unverified(self) -> bool:
        with self._lock:
            return self._tools_state_unverified

    @_serialized
    def update_config(self, cfg: AgentDockConfig) -> None:
        with self._lock:
            if self.saved_cfg == cfg:
                self._pub_cache = None
                return
            self.saved_cfg = cfg
            self._saved_generation += 1
            changed = set(differences(self.cfg, cfg))
            if not changed - IMMEDIATE - DESKTOP and not self._tools_state_unverified:
                verified = self._applied_generation == self._generation
                self.cfg = cfg
                self._generation = self._saved_generation
                self._applied_generation = self._generation if verified else 0
            elif changed & IMMEDIATE:
                # Desktop preferences take effect even while a gateway change is pending.
                self.cfg = dataclasses.replace(self.cfg, **{k: getattr(cfg, k) for k in changed & IMMEDIATE})
            if not (self._wanted_running or self._server_proc or self._tunnel_proc or self.backend() == "systemd"):
                self._adopt_saved()
            self._pub_cache = None
        self._notify_change()

    @_serialized
    def adopt_hot_reloaded_tools(self, cfg: AgentDockConfig) -> None:
        """Sync running config & applied generation after a live /_agentdock/reload_tools succeeds."""
        with self._lock:
            self.cfg = dataclasses.replace(self.cfg, tools_disable=list(cfg.tools_disable))
            self._tools_state_unverified = False
            if not (set(differences(self.cfg, self.saved_cfg)) - IMMEDIATE - DESKTOP):
                self._generation = self._saved_generation
                self._applied_generation = self._generation
        self._notify_change()

    @_serialized
    def mark_tools_state_unverified(self) -> None:
        """Mark live tool switches as unverified after an ambiguous/lost-receipt hot-reload."""
        with self._lock:
            self._tools_state_unverified = True
            self._applied_generation = 0
        self._notify_change()

    def _adopt_saved(self) -> None:
        with self._lock:
            self.cfg = self.saved_cfg
            self._generation = self._saved_generation
            self._applied_generation = 0
            self._tools_state_unverified = False
            self._conditions.clear()
            self._pub_cache = None
            self._live_quick_url = ""

    def _public_base(self) -> str:
        if self.cfg.tunnel_mode == "off":
            return ""
        if self.cfg.tunnel_mode == "quick":
            return self._live_quick_url
        return public_base_url(self.cfg.public_domain)

    def review_endpoints(self, token: str) -> dict[str, str]:
        with self._lock:
            base = self._public_base()
            return {"local": f"http://127.0.0.1:{self.cfg.port}/{token}/mcp",
                    "public": f"{base.rstrip('/')}/{token}/mcp" if base else ""}

    def reveal_endpoints(self) -> dict[str, str]:
        with self._lock:
            base, secret = self._public_base(), self.cfg.secret
            return {
                "secret": secret,
                "local_mcp": self.cfg.mcp_local_url() if secret else "",
                "public_mcp": f"{base.rstrip('/')}/{secret}/mcp" if base and secret else "",
            }

    def get_masking_stats(self) -> dict[str, Any]:
        code, data, _ = _http_get_json(f"http://127.0.0.1:{self.cfg.port}/_agentdock/masking_stats", timeout=1.5)
        if code == 200 and isinstance(data, dict) and data.get("ok"):
            return data
        return {
            "ok": False,
            "enabled": bool(self.cfg.privacy_mask_enabled),
            "personal": bool(self.cfg.privacy_mask_personal),
            "unmask_inbound": bool(self.cfg.privacy_mask_unmask_inbound),
            "vault_entries": 0,
            "total_hits": 0,
            "total_unmasks": 0,
            "by_kind": {},
            "recent": [],
        }

    def live_managed_server_instance(self) -> str:
        """Return the active instance token iff a managed server process is currently alive."""
        if self.backend() != "managed":
            return ""
        with self._lock:
            if not self._wanted_running or not self._instance:
                return ""
            if self._server_proc is None or self._server_proc.poll() is not None:
                return ""
            return self._instance

    def query_live_disabled_tools(self, expected_instance: str = "") -> dict[str, Any]:
        """Read the live disabled tool set from the active managed server instance."""
        with self._lock:
            proc_alive = bool(self._server_proc is not None and self._server_proc.poll() is None)
            inst = self._instance if (self._wanted_running and proc_alive and self.backend() == "managed") else ""
            port = self.cfg.port
        if not inst:
            return {"ok": False, "error": "托管网关未运行"}
        if expected_instance and not hmac.compare_digest(inst, expected_instance):
            return {"ok": False, "error": "托管网关实例已更换"}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/_agentdock/reload_tools",
            headers={"X-AgentDock-Instance": inst},
            method="GET",
        )
        try:
            with opener.open(req, timeout=1.5) as resp:
                raw = resp.read(16384).decode("utf-8", errors="replace")
                data = json.loads(raw) if raw.strip().startswith("{") else {"ok": False}
                if isinstance(data, dict) and data.get("ok") and isinstance(data.get("disabled"), list):
                    return data
                return {"ok": False, "error": "invalid tools state response"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    @_serialized
    def reconcile_live_tools(self, expected_instance: str = "") -> dict[str, Any]:
        """Reconcile controller running tool state against the live managed server.

        Returns status in {'applied', 'not_applied', 'unknown'}.
        """
        try:
            res = self.query_live_disabled_tools(expected_instance=expected_instance)
        except TypeError:
            res = self.query_live_disabled_tools()
        except Exception as exc:
            res = {"ok": False, "error": str(exc)}
        if not isinstance(res, dict) or not res.get("ok") or not isinstance(res.get("disabled"), list):
            return {
                "ok": False,
                "status": "unknown",
                "error": str(res.get("error") if isinstance(res, dict) else "unable to query live tools"),
            }
        live_disabled = [str(x).strip() for x in res["disabled"] if str(x).strip()]
        known_raw = res.get("known_tools")
        known = [str(x).strip() for x in known_raw if str(x).strip()] if isinstance(known_raw, list) else None
        with self._lock:
            matched_saved = self._same_disabled_tools(live_disabled, self.saved_cfg.tools_disable, known)
            if matched_saved:
                self.cfg = dataclasses.replace(self.cfg, tools_disable=list(self.saved_cfg.tools_disable))
                self._tools_state_unverified = False
                if not (set(differences(self.cfg, self.saved_cfg)) - IMMEDIATE - DESKTOP):
                    self._generation = self._saved_generation
                    self._applied_generation = self._generation
                status = "applied"
            else:
                self.cfg = dataclasses.replace(self.cfg, tools_disable=list(live_disabled))
                self._tools_state_unverified = False
                if self._generation == self._saved_generation:
                    self._saved_generation += 1
                self._applied_generation = 0
                status = "not_applied"
        self._notify_change()
        return {"ok": True, "status": status, "disabled": live_disabled}

    def reload_tools(self, disabled: list[str], expected_instance: str = "") -> dict[str, Any]:
        """Hot-toggle disabled MCP tools on a live managed server (notifies stateful SSE clients)."""
        with self._lock:
            proc_alive = bool(self._server_proc is not None and self._server_proc.poll() is None)
            inst = self._instance if (self._wanted_running and proc_alive and self.backend() == "managed") else ""
            port = self.cfg.port
        if not inst:
            return {"ok": False, "error": "托管网关未运行，无法热切换工具开关"}
        if expected_instance and not hmac.compare_digest(inst, expected_instance):
            return {"ok": False, "error": "托管网关实例已更换，请刷新后重试"}
        payload = json.dumps({"disabled": list(disabled)}).encode("utf-8")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/_agentdock/reload_tools",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-AgentDock-Instance": inst,
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=2.5) as resp:
                raw = resp.read(16384).decode("utf-8", errors="replace")
                data = json.loads(raw) if raw.strip().startswith("{") else {"ok": False}
                return data if isinstance(data, dict) else {"ok": False}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def backend(self) -> str:
        return resolve_runtime_backend(self.cfg)

    @property
    def wanted_running(self) -> bool:
        return self._wanted_running

    @property
    def closed(self) -> bool:
        return self._stop_event.is_set()

    @property
    def status_version(self) -> int:
        return self._version

    def _notify_change(self) -> None:
        with self._changed:
            self._version += 1
            self._changed.notify_all()

    def wait_change(self, version: int, timeout: float) -> int:
        """Block until the status version differs from *version* (or *timeout*); returns the current version."""
        with self._changed:
            self._changed.wait_for(lambda: self._version != version or self._stop_event.is_set(), timeout)
            return self._version

    def _redact_text(self, text: str) -> str:
        out = re.sub(r"adg_[a-zA-Z0-9_-]{43}", "[REDACTED]", text)
        # A rotation can extend the old secret while it is still in use.
        credentials = {v for cfg in (self.cfg, self.saved_cfg)
                       for v in (cfg.secret, cfg.tunnel_token) if v}
        for value in sorted(credentials, key=len, reverse=True):
            out = out.replace(value, "[REDACTED]")
        out = re.sub(r"/[^/\s]+/(mcp|healthz)(?=[/?#\s\"'\])]|$)", r"/[REDACTED]/\1", out)
        out = re.sub(r"/(dl|img)/[A-Za-z0-9_-]+", r"/\1/[REDACTED]", out)
        out = re.sub(r'''(?i)((?:--token|TUNNEL_TOKEN|AGENTDOCK_SECRET|PASSWORD)(?:=|\s+)["']?)[^\s"']+''',
                     r"\1[REDACTED]", out)
        return out

    def _emit_log(self, source: str, line: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        msg = f"[{stamp}] {self._redact_text(line.rstrip())}"
        with self._lock:
            dq = self._logs.setdefault(source, collections.deque(maxlen=400))
            dq.append(msg)
            self._all_logs.append(f"[{source}] {msg}")

    def _alert(self, level: str, title: str, message: str) -> None:
        self._emit_log("watchdog", f"[{level.upper()}] {title}: {message}")
        if self._on_alert is not None:
            try:
                self._on_alert(level, self._redact_text(title), self._redact_text(message))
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
                            if self._tunnel_proc is proc and self.cfg.tunnel_mode == "quick":
                                self._live_quick_url = m.group(0)
                    cm = _REG_CONN_RE.search(text)
                    if cm:
                        with self._lock:
                            if self._tunnel_proc is not proc:
                                continue
                            self._conn_meta[int(cm.group("idx"))] = {
                                "ip": cm.group("ip"),
                                "location": cm.group("loc"),
                                "protocol": cm.group("proto"),
                                "connected_at": cm.group("ts") or time.strftime("%H:%M:%S"),
                            }
                    now_mono = time.monotonic()
                    if self._cf_storm.observe(text, now_mono):
                        is_named = False
                        with self._lock:
                            if self._tunnel_proc is proc:
                                is_named = self.cfg.tunnel_mode in ("named_token", "named_config")
                                if is_named and self._cf_storm.can_rebuild(now_mono):
                                    self._storm_rebuild_pending = True
                        if is_named:
                            if self._cf_storm.can_rebuild(now_mono):
                                self._emit_log("watchdog", "detected cloudflared context-canceled storm; scheduling tunnel rebuild")
                                self._wake.set()
                            else:
                                self._emit_log("watchdog", "detected cloudflared cancel storm, but hourly rebuild cap reached")
                        else:
                            self._alert(
                                "warn",
                                "Cloudflare 临时隧道疑似半开卡死",
                                "检测到连续 context canceled 代理风暴；为避免更换临时域名未自动重启，可手动重启隧道或切换代理节点。",
                            )
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass
        # Output EOF means the process is exiting: wake the reconcile loop instead of waiting for its next tick.
        try:
            proc.wait(timeout=5.0)
        except Exception:
            pass
        self._wake.set()

    def _start_managed_server(self) -> tuple[bool, str]:
        with self._lock:
            if self._server_proc is not None and self._server_proc.poll() is None:
                return True, f"server already running (pid={self._server_proc.pid})"
            srv_path = server_script_path()
            if not srv_path.is_file():
                return False, f"server script not found: {srv_path}"
            env = build_server_env(self.cfg)
            self._instance = env["AGENTDOCK_INSTANCE"] = secrets.token_hex(16)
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
            old_job = self._jobs.pop("_server_proc", None)
            if old_job is not None:
                old_job.close()
            job, job_err = bind_child_job_with_error(pid, allow_breakaway=True)
            self._jobs["_server_proc"] = job
            self._restart["server"].record_start(time.monotonic())
            self._tools_state_unverified = False
            threading.Thread(target=self._pump_output, args=(self._server_proc, "server"), daemon=True).start()
        if job_err:
            self._emit_log("watchdog", f"warning: Windows Job Object bind failed for server pid={pid}: {job_err}")
        self._emit_log("watchdog", f"started managed agentdock-server (pid={pid}, port={self.cfg.port})")
        return True, f"started server pid={pid}"

    def _build_tunnel_argv(self, cf_bin: pathlib.Path, protocol: str) -> list[str]:
        mode = self.cfg.tunnel_mode
        metrics_port = _find_free_port(20241)
        self._metrics_port = metrics_port
        common = ["--metrics", f"127.0.0.1:{metrics_port}", "--no-autoupdate", "--grace-period", "3s"]
        if IS_LINUX and protocol == "http2" and mode in ("named_config", "named_token"):
            common.extend(edge_args(get_config_dir() / "tunnel-routes.json"))
        if mode == "named_token":
            return [
                str(cf_bin), "tunnel", *common,
                "--protocol", protocol, "--edge-ip-version", "4",
                "run",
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
            try:
                argv = self._build_tunnel_argv(cf, proto)
            except (OSError, ValueError, KeyError, TypeError):
                return False, "隧道转发配置 tunnel-routes.json 无效或不可读"
            env = os.environ.copy()
            for name in ("TUNNEL_TOKEN", "AGENTDOCK_SECRET", "AGENTDOCK_TUNNEL_TOKEN", "AGENTDOCK_INSTANCE",
                         "AGENTDOCK_X5_PASSWORD", "AGENTDOCK_SSH_PASSWORD"):
                env.pop(name, None)
            if self.cfg.tunnel_mode == "named_token":
                env["TUNNEL_TOKEN"] = self.cfg.tunnel_token
            self._tunnel_proc = subprocess.Popen(
                argv, env=env,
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
            old_job = self._jobs.pop("_tunnel_proc", None)
            if old_job is not None:
                old_job.close()
            job, job_err = bind_child_job_with_error(pid, allow_breakaway=False)
            self._jobs["_tunnel_proc"] = job
            self._restart["tunnel"].record_start(time.monotonic())
            threading.Thread(target=self._pump_output, args=(self._tunnel_proc, "tunnel"), daemon=True).start()
        if job_err:
            self._emit_log("watchdog", f"warning: Windows Job Object bind failed for tunnel pid={pid}: {job_err}")
        self._emit_log("watchdog", f"started managed cloudflared (pid={pid}, mode={self.cfg.tunnel_mode}, proto={proto})")
        return True, f"started tunnel pid={pid}"

    def _stop_managed_proc(self, attr: str) -> None:
        with self._lock:
            proc: Optional[subprocess.Popen] = getattr(self, attr)
            job: Optional[ChildJobHandle] = self._jobs.get(attr)
        if proc is None:
            return
        try:
            if proc.poll() is None:
                if IS_WINDOWS and attr == "_server_proc" and job is not None and job.active:
                    # Graceful single-process stop + Job Object close preserves breakaway run_background tasks,
                    # whereas `taskkill /T` would walk parent-PID chains and terminate them too.
                    kill_single_process(proc.pid, force=False)
                    try:
                        proc.wait(timeout=3.5)
                    except subprocess.TimeoutExpired:
                        pass
                    job.close()
                    if proc.poll() is None:
                        try:
                            proc.wait(timeout=2.0)
                        except subprocess.TimeoutExpired:
                            kill_single_process(proc.pid, force=True)
                            try:
                                proc.wait(timeout=2.0)
                            except Exception:
                                pass
                else:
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
            if proc.poll() is None:
                raise RuntimeError(f"进程 {proc.pid} 未确认停止，保留进程记录")
            with self._lock:
                if getattr(self, attr) is proc:
                    setattr(self, attr, None)
                    job = self._jobs.pop(attr, None)
                    if job is not None:
                        job.close()
                    if attr == "_tunnel_proc":
                        self._live_quick_url = ""
                        self._conn_meta.clear()
                    else:
                        self._applied_generation = 0
                        self._tools_state_unverified = False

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

    def _wait_server_ready(self, timeout_sec: float = 12.0, check_proc: bool = True) -> bool:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if check_proc:
                with self._lock:
                    proc = self._server_proc
                if proc is not None and proc.poll() is not None:
                    return False
            code, data, _ = _http_get_json(f"http://127.0.0.1:{self.cfg.port}/healthz", timeout=0.6)
            if _gateway_ok(code, data):
                if not check_proc or (self._instance and data.get("instance") == self._instance):
                    # systemd health alone does not attest to the loaded configuration.
                    if check_proc:
                        self._applied_generation = self._generation
                    return True
            time.sleep(0.15)
        return False

    @_serialized
    def start_all(self) -> dict[str, Any]:
        if self.closed:
            return {"ok": False, "detail": "控制器已关闭"}
        if self._generation != self._saved_generation:
            stopped = self.stop_all()
            if not stopped["ok"]:
                return stopped
            self._adopt_saved()
        self._wanted_running = True
        with self._lock:
            self._pub_cache = None
            for r in self._restart.values():
                r.reset()
        self._notify_change()
        if self.backend() == "systemd":
            rc1, out1 = self._systemctl("start", "agentdock-server.service")
            rc2, out2 = self._systemctl("stop" if self.cfg.tunnel_mode == "off" else "start", "agentdock-tunnel.service")
            self._systemctl("start", "agentdock-watchdog.timer")
            ready = self._wait_server_ready(4.0, check_proc=False) if rc1 == 0 else False
            ok = (rc1 == 0 and rc2 == 0 and ready)
            self._emit_log("watchdog", f"systemd start_all ok={ok} ready={ready} ({out1}; {out2})")
            return {"ok": ok, "backend": "systemd", "ready": ready, "detail": f"{out1} {out2}".strip()}

        ok1, msg1 = self._start_managed_server()
        ok2, msg2 = self._start_managed_tunnel()
        ready = self._wait_server_ready(12.0, check_proc=True) if ok1 else False
        detail = f"{msg1}; {msg2}" + ("" if ready or not ok1 else "; server healthz pending/failed")
        return {"ok": ok1 and ok2 and ready, "backend": "managed", "ready": ready, "detail": detail}

    @_serialized
    def stop_all(self) -> dict[str, Any]:
        self._wanted_running = False
        with self._lock:
            self._pub_cache = None
            self._red_streak = 0
            self._incident = False
        self._notify_change()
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

    @_serialized
    def restart_server(self) -> dict[str, Any]:
        if self.closed:
            return {"ok": False, "detail": "控制器已关闭"}
        with self._lock:
            self._pub_cache = None
            self._restart["server"].reset()
        self._notify_change()
        if self.backend() == "systemd":
            rc, out = self._systemctl("restart", "agentdock-server.service", timeout=20.0)
            ready = self._wait_server_ready(4.0, check_proc=False) if rc == 0 else False
            self._emit_log("watchdog", f"systemd restart server rc={rc} ready={ready}")
            return {"ok": rc == 0 and ready, "backend": "systemd", "ready": ready, "detail": out or "restarted"}
        self._stop_managed_proc("_server_proc")
        ok, msg = self._start_managed_server()
        ready = self._wait_server_ready(12.0, check_proc=True) if ok else False
        return {"ok": ok and ready, "backend": "managed", "ready": ready, "detail": msg}

    @_serialized
    def restart_tunnel(self) -> dict[str, Any]:
        if self.closed:
            return {"ok": False, "detail": "控制器已关闭"}
        if self.cfg.tunnel_mode == "off":
            return {"ok": False, "detail": "公网隧道已关闭"}
        with self._lock:
            self._pub_cache = None
            self._restart["tunnel"].reset()
        self._notify_change()
        if self.backend() == "systemd":
            rc, out = self._systemctl("restart", "agentdock-tunnel.service", timeout=20.0)
            self._emit_log("watchdog", f"systemd restart tunnel rc={rc}")
            return {"ok": rc == 0, "backend": "systemd", "detail": out or "restarted"}
        self._stop_managed_proc("_tunnel_proc")
        ok, msg = self._start_managed_tunnel()
        return {"ok": ok, "backend": "managed", "detail": msg}

    @_serialized
    def restart_all(self) -> dict[str, Any]:
        if self.closed:
            return {"ok": False, "detail": "控制器已关闭"}
        if self._generation != self._saved_generation:
            return self.start_all()
        with self._lock:
            self._pub_cache = None
        if self.backend() == "systemd":
            rc1, out1 = self._systemctl("restart", "agentdock-server.service", timeout=20.0)
            rc2, out2 = self._systemctl("stop" if self.cfg.tunnel_mode == "off" else "restart", "agentdock-tunnel.service", timeout=20.0)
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

    def _resolve_clash_endpoint(self) -> tuple[Optional[str], dict[str, Any]]:
        """First Clash API candidate that answers /proxies, plus that response (reused by the caller).
        The last working endpoint is tried first, so dead candidates do not cost a timeout every probe."""
        cands = _clash_api_candidates(self.cfg.clash_api)
        if self._clash_last in cands:
            cands.remove(self._clash_last)
            cands.insert(0, self._clash_last)
        for cand in cands:
            if cand.startswith("unix://"):
                sock = cand[7:]
                st, data, _ = _http_get_json(f"unix://{sock}|/proxies", timeout=1.0)
            else:
                st, data, _ = _http_get_json(f"{cand.rstrip('/')}/proxies", timeout=1.0)
            if st == 200 and "proxies" in data:
                self._clash_last = cand
                return cand, data
        return None, {}

    def _probe_clash(self) -> dict[str, Any]:
        if not self.cfg.clash_enabled:
            return {"enabled": False, "reachable": False, "api": "", "group": "", "current": "", "nodes": []}
        endpoint, data = self._resolve_clash_endpoint()
        if not endpoint:
            return {"enabled": True, "reachable": False, "api": self.cfg.clash_api, "group": self.cfg.clash_group, "current": "", "nodes": []}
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
    def _activity_rule(record: dict) -> str:
        rule = record.get("rule")
        return rule if rule in ("B0", "SENSITIVE", "rm", "netguard", "guard") else ""

    @staticmethod
    def _activity_args(record: dict) -> dict:
        args = record.get("args")
        if not isinstance(args, dict):
            return {}
        allowed = {"count", "limit", "timeout", "dry_run", "depth", "parallel", "max_results", "max_chars",
                   "offset", "context", "files_only", "detach_after", "download_link", "replace_all", "lines"}
        return {k: v for k, v in args.items() if k in allowed and type(v) in (int, float, bool)}

    @staticmethod
    def _summarize_args(tool: str, args: dict) -> str:
        if args.get("dry_run"):
            return "预演"
        if args.get("count"):
            return f"{args['count']} 条命令"
        return tool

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
                        "summary": str(ac.get("tool", "") or ""),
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
                    args_obj = self._activity_args(rc)
                    live_recent_calls.append({
                        "id": str(rc.get("id", "") or ""),
                        "ts": ts_val,
                        "time_str": time.strftime("%H:%M:%S", time.localtime(ts_val)) if ts_val > 0 else "-",
                        "tool": tool_name,
                        "ok": bool(rc.get("ok", True)),
                        "duration_ms": int(rc.get("duration_ms", 0) or 0),
                        "platform": _plat_of(ua),
                        "summary": self._summarize_args(tool_name, args_obj),
                        "args": {str(k): self._redact_text(str(v)) for k, v in args_obj.items()},
                        "code": str(rc.get("code", "") or ""),
                        "rule": self._activity_rule(rc),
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

        for p in sorted(jsonl_files):
            for ua, ts_val, tool, rec in self._jsonl_records(p):
                cid = classify_mcp_client(ua)["id"]
                # Avoid double-counting calls already counted live from /clients if same timestamp window
                add_calls = 0 if cid in live_seen_keys else 1
                _merge(ua, "", "", ts_val, add_calls, tool, False)
                if tool not in skip_tools and ts_val > 0:
                    # Rows are built (and secrets redacted) only for the few that reach tool_history below.
                    jsonl_calls.append({"ts": ts_val, "_src": (ua, tool, rec)})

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
                ua, tool, rec = jc["_src"]
                ts_val = jc["ts"]
                args_obj = self._activity_args(rec)
                tool_history.append({
                    "id": rec.get("id") or f"jsonl-{int(ts_val * 1000)}-{tool}",
                    "ts": ts_val,
                    "time_str": time.strftime("%H:%M:%S", time.localtime(ts_val)),
                    "tool": tool,
                    "ok": bool(rec.get("ok", True)),
                    "duration_ms": int(rec.get("duration_ms", 0) or 0),
                    "platform": _plat_of(ua),
                    "summary": self._redact_text(self._summarize_args(tool, args_obj)),
                    "args": {str(k): self._redact_text(str(v)) for k, v in args_obj.items()},
                    "code": str(rec.get("code", "") or ""),
                    "rule": self._activity_rule(rec),
                })
        tool_history.sort(key=lambda x: x["ts"], reverse=True)
        return result, active_calls, tool_history[:40]

    def _jsonl_records(self, path: pathlib.Path) -> list[tuple[str, float, str, dict[str, Any]]]:
        """Parsed (client, ts, tool, record) rows from the last 256 KB of one call log.

        Cached by (size, mtime): older days' files never change, so each status probe re-parses at most
        the file that is currently being written."""
        try:
            st = path.stat()
        except OSError:
            return []
        key = (st.st_size, st.st_mtime_ns)
        cache = self._jsonl_cache.get(path)
        if cache is not None and cache[0] == key:
            return cache[1]
        try:
            with open(path, "rb") as fh:
                if st.st_size > 262144:
                    fh.seek(st.st_size - 262144)
                    fh.readline()
                raw_lines = fh.read().decode("utf-8", errors="ignore").splitlines()
        except OSError:
            return []
        rows: list[tuple[str, float, str, dict[str, Any]]] = []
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
            rows.append((ua, ts_val, str(rec.get("tool", "") or ""), rec))
        if len(self._jsonl_cache) > 16:
            self._jsonl_cache.clear()
        self._jsonl_cache[path] = (key, rows)
        return rows

    def probe_status(
        self,
        include_public: bool = True,
        include_clash: bool = True,
        public_max_age: float = 0.0,
        include_activity: bool = True,
    ) -> dict[str, Any]:
        backend = self.backend()
        local_code, local_data, local_ms = _http_get_json(f"http://127.0.0.1:{self.cfg.port}/healthz", timeout=0.8)
        local_ok = _gateway_ok(local_code, local_data)
        proc_alive = False

        if backend == "systemd":
            srv_rc, _ = self._systemctl("is-active", "--quiet", "agentdock-server.service")
            tun_rc, _ = self._systemctl("is-active", "--quiet", "agentdock-tunnel.service")
            wd_rc, _ = self._systemctl("is-active", "--quiet", "agentdock-watchdog.timer")
            srv_running = (srv_rc == 0)
            tun_running = (tun_rc == 0)
            wd_running = (wd_rc == 0)
            srv_pid = local_data.get("pid") if local_ok else None
        else:
            need_tools_reconcile = ""
            with self._lock:
                proc_alive = bool(self._server_proc and self._server_proc.poll() is None)
                srv_running = proc_alive or local_ok
                if self._instance:
                    local_ok = bool(proc_alive and local_ok and local_data.get("instance") == self._instance)
                    srv_running = proc_alive
                    if local_ok:
                        if self._tools_state_unverified:
                            need_tools_reconcile = self._instance
                        else:
                            self._applied_generation = self._generation
                tun_running = bool(self._tunnel_proc and self._tunnel_proc.poll() is None)
                srv_pid = self._server_proc.pid if proc_alive else local_data.get("pid")
                wd_running = True
            if need_tools_reconcile:
                self.reconcile_live_tools(expected_instance=need_tools_reconcile)

        ready_conns, tunnel_conns = self._probe_cloudflared_metrics() if tun_running else (None, [])
        with self._lock:
            pub_base = self._public_base()
            generation = self._generation

        pub_code = 0
        pub_ms = 0.0
        pub_err = ""
        pub_ok = False
        pub_fresh = False
        pub_probe_ts = 0.0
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
                        ttl = public_max_age if c_res[0] == 200 and not c_res[2] else min(public_max_age, 15.0)
                        if c_base == pub_base and (time.monotonic() - c_ts) < ttl:
                            pub_code, pub_ms, pub_err = c_res
                            pub_ok = pub_code == 200 and not pub_err
                            pub_probe_ts = c_ts
                            cached_hit = True
            if not cached_hit:
                pub_code, pub_ms, pub_err = _probe_public_healthz(pub_base, timeout=4.0)
                pub_ok = pub_code == 200 and not pub_err
                pub_fresh = True
                pub_probe_ts = time.monotonic()
                with self._lock:
                    if generation == self._generation:
                        self._pub_cache = (pub_probe_ts, pub_base, (pub_code, pub_ms, pub_err))

        clash_info = self._probe_clash() if include_clash else {"enabled": self.cfg.clash_enabled, "reachable": False, "group": "", "current": "", "nodes": []}
        if include_activity:
            connected_clients, active_calls, tool_history = self._probe_activity(local_ok=local_ok)
        else:
            connected_clients, active_calls, tool_history = [], [], []
        cf_installed = find_cloudflared() is not None
        now = time.monotonic()
        with self._lock:
            rs = self._restart["server"].view(now)
            rt = self._restart["tunnel"].view(now)

        conditions, overall, headline = self._assess({
            "backend": backend, "local_ok": local_ok, "local_ms": local_ms, "proc_alive": proc_alive,
            "srv_running": srv_running, "tun_running": tun_running, "ready_conns": ready_conns,
            "pub_base": pub_base, "pub_ok": pub_ok, "pub_code": pub_code, "pub_ms": pub_ms, "pub_err": pub_err,
            "include_public": include_public, "clash": clash_info if include_clash else None,
            "cf_installed": cf_installed, "rs": rs, "rt": rt,
        })

        sec = "[REDACTED]" if self.cfg.secret else ""
        live_mcp_url = f"{pub_base.rstrip('/')}/{sec}/mcp" if (pub_base and sec) else ""
        local_mcp_url = f"http://127.0.0.1:{self.cfg.port}/{sec}/mcp" if sec else ""
        recovery = []
        if backend == "managed" and self._wanted_running and self.cfg.onboarding_completed:
            for component, counters, running in (("server", rs, proc_alive), ("tunnel", rt, tun_running)):
                if component == "tunnel" and self.cfg.tunnel_mode == "off":
                    continue
                if not running and counters["failures"]:
                    recovery.append({"component": component, "attempt": counters["failures"],
                                     "retry_in": counters["retry_in"], "crashloop": counters["crashloop"]})
        tools_unverified = self.tools_state_unverified
        pending = self._generation != self._saved_generation or tools_unverified
        verified = local_ok and not tools_unverified and self._applied_generation == self._generation
        phase = ("unverified" if tools_unverified and local_ok else
                 "pending" if self._generation != self._saved_generation else
                 "applied" if verified else
                 "unverified" if local_ok else "starting" if self._wanted_running or srv_running else "stopped")
        snap = {
            "sampled_at": time.time(),
            "configuration": {
                "saved": self._saved_generation,
                "running": (self._applied_generation or None) if local_ok and not tools_unverified else None,
                "pending": pending,
                "tools_unverified": tools_unverified,
                "phase": phase,
                "desktop_pending": self.desktop_port != self.saved_cfg.ctrl_port,
                "roots": self.cfg.roots,
                "guard_mode": self.cfg.guard_mode,
                "no_confirm": local_data.get("no_confirm") if local_ok else None,
                "sandbox": self.cfg.sandbox,
            },
            "overall": overall,
            "headline": headline,
            "backend": backend,
            "onboarding_completed": self.cfg.onboarding_completed,
            "cloudflared_installed": cf_installed,
            "conditions": conditions,
            "server": {
                "running": srv_running,
                "pid": srv_pid,
                "uptime_sec": local_data.get("uptime_sec"),
                "local_ok": local_ok,
                "local_code": local_code,
                "latency_ms": local_ms,
                "port": self.cfg.port,
                "restarts": rs["failures"],
                "retry_in_sec": rs["retry_in"],
            },
            "tunnel": {
                "running": tun_running,
                "mode": self.cfg.tunnel_mode,
                "protocol": self.cfg.tunnel_protocol,
                "ready_connections": ready_conns,
                "connections": tunnel_conns,
                "public_base": pub_base,
                "public_ok": pub_ok,
                "public_fresh": pub_fresh,
                "public_probe_ts": pub_probe_ts,
                "public_code": pub_code,
                "public_latency_ms": pub_ms,
                "public_error": pub_err,
                "restarts": rt["failures"],
                "retry_in_sec": rt["retry_in"],
                "fakeip_detected": self._cf_storm.fakeip_seen,
                "storm_detections_1h": self._cf_storm.detections_in_last_hour(),
                "storm_rebuilds_1h": self._cf_storm.rebuilds_in_last_hour(),
            },
            "watchdog": {
                "recovery": recovery,
                "running": wd_running,
            },
            "clash": clash_info,
            "clients": connected_clients,
            "active_calls": active_calls,
            "tool_history": tool_history,
            "endpoints": {
                "local_mcp_masked": local_mcp_url,
                "public_mcp_masked": live_mcp_url,
            },
        }
        fingerprint = (overall, headline, phase, self._saved_generation,
                       tuple((r["component"], r["attempt"]) for r in recovery), tuple((c["type"], c["status"], c["reason"]) for c in conditions))
        with self._changed:
            if fingerprint != self._status_fp:
                self._status_fp = fingerprint
                self._version += 1
                self._changed.notify_all()
        return self._safe_snapshot(snap)

    def _safe_snapshot(self, value):
        if isinstance(value, dict):
            return {k: self._safe_snapshot(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._safe_snapshot(v) for v in value]
        return self._redact_text(value) if isinstance(value, str) else value

    def _condition(self, ctype: str, status: str, reason: str, message: str) -> dict[str, Any]:
        """Record a condition; `since` only moves when status flips (Kubernetes lastTransitionTime semantics)."""
        with self._lock:
            prev = self._conditions.get(ctype)
            since = prev["since"] if prev and prev["status"] == status else time.time()
            cond = {"type": ctype, "status": status, "reason": reason, "message": message, "since": since}
            self._conditions[ctype] = cond
            return dict(cond)

    def _last_condition(self, ctype: str) -> Optional[dict[str, Any]]:
        with self._lock:
            prev = self._conditions.get(ctype)
            return dict(prev) if prev else None

    def _assess(self, f: dict[str, Any]) -> tuple[list[dict[str, Any]], str, str]:
        """Turn probe facts into per-component conditions, then derive the overall light and headline."""
        cfg = self.cfg
        rs, rt = f["rs"], f["rt"]
        tunnel_on = cfg.tunnel_mode != "off"
        supervising = f["backend"] == "managed" and self._wanted_running
        conds: list[dict[str, Any]] = []

        if f["local_ok"]:
            srv = ("True", "Healthy", f"本机 /healthz 正常 ({f['local_ms']}ms)")
        elif f["proc_alive"] and rs["uptime"] is not None and rs["uptime"] < _STARTING_GRACE:
            srv = ("False", "Starting", "MCP Server 正在启动")
        elif f["srv_running"]:
            srv = ("False", "NotResponding", "进程在运行，但本机 /healthz 无响应")
        elif supervising and rs["crashloop"]:
            srv = ("False", "CrashLoopBackOff", f"已连续 {rs['failures']} 次退出，{rs['retry_in']} 秒后重试")
        elif supervising:
            srv = ("False", "Restarting", f"进程已退出，{rs['retry_in']} 秒后自动重启" if rs["retry_in"] else "进程已退出，正在自动重启")
        else:
            srv = ("False", "Stopped", "服务未启动")
        conds.append(self._condition("ServerReady", *srv))

        tun: tuple[str, str, str] = ("", "", "")
        if tunnel_on:
            rc = f["ready_conns"]
            if f["tun_running"] and rc:
                tun = ("True", "Connected", f"{rc} 条 Cloudflare 边缘连接")
            elif f["tun_running"] and rc is None:
                tun = ("Unknown", "NoMetrics", "cloudflared 运行中，暂时读不到连接指标")
            elif f["tun_running"]:
                tun = ("False", "Connecting", "cloudflared 已启动，正在建立边缘连接")
            elif not f["cf_installed"]:
                tun = ("False", "CloudflaredMissing", "未安装 cloudflared")
            elif cfg.tunnel_mode == "named_token" and not cfg.tunnel_token.strip():
                tun = ("False", "TokenMissing", "未填写 Tunnel Token")
            elif supervising and rt["crashloop"]:
                tun = ("False", "CrashLoopBackOff", f"已连续 {rt['failures']} 次断开，{rt['retry_in']} 秒后重试")
            else:
                tun = ("False", "NotRunning", "隧道未运行")
            conds.append(self._condition("TunnelConnected", *tun))

            if not f["include_public"]:
                pub = self._condition("PublicReachable", "Unknown", "NotProbed", "本次未探测公网")
            elif not f["pub_base"]:
                pub = self._condition("PublicReachable", "Unknown", "NoPublicURL", "还没有公网地址")
            elif f["pub_ok"]:
                pub = self._condition("PublicReachable", "True", "HTTP200", f"公网 /healthz 200 ({f['pub_ms']}ms)")
            elif f["pub_err"] == "tunnel not ready":
                pub = self._condition("PublicReachable", "Unknown", "TunnelNotReady", "隧道尚未就绪，暂不探测公网")
            else:
                code = f["pub_code"]
                pub = self._condition(
                    "PublicReachable", "False", f"HTTP{code}" if code else "Unreachable",
                    (f["pub_err"] or "公网探测失败")[:160],
                )
            if pub:
                conds.append(pub)

        clash = f["clash"]
        if clash is None:
            prev = self._last_condition("ClashReachable") if cfg.clash_enabled else None
            if prev:
                conds.append(prev)
        elif clash.get("enabled"):
            ok = bool(clash.get("reachable"))
            conds.append(self._condition(
                "ClashReachable", "True" if ok else "False", "Reachable" if ok else "Unreachable",
                f"策略组 {clash.get('group') or '-'} · 当前 {clash.get('current') or '-'}" if ok else "Clash/Mihomo API 不可达",
            ))

        if not cfg.onboarding_completed:
            return conds, "setup", "等待完成初次配置向导"
        if not f["srv_running"] and not f["tun_running"] and not supervising:
            return conds, "stopped", "服务未启动"
        if not f["local_ok"]:
            if srv[1] == "Starting":
                return conds, "yellow", "MCP Server 正在启动..."
            heads = {
                "CrashLoopBackOff": f"MCP Server 反复崩溃，{rs['retry_in']} 秒后重试",
                "Restarting": "MCP Server 已退出，正在自动重启",
            }
            return conds, "red", heads.get(srv[1], "MCP Server 无响应")
        if tunnel_on and not f["tun_running"]:
            heads = {
                "CloudflaredMissing": "未安装 cloudflared（仅本机可用）",
                "TokenMissing": "未填写 Tunnel Token（仅本机可用）",
                "CrashLoopBackOff": f"隧道反复断开，{rt['retry_in']} 秒后重试（仅本机可用）",
            }
            return conds, "red", heads.get(tun[1], "隧道未运行（仅本机可用）")
        if tunnel_on and f["ready_conns"] == 0:
            return conds, "yellow", "隧道正在建立连接..."
        if tunnel_on and f["include_public"] and f["pub_base"] and not f["pub_ok"]:
            overall = "yellow" if (f["ready_conns"] and f["ready_conns"] >= 1) else "red"
            if f["pub_code"] == 200:
                return conds, overall, "公网返回非网关响应"
            return conds, overall, f"公网探测异常 (HTTP {f['pub_code'] or 'timeout'})"
        if not tunnel_on:
            return conds, "green", f"仅本机运行 ({f['local_ms']}ms)"
        if f["pub_ok"]:
            return conds, "green", f"公网网关可达 · HTTP 200 ({f['pub_ms']}ms)"
        return conds, "yellow", "本机正常 · 公网待验证"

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
            return [self._redact_text(x) for x in list(self._all_logs)[-limit:]]

    def install_cloudflared(self) -> tuple[bool, str]:
        """Download the official cloudflared into the managed bin dir, verified against the release's SHA256."""
        from .updater import download_file, safe_extract_archive, verify_file_sha256

        existing = find_cloudflared()
        if existing is not None:
            return True, f"已存在: {existing}"
        spec = cloudflared_download_spec()
        asset = spec.url.rsplit("/", 1)[-1]
        # Pin the download to the same release the checksum came from, so "latest" cannot move in between.
        pinned_url, sha = _cloudflared_release_pin(asset)
        url = pinned_url or spec.url
        bin_dir = get_bin_dir()
        dest_path = bin_dir / spec.filename
        self._emit_log("watchdog", f"downloading cloudflared from {url}")
        try:
            with tempfile.TemporaryDirectory(dir=bin_dir, ignore_cleanup_errors=True) as tmp:
                downloaded = pathlib.Path(tmp) / asset
                download_file(url, downloaded, timeout=120.0)
                if sha and not verify_file_sha256(downloaded, sha):
                    raise ValueError("SHA256 与官方发布值不一致，已丢弃下载文件")
                payload = downloaded
                if spec.archive_type == "tgz":
                    payload = safe_extract_archive(downloaded, pathlib.Path(tmp) / "extracted") / spec.filename
                    if not payload.is_file():
                        raise ValueError(f"压缩包内未找到 {spec.filename}")
                if os.name == "posix":
                    os.chmod(payload, 0o755)
                os.replace(payload, dest_path)
        except Exception as e:
            self._emit_log("watchdog", f"cloudflared install failed: {e}")
            return False, f"下载失败: {e}"
        note = "SHA256 已校验" if sha else "未能获取官方 SHA256，未校验"
        self._emit_log("watchdog", f"cloudflared installed at {dest_path} ({note})")
        return True, f"安装成功: {dest_path}（{note}）"

    @_serialized
    def _reconcile(self) -> None:
        """Managed backend: bring server/tunnel processes back to the wanted state, with restart backoff."""
        if not (self._wanted_running and self.cfg.onboarding_completed and self.backend() == "managed"):
            return
        self._reconcile_one("server", "_server_proc", self._start_managed_server)
        if self.cfg.tunnel_mode != "off":
            self._reconcile_one("tunnel", "_tunnel_proc", self._start_managed_tunnel)

    def _reconcile_one(self, name: str, attr: str, start: Callable[[], tuple[bool, str]]) -> None:
        restarter = self._restart[name]
        with self._lock:
            proc: Optional[subprocess.Popen] = getattr(self, attr)
            exited = proc is not None and proc.poll() is not None
            if exited:
                setattr(self, attr, None)
                job = self._jobs.pop(attr, None)
                if job is not None:
                    job.close()
                if name == "tunnel":
                    self._live_quick_url = ""
                    self._conn_meta.clear()
                    self._pub_cache = None
        if exited and proc is not None:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass
            if self._served_elsewhere(name):
                self._emit_log("watchdog", f"{name} exited (code {proc.returncode}); port {self.cfg.port} is served by another process")
                return
            with self._lock:
                restarter.record_exit(time.monotonic())
            self._component_down(name, f"进程退出（退出码 {proc.returncode}）")
        with self._lock:
            if getattr(self, attr) is not None or time.monotonic() < restarter.next_at:
                return
        if self._served_elsewhere(name):
            return
        ok, msg = start()
        if not ok:
            with self._lock:
                restarter.record_exit(time.monotonic())
            self._component_down(name, msg)
        self._notify_change()

    def _served_elsewhere(self, name: str) -> bool:
        """True when our server is gone but another process already answers /healthz on the configured port."""
        if name != "server":
            return False
        code, data, _ = _http_get_json(f"http://127.0.0.1:{self.cfg.port}/healthz", timeout=0.6)
        return _gateway_ok(code, data)

    def _component_down(self, name: str, detail: str) -> None:
        """Log every failure; notify only on the first one and on entering crash-loop backoff."""
        with self._lock:
            view = self._restart[name].view(time.monotonic())
        n = view["failures"]
        self._emit_log("watchdog", f"{name} down: {detail}; failures={n}, retry in {view['retry_in']}s")
        if n == 1:
            self._incident = True
            if name == "server":
                self._alert("warn", "AgentDock Server 已退出", f"{detail}，正在自动重启本地 MCP 服务...")
            else:
                self._alert("warn", "Cloudflare 隧道断开", f"{detail}，正在自动重连隧道...")
        elif n == _CRASHLOOP_AFTER:
            self._incident = True
            label = "AgentDock Server" if name == "server" else "Cloudflare 隧道"
            with self._lock:
                last = self._logs.get(name)
                tail = last[-1] if last else ""
            self._alert(
                "error", f"{label} 反复失败",
                f"已连续 {n} 次失败，改为退避重试（最长 5 分钟）。" + (f"最近输出：{tail[:160]}" if tail else ""),
            )

    def _evaluate_health(self) -> None:
        """Periodic full probe; alert on sustained red (two probes in a row) unless a component alert already fired."""
        is_sysd = self.backend() == "systemd"
        snap = self.probe_status(
            include_public=True,
            include_clash=False,
            public_max_age=120.0 if is_sysd else 60.0,
            include_activity=False,
        )
        self._check_edge_loss(snap)
        tun_snap = snap.get("tunnel") or {}
        if tun_snap.get("public_ok") and tun_snap.get("public_fresh"):
            self._cf_storm.reset_on_fresh_health(float(tun_snap.get("public_probe_ts") or time.monotonic()))
        overall = snap["overall"]
        if overall == "red":
            self._red_streak += 1
            if self._red_streak == 2 and not self._incident:
                self._incident = True
                self._alert("error", "AgentDock 连接异常", snap["headline"])
            return
        self._red_streak = 0
        if overall == "green" and self._incident:
            self._incident = False
            self._alert("info", "AgentDock 已恢复", snap["headline"])

    @_serialized
    def _check_edge_loss(self, snap: dict[str, Any]) -> None:
        """Restart cloudflared when a named tunnel keeps running with zero edge connections for 90 s.

        In a real outage (2026-12-24 11:16-11:30) cloudflared's own retry gaps grew to about 5 minutes,
        so service came back minutes after the network did. A fresh process retries all connections at
        once; repeated restarts still go through the tunnel restart backoff. Quick tunnels are left alone
        because a restart would hand out a new trycloudflare URL."""
        tun = snap.get("tunnel") or {}
        if (
            self.backend() != "managed"
            or not self._wanted_running
            or self.cfg.tunnel_mode not in ("named_token", "named_config")
            or not tun.get("running")
            or tun.get("ready_connections") != 0
        ):
            self._edge_lost_since = None
            return
        now = time.monotonic()
        if self._edge_lost_since is None:
            self._edge_lost_since = now
            return
        if now - self._edge_lost_since < _EDGE_LOSS_RESTART:
            return
        self._edge_lost_since = None
        self._emit_log("watchdog", f"edge connections at 0 for >= {_EDGE_LOSS_RESTART:.0f}s; restarting cloudflared")
        self._stop_managed_proc("_tunnel_proc")
        with self._lock:
            self._restart["tunnel"].record_exit(time.monotonic())
        self._component_down("tunnel", f"Cloudflare 边缘连接全部断开超过 {_EDGE_LOSS_RESTART:.0f} 秒，已重启 cloudflared")
        self._notify_change()
        self._wake.set()

    @_serialized
    def _handle_storm_rebuild(self) -> None:
        with self._lock:
            if not self._storm_rebuild_pending:
                return
            self._storm_rebuild_pending = False
        if (
            self.backend() != "managed"
            or not self._wanted_running
            or self.cfg.tunnel_mode not in ("named_token", "named_config")
        ):
            return
        if not self._cf_storm.record_rebuild(time.monotonic()):
            self._emit_log("watchdog", "storm rebuild skipped: hourly rebuild cap reached")
            return
        self._emit_log("watchdog", "rebuilding cloudflared due to context-canceled storm")
        self._stop_managed_proc("_tunnel_proc")
        with self._lock:
            self._restart["tunnel"].record_exit(time.monotonic())
        self._component_down("tunnel", "检测到 Cloudflare HTTP/2 取消风暴，已自动重建隧道")
        self._notify_change()
        self._wake.set()

    def _watchdog_loop(self) -> None:
        interval = 30.0 if self.backend() == "systemd" else 15.0
        next_eval = time.monotonic() + interval
        while not self._stop_event.is_set():
            try:
                self._handle_storm_rebuild()
                self._reconcile()
                if time.monotonic() >= next_eval:
                    interval = 30.0 if self.backend() == "systemd" else 15.0
                    next_eval = time.monotonic() + interval
                    if self.cfg.onboarding_completed:
                        self._evaluate_health()
            except Exception as e:
                self._emit_log("watchdog", f"loop error: {e}")
            now = time.monotonic()
            with self._lock:
                pending = [r.next_at for r in self._restart.values() if r.next_at > now]
            self._wake.wait(max(0.2, min([next_eval, *pending]) - now))
            self._wake.clear()

    @_serialized
    def close(self) -> None:
        self._stop_event.set()
        self._wake.set()
        self._notify_change()
        if self.backend() == "managed" and (self._wanted_running or self._server_proc or self._tunnel_proc):
            self.stop_all()
