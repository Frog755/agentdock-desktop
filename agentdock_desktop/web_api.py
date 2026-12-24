"""Local-only Starlette control plane API & UI server (never exposed via tunnel)."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import pathlib
import secrets
import sys
import time
from typing import Any, Optional
from urllib.parse import urlsplit

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from .config import (
    AgentDockConfig,
    config_file_path,
    evaluate_secret,
    generate_secret,
    legacy_env_path,
    load_config,
    save_config,
)
from .docs_bundle import ensure_installed_docs
from .platform_compat import (
    IS_LINUX,
    IS_MAC,
    IS_WINDOWS,
    find_cloudflared,
    get_data_dir,
    get_default_workspace,
    install_windows_shortcuts,
    is_autostart_enabled,
    set_autostart,
)
from .supervisor import AgentDockSupervisor, is_port_in_use, sync_legacy_env
from . import __version__
from .updater import UpdateManager, detect_install_mode, normalize_github_mirror

_UI_PATH = pathlib.Path(__file__).resolve().parent / "ui" / "index.html"
_ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_ALLOWED_HOST_HEADERS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})


def _parse_host_header(raw_host: str) -> tuple[Optional[str], Optional[int]]:
    if not raw_host:
        return None, None
    try:
        parsed = urlsplit(f"//{raw_host.strip()}")
        if parsed.username is not None or parsed.password is not None:
            return "", None
        return (parsed.hostname or "").lower(), parsed.port
    except ValueError:
        return "", None


def _is_valid_local_origin(origin: str, req_host: Optional[str], req_port: Optional[int]) -> bool:
    raw = origin.strip()
    if not raw or raw.lower() == "null":
        return False
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").lower()
    if hostname not in _ALLOWED_LOCAL_HOSTS:
        return False
    if req_host and req_host != "testserver" and req_port is not None:
        origin_port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        if origin_port != req_port:
            return False
    return True


class LocalhostSecurityMiddleware:
    """Block non-localhost Host/Origin/CSRF requests on control endpoints."""

    def __init__(self, app, csrf_token: str = ""):
        self.app = app
        self.csrf_token = csrf_token

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        req_host, req_port = _parse_host_header(headers.get("host", ""))
        if req_host is not None and req_host not in _ALLOWED_HOST_HEADERS:
            res = JSONResponse({"ok": False, "error": "forbidden host"}, status_code=403)
            return await res(scope, receive, send)

        method = scope.get("method", "GET").upper()
        if method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = headers.get("origin", "")
            referer = headers.get("referer", "")
            sec_fetch_site = headers.get("sec-fetch-site", "").strip().lower()

            if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
                res = JSONResponse({"ok": False, "error": "forbidden cross-site request"}, status_code=403)
                return await res(scope, receive, send)

            if origin and not _is_valid_local_origin(origin, req_host, req_port):
                res = JSONResponse({"ok": False, "error": "forbidden origin"}, status_code=403)
                return await res(scope, receive, send)

            # Enforce per-session CSRF token for browser-originated mutating calls
            if (origin or referer or sec_fetch_site) and self.csrf_token:
                supplied = headers.get("x-agentdock-csrf", "")
                if not supplied or not hmac.compare_digest(supplied, self.csrf_token):
                    res = JSONResponse({"ok": False, "error": "forbidden csrf token"}, status_code=403)
                    return await res(scope, receive, send)

        return await self.app(scope, receive, send)


async def _read_json_dict(request: Request, allow_empty: bool = False) -> tuple[Optional[dict[str, Any]], Optional[JSONResponse]]:
    raw = await request.body()
    if not raw.strip():
        if allow_empty:
            return {}, None
        return None, JSONResponse({"ok": False, "error": "请求体不能为空，必须是 JSON 对象"}, status_code=400)
    try:
        data = await request.json()
    except Exception:
        return None, JSONResponse({"ok": False, "error": "请求体必须是合法 JSON"}, status_code=400)
    if not isinstance(data, dict):
        return None, JSONResponse({"ok": False, "error": "请求体必须是 JSON 对象"}, status_code=400)
    return data, None


def _apply_config_patch(cfg: AgentDockConfig, body: dict[str, Any]) -> tuple[Optional[AgentDockConfig], Optional[str]]:
    secret = str(body.get("secret", cfg.secret)).strip()
    if secret:
        ev = evaluate_secret(secret)
        if not ev["valid"]:
            return None, ev["error"]
    elif body.get("onboarding_completed", cfg.onboarding_completed):
        return None, "完成配置前必须设置 Secret"

    roots_raw = body.get("roots", cfg.roots)
    if isinstance(roots_raw, str):
        roots = [r.strip() for r in roots_raw.replace("\n", os.pathsep).split(os.pathsep) if r.strip()]
    elif isinstance(roots_raw, list):
        roots = [str(r).strip() for r in roots_raw if str(r).strip()]
    else:
        roots = list(cfg.roots)

    workspace = str(body.get("workspace", cfg.workspace)).strip() or str(get_default_workspace())
    if not roots:
        roots = [workspace]

    try:
        port_raw = body.get("port", cfg.port)
        if isinstance(port_raw, bool):
            return None, "端口必须是整数"
        port = int(port_raw)
    except (TypeError, ValueError):
        return None, "端口必须是整数"
    if not (1024 <= port <= 65535):
        return None, "端口必须在 1024~65535 之间"

    guard_mode = str(body.get("guard_mode", cfg.guard_mode)).strip().lower()
    if guard_mode not in ("strict", "compat"):
        guard_mode = "strict"

    tunnel_mode = str(body.get("tunnel_mode", cfg.tunnel_mode)).strip()
    if tunnel_mode not in ("named_token", "named_config", "quick", "off"):
        tunnel_mode = "quick"

    tunnel_protocol = str(body.get("tunnel_protocol", cfg.tunnel_protocol)).strip()
    if tunnel_protocol not in ("auto", "http2", "quic"):
        tunnel_protocol = "auto"

    secret_mode = str(body.get("secret_mode", cfg.secret_mode)).strip()
    if secret_mode not in ("random", "custom"):
        secret_mode = "random"

    try:
        max_chars_raw = body.get("max_chars", cfg.max_chars)
        if isinstance(max_chars_raw, bool):
            return None, "max_chars 必须是整数"
        max_chars = int(max_chars_raw)
    except (TypeError, ValueError):
        return None, "max_chars 必须是整数"
    if not (1000 <= max_chars <= 200000):
        return None, "max_chars 必须在 1000~200000 之间"

    try:
        ctrl_port_raw = body.get("ctrl_port", cfg.ctrl_port)
        if isinstance(ctrl_port_raw, bool):
            return None, "ctrl_port 必须是整数"
        ctrl_port = int(ctrl_port_raw)
    except (TypeError, ValueError):
        return None, "ctrl_port 必须是整数"
    if not (1024 <= ctrl_port <= 65535):
        return None, "ctrl_port 必须在 1024~65535 之间"

    updated = AgentDockConfig(
        schema_version=cfg.schema_version,
        onboarding_completed=bool(body.get("onboarding_completed", cfg.onboarding_completed)),
        secret_mode=secret_mode,
        secret=secret,
        port=port,
        ctrl_port=ctrl_port,
        workspace=workspace,
        roots=roots,
        guard_mode=guard_mode,
        no_confirm=bool(body.get("no_confirm", cfg.no_confirm)),
        stateless_http=bool(body.get("stateless_http", cfg.stateless_http)),
        max_chars=max_chars,
        sandbox=str(body.get("sandbox", cfg.sandbox)).strip(),
        tunnel_mode=tunnel_mode,
        tunnel_token=str(body.get("tunnel_token", cfg.tunnel_token)).strip(),
        tunnel_name=str(body.get("tunnel_name", cfg.tunnel_name)).strip(),
        public_domain=str(body.get("public_domain", cfg.public_domain)).strip(),
        tunnel_protocol=tunnel_protocol,
        clash_enabled=bool(body.get("clash_enabled", cfg.clash_enabled)),
        clash_api=str(body.get("clash_api", cfg.clash_api)).strip() or "http://127.0.0.1:9097",
        clash_group=str(body.get("clash_group", cfg.clash_group)).strip(),
        runtime_backend=str(body.get("runtime_backend", cfg.runtime_backend)).strip() or "auto",
        autostart=bool(body.get("autostart", cfg.autostart)),
        update_prerelease=bool(body.get("update_prerelease", cfg.update_prerelease)),
        github_mirror=normalize_github_mirror(str(body.get("github_mirror", cfg.github_mirror)).strip())
        if "github_mirror" in body
        else cfg.github_mirror,
    )
    return updated, None


def create_control_app(
    supervisor: AgentDockSupervisor,
    updater: Optional[UpdateManager] = None,
) -> Starlette:
    """Build local Starlette control plane ASGI app backed by AgentDockSupervisor."""
    csrf_token = secrets.token_urlsafe(24)
    upd = updater or UpdateManager(supervisor)

    async def index(_request: Request) -> Response:
        if not _UI_PATH.is_file():
            return HTMLResponse("<h1>UI missing</h1>", status_code=500)
        html = _UI_PATH.read_text(encoding="utf-8")
        meta_tag = f'<meta name="ad-csrf" content="{csrf_token}" />\n</head>'
        if "</head>" in html:
            html = html.replace("</head>", meta_tag, 1)
        return HTMLResponse(html)

    async def api_health(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "service": "agentdock-control"})

    async def bootstrap(_request: Request) -> JSONResponse:
        cfg = supervisor.cfg
        status = await asyncio.to_thread(supervisor.probe_status, True, True)
        cf = find_cloudflared()
        inst = detect_install_mode()
        docs = ensure_installed_docs(force=False)
        return JSONResponse({
            "ok": True,
            "csrf_token": csrf_token,
            "version": __version__,
            "install": inst,
            "os": "windows" if IS_WINDOWS else ("linux" if IS_LINUX else ("macos" if IS_MAC else sys.platform)),
            "default_workspace": str(get_default_workspace()),
            "has_legacy_env": legacy_env_path().is_file(),
            "paths": {
                "config_file": str(config_file_path()),
                "data_dir": str(get_data_dir()),
                "docs_dir": str(docs["docs_dir"]),
                "agent_guide": str(docs["agent_guide"]),
                "clash_guide": str(docs["clash_guide"]),
                "runbook": str(docs["runbook"]),
            },
            "cloudflared": {"installed": cf is not None, "path": str(cf) if cf else ""},
            "port_in_use": is_port_in_use(cfg.port),
            "autostart_enabled": is_autostart_enabled(),
            "config": cfg.to_public_dict(include_secrets=False),
            "status": status,
        })

    async def api_secret_generate(request: Request) -> JSONResponse:
        body, err_res = await _read_json_dict(request, allow_empty=True)
        if err_res is not None or body is None:
            return err_res  # type: ignore[return-value]
        raw_len = body.get("length", 28)
        if isinstance(raw_len, bool):
            return JSONResponse({"ok": False, "error": "length 必须是整数"}, status_code=400)
        try:
            length = int(raw_len)
        except (TypeError, ValueError):
            return JSONResponse({"ok": False, "error": "length 必须是整数"}, status_code=400)
        sec = generate_secret(length)
        return JSONResponse({"ok": True, "secret": sec, "eval": evaluate_secret(sec)})

    async def api_secret_validate(request: Request) -> JSONResponse:
        body, err_res = await _read_json_dict(request)
        if err_res is not None or body is None:
            return err_res  # type: ignore[return-value]
        sec = body.get("secret", "")
        if not isinstance(sec, str):
            return JSONResponse({"ok": False, "error": "secret 必须是字符串"}, status_code=400)
        return JSONResponse({"ok": True, "eval": evaluate_secret(sec)})

    async def api_install_cloudflared(_request: Request) -> JSONResponse:
        ok, msg = await asyncio.to_thread(supervisor.install_cloudflared)
        cf = find_cloudflared()
        return JSONResponse({"ok": ok, "message": msg, "path": str(cf) if cf else ""})

    async def api_save_config(request: Request) -> JSONResponse:
        body, err_res = await _read_json_dict(request)
        if err_res is not None or body is None:
            return err_res  # type: ignore[return-value]
        body.setdefault("onboarding_completed", True)
        if body.get("reset_onboarding"):
            cfg = load_config()
            cfg.onboarding_completed = False
            save_config(cfg)
            supervisor.update_config(cfg)
            return JSONResponse({"ok": True, "config": cfg.to_public_dict(include_secrets=False)})

        # Preserve existing secret/token if client sent empty placeholder when editing other settings
        cur = supervisor.cfg
        if not str(body.get("secret", "")).strip() and cur.secret:
            body["secret"] = cur.secret
        if not str(body.get("tunnel_token", "")).strip() and cur.tunnel_token and body.get("keep_tunnel_token", True):
            body["tunnel_token"] = cur.tunnel_token

        updated, err = _apply_config_patch(cur, body)
        if err or updated is None:
            return JSONResponse({"ok": False, "error": err or "配置无效"}, status_code=400)

        save_config(updated)
        supervisor.update_config(updated)
        if supervisor.backend() == "systemd":
            sync_legacy_env(updated)

        if "autostart" in body:
            set_autostart(updated.autostart)

        action_res = None
        if body.get("start_now"):
            action_res = await asyncio.to_thread(supervisor.restart_all if updated.onboarding_completed else supervisor.start_all)
        elif body.get("restart_now"):
            action_res = await asyncio.to_thread(supervisor.restart_all)

        return JSONResponse({
            "ok": True,
            "config": updated.to_public_dict(include_secrets=False),
            "action": action_res,
        })

    async def api_status(request: Request) -> JSONResponse:
        inc_pub = request.query_params.get("public", "1") != "0"
        inc_clash = request.query_params.get("clash", "1") != "0"
        max_age = 0.0 if request.query_params.get("fresh") == "1" else 30.0
        snap = await asyncio.to_thread(supervisor.probe_status, inc_pub, inc_clash, max_age)
        return JSONResponse({"ok": True, "status": snap})

    async def api_events(request: Request) -> Response:
        """Server-sent events: push a status snapshot whenever the supervisor reports a change, at least every 3 s."""
        inc_clash = request.query_params.get("clash", "1") != "0"

        async def stream():
            yield "retry: 3000\n\n"
            # Recycle the connection every 5 minutes; EventSource reconnects on its own.
            deadline = time.monotonic() + 300.0
            while not supervisor.closed and time.monotonic() < deadline:
                snap = await asyncio.to_thread(supervisor.probe_status, True, inc_clash, 30.0)
                version = supervisor.status_version
                payload = json.dumps({"ok": True, "status": snap}, ensure_ascii=False, separators=(",", ":"))
                yield f"event: status\ndata: {payload}\n\n"
                await asyncio.to_thread(supervisor.wait_change, version, 3.0)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    async def api_action(request: Request) -> JSONResponse:
        name = request.path_params["name"]
        fn_map = {
            "start": supervisor.start_all,
            "stop": supervisor.stop_all,
            "restart": supervisor.restart_all,
            "restart-server": supervisor.restart_server,
            "restart-tunnel": supervisor.restart_tunnel,
        }
        fn = fn_map.get(name)
        if fn is None:
            return JSONResponse({"ok": False, "error": f"unknown action {name}"}, status_code=404)
        res = await asyncio.to_thread(fn)
        return JSONResponse(res)

    async def api_clash_switch(request: Request) -> JSONResponse:
        body, err_res = await _read_json_dict(request)
        if err_res is not None or body is None:
            return err_res  # type: ignore[return-value]
        node = str(body.get("node", "")).strip()
        group = str(body.get("group", "")).strip()
        if not node:
            return JSONResponse({"ok": False, "error": "缺少节点名称"}, status_code=400)
        ok, msg = await asyncio.to_thread(supervisor.switch_clash_node, node, group)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    async def api_logs(request: Request) -> JSONResponse:
        source = request.query_params.get("source", "all")
        try:
            lines = int(request.query_params.get("lines", "150"))
        except ValueError:
            lines = 150
        items = await asyncio.to_thread(supervisor.get_logs, source, lines)
        return JSONResponse({"ok": True, "source": source, "lines": items})

    async def api_reveal_endpoints(_request: Request) -> JSONResponse:
        snap = await asyncio.to_thread(supervisor.probe_status, False, False)
        return JSONResponse({
            "ok": True,
            "secret": supervisor.cfg.secret,
            "local_mcp": snap["endpoints"]["local_mcp"],
            "public_mcp": snap["endpoints"]["public_mcp"],
        })

    async def api_browse_folder(_request: Request) -> JSONResponse:
        def _pick() -> str:
            try:
                import tkinter as tk
                from tkinter import filedialog

                root = tk.Tk()
                root.withdraw()
                root.attributes("-topmost", True)
                path = filedialog.askdirectory(title="选择 AgentDock 允许访问的工作区目录")
                root.destroy()
                return path or ""
            except Exception:
                return ""

        picked = await asyncio.to_thread(_pick)
        return JSONResponse({"ok": bool(picked), "path": picked})

    async def api_update_check(request: Request) -> JSONResponse:
        raw_pre = request.query_params.get("prerelease")
        inc_pre = None if raw_pre is None else raw_pre not in ("0", "false", "no")
        force = request.query_params.get("force", "0") in ("1", "true", "yes")
        try:
            res = await asyncio.to_thread(upd.check_for_updates, inc_pre, force)
            return JSONResponse(res)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": f"检查更新失败：{exc}"})

    async def api_update_apply(request: Request) -> JSONResponse:
        body, err_res = await _read_json_dict(request, allow_empty=True)
        if err_res is not None or body is None:
            return err_res  # type: ignore[return-value]
        inc_pre = body.get("include_prerelease")
        if inc_pre is not None:
            inc_pre = bool(inc_pre)
        mirror = body.get("mirror")
        if mirror is not None and not isinstance(mirror, str):
            return JSONResponse({"ok": False, "error": "mirror 必须是字符串"}, status_code=400)
        res = upd.start_update(include_prerelease=inc_pre, mirror=mirror)
        return JSONResponse(res, status_code=200 if res.get("ok") else 409)

    async def api_update_status(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, **upd.get_status()})

    async def api_desktop_shortcut(_request: Request) -> JSONResponse:
        def _create() -> tuple[bool, str]:
            if IS_WINDOWS:
                ok, msg, _ = install_windows_shortcuts()
                return ok, msg
            if IS_LINUX:
                from .app import install_linux_desktop_entry

                p = install_linux_desktop_entry(create_desktop=True)
                return True, f"已创建桌面与应用菜单图标: {p}"
            return False, "当前操作系统暂不支持自动创建桌面快捷方式"

        ok, msg = await asyncio.to_thread(_create)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    routes = [
        Route("/", index, methods=["GET"]),
        Route("/api/health", api_health, methods=["GET"]),
        Route("/api/bootstrap", bootstrap, methods=["GET"]),
        Route("/api/secret/generate", api_secret_generate, methods=["POST"]),
        Route("/api/secret/validate", api_secret_validate, methods=["POST"]),
        Route("/api/cloudflared/install", api_install_cloudflared, methods=["POST"]),
        Route("/api/onboarding/complete", api_save_config, methods=["POST"]),
        Route("/api/config", api_save_config, methods=["POST"]),
        Route("/api/status", api_status, methods=["GET"]),
        Route("/api/events", api_events, methods=["GET"]),
        Route("/api/action/{name}", api_action, methods=["POST"]),
        Route("/api/clash/switch", api_clash_switch, methods=["POST"]),
        Route("/api/logs", api_logs, methods=["GET"]),
        Route("/api/reveal-endpoints", api_reveal_endpoints, methods=["POST"]),
        Route("/api/browse-folder", api_browse_folder, methods=["POST"]),
        Route("/api/update/check", api_update_check, methods=["GET"]),
        Route("/api/update/apply", api_update_apply, methods=["POST"]),
        Route("/api/update/status", api_update_status, methods=["GET"]),
        Route("/api/desktop-shortcut", api_desktop_shortcut, methods=["POST"]),
    ]
    return Starlette(
        routes=routes,
        middleware=[Middleware(LocalhostSecurityMiddleware, csrf_token=csrf_token)],
    )
