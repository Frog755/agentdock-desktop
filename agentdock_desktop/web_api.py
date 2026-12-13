"""Local-only Starlette control plane API & UI server (never exposed via tunnel)."""

from __future__ import annotations

import asyncio
import os
import pathlib
import sys
from typing import Any, Optional

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from .config import (
    AgentDockConfig,
    evaluate_secret,
    generate_secret,
    legacy_env_path,
    load_config,
    save_config,
)
from .platform_compat import (
    IS_LINUX,
    IS_MAC,
    IS_WINDOWS,
    find_cloudflared,
    get_default_workspace,
    is_autostart_enabled,
    set_autostart,
)
from .supervisor import AgentDockSupervisor, is_port_in_use, sync_legacy_env

_UI_PATH = pathlib.Path(__file__).resolve().parent / "ui" / "index.html"
_LOCAL_ORIGINS = ("http://127.0.0.1", "http://localhost", "https://127.0.0.1", "https://localhost")


class LocalhostSecurityMiddleware:
    """Block non-localhost Host/Origin requests on control endpoints to prevent DNS rebinding / CSRF."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        host = headers.get("host", "").split(":")[0].lower()
        if host and host not in ("127.0.0.1", "localhost", "testserver"):
            res = JSONResponse({"ok": False, "error": "forbidden host"}, status_code=403)
            return await res(scope, receive, send)

        method = scope.get("method", "GET").upper()
        origin = headers.get("origin", "")
        if method in ("POST", "PUT", "DELETE", "PATCH") and origin:
            if not any(origin.lower().startswith(prefix) for prefix in _LOCAL_ORIGINS):
                res = JSONResponse({"ok": False, "error": "forbidden origin"}, status_code=403)
                return await res(scope, receive, send)

        return await self.app(scope, receive, send)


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
        port = int(body.get("port", cfg.port))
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

    updated = AgentDockConfig(
        schema_version=cfg.schema_version,
        onboarding_completed=bool(body.get("onboarding_completed", cfg.onboarding_completed)),
        secret_mode=secret_mode,
        secret=secret,
        port=port,
        ctrl_port=cfg.ctrl_port,
        workspace=workspace,
        roots=roots,
        guard_mode=guard_mode,
        no_confirm=bool(body.get("no_confirm", cfg.no_confirm)),
        stateless_http=bool(body.get("stateless_http", cfg.stateless_http)),
        max_chars=cfg.max_chars,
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
    )
    return updated, None


def create_control_app(supervisor: AgentDockSupervisor) -> Starlette:
    """Build local Starlette control plane ASGI app backed by AgentDockSupervisor."""

    async def index(_request: Request) -> Response:
        if not _UI_PATH.is_file():
            return HTMLResponse("<h1>UI missing</h1>", status_code=500)
        return HTMLResponse(_UI_PATH.read_text(encoding="utf-8"))

    async def api_health(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "service": "agentdock-control"})

    async def bootstrap(_request: Request) -> JSONResponse:
        cfg = supervisor.cfg
        status = await asyncio.to_thread(supervisor.probe_status, True, True)
        cf = find_cloudflared()
        return JSONResponse({
            "ok": True,
            "os": "windows" if IS_WINDOWS else ("linux" if IS_LINUX else ("macos" if IS_MAC else sys.platform)),
            "default_workspace": str(get_default_workspace()),
            "has_legacy_env": legacy_env_path().is_file(),
            "cloudflared": {"installed": cf is not None, "path": str(cf) if cf else ""},
            "port_in_use": is_port_in_use(cfg.port),
            "autostart_enabled": is_autostart_enabled(),
            "config": cfg.to_public_dict(include_secrets=False),
            "status": status,
        })

    async def api_secret_generate(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            body = {}
        length = int(body.get("length", 28))
        sec = generate_secret(length)
        return JSONResponse({"ok": True, "secret": sec, "eval": evaluate_secret(sec)})

    async def api_secret_validate(request: Request) -> JSONResponse:
        body = await request.json()
        sec = str(body.get("secret", ""))
        return JSONResponse({"ok": True, "eval": evaluate_secret(sec)})

    async def api_install_cloudflared(_request: Request) -> JSONResponse:
        ok, msg = await asyncio.to_thread(supervisor.install_cloudflared)
        cf = find_cloudflared()
        return JSONResponse({"ok": ok, "message": msg, "path": str(cf) if cf else ""})

    async def api_save_config(request: Request) -> JSONResponse:
        body = await request.json()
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
        snap = await asyncio.to_thread(supervisor.probe_status, inc_pub, inc_clash)
        return JSONResponse({"ok": True, "status": snap})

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
        body = await request.json()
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
        Route("/api/action/{name}", api_action, methods=["POST"]),
        Route("/api/clash/switch", api_clash_switch, methods=["POST"]),
        Route("/api/logs", api_logs, methods=["GET"]),
        Route("/api/reveal-endpoints", api_reveal_endpoints, methods=["POST"]),
        Route("/api/browse-folder", api_browse_folder, methods=["POST"]),
    ]
    return Starlette(
        routes=routes,
        middleware=[Middleware(LocalhostSecurityMiddleware)],
    )
