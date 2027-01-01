"""Local-only Starlette control plane API & UI server (never exposed via tunnel)."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import pathlib
import re
import secrets
import sqlite3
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
    coerce_choice,
    evaluate_secret,
    generate_secret,
    legacy_env_path,
    public_base_url,
    load_config,
    save_config,
    resolve_runtime_backend,
)
if getattr(sys, "frozen", False):
    import connector_grants
elif (pathlib.Path(__file__).parent / "_server").is_dir():
    from ._server import connector_grants
else:
    from scripts import connector_grants

from .changes import DESKTOP, IMMEDIATE, SettingsChanges, differences
from .receipts import Conflict, query_receipts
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
_LOCAL_AUTHORITY = re.compile(r"(127\.0\.0\.1|localhost|\[::1\])(?::([0-9]{1,5}))?", re.I | re.ASCII)


def _parse_host_header(raw_host: str) -> tuple[Optional[str], Optional[int]]:
    match = _LOCAL_AUTHORITY.fullmatch(raw_host)
    if not match:
        return None, None
    port = int(match[2]) if match[2] else None
    if port is not None and not 1 <= port <= 65535:
        return None, None
    return match[1].lower().strip("[]"), port


def _same_origin(value: str, scheme: str, host: str, port: Optional[int], *, referer: bool = False) -> bool:
    if not value or any(ord(c) <= 32 for c in value):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        return False
    if parsed.scheme != scheme or scheme not in ("http", "https"):
        return False
    if not referer and value.lower() != f"{scheme}://{parsed.netloc.lower()}":
        return False
    other_host, other_port = _parse_host_header(parsed.netloc)
    default = 443 if scheme == "https" else 80
    return other_host == host and (other_port or default) == (port or default)


class LocalhostSecurityMiddleware:
    """Block non-localhost Host/Origin/CSRF requests on control endpoints."""

    def __init__(self, app, csrf_token: str = ""):
        self.app = app
        self.csrf_token = csrf_token

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        headers = {}
        for key, value in scope.get("headers", []):
            name = key.decode("latin1").lower()
            if name not in {"host", "origin", "referer", "sec-fetch-site", "x-agentdock-csrf"}:
                continue
            if name in headers or not value:
                res = JSONResponse({"ok": False, "error": "invalid security header"}, status_code=403)
                return await res(scope, receive, send)
            headers[name] = value.decode("latin1")
        req_host, req_port = _parse_host_header(headers.get("host", ""))
        scheme = scope.get("scheme", "http")
        server = scope.get("server")
        effective_port = req_port or (443 if scheme == "https" else 80)
        if not req_host or (server and server[1] is not None and server[1] != effective_port):
            res = JSONResponse({"ok": False, "error": "forbidden host"}, status_code=403)
            return await res(scope, receive, send)

        origin = headers.get("origin")
        if origin and not _same_origin(origin, scheme, req_host, req_port):
            res = JSONResponse({"ok": False, "error": "forbidden origin"}, status_code=403)
            return await res(scope, receive, send)
        if scope.get("method", "GET").upper() in ("POST", "PUT", "DELETE", "PATCH"):
            referer = headers.get("referer")
            sec_fetch_site = headers.get("sec-fetch-site", "").lower()
            if (sec_fetch_site and sec_fetch_site not in ("same-origin", "none")) or (
                referer and not _same_origin(referer, scheme, req_host, req_port, referer=True)
            ):
                res = JSONResponse({"ok": False, "error": "forbidden cross-site request"}, status_code=403)
                return await res(scope, receive, send)

            # Enforce per-session CSRF token for browser-originated mutating calls
            protected = scope.get("path") in {"/api/grants", "/api/config/preview", "/api/config/apply"}
            if (protected or origin or referer or sec_fetch_site) and self.csrf_token:
                supplied = headers.get("x-agentdock-csrf", "")
                if not supplied.isascii() or not hmac.compare_digest(supplied, self.csrf_token):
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


def _int_in(raw: Any, lo: int, hi: int, label: str) -> int:
    """Parse *raw* as an int in [lo, hi]; raise ValueError with the user-facing message otherwise.

    *label* includes its own trailing space when needed ("max_chars " vs "端口").
    """
    if isinstance(raw, bool):
        raise ValueError(f"{label}必须是整数")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{label}必须是整数") from None
    if not (lo <= value <= hi):
        raise ValueError(f"{label}必须在 {lo}~{hi} 之间")
    return value


def _apply_config_patch(cfg: AgentDockConfig, body: dict[str, Any]) -> tuple[Optional[AgentDockConfig], Optional[str]]:
    secret = str(body.get("secret", cfg.secret)).strip()
    if secret:
        ev = evaluate_secret(secret)
        if not ev["valid"]:
            return None, ev["error"]
    elif body.get("onboarding_completed", cfg.onboarding_completed):
        return None, "完成配置前必须设置 Secret"

    no_confirm = body.get("no_confirm", cfg.no_confirm)
    if isinstance(no_confirm, str):
        no_confirm = {"true": True, "false": False, "1": True, "0": False}.get(no_confirm.strip().lower())
    if not isinstance(no_confirm, bool):
        return None, "操作权限 no_confirm 必须为布尔值"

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
        port = _int_in(body.get("port", cfg.port), 1024, 65535, "端口")
        max_chars = _int_in(body.get("max_chars", cfg.max_chars), 1000, 200000, "max_chars ")
        ctrl_port = _int_in(body.get("ctrl_port", cfg.ctrl_port), 1024, 65535, "ctrl_port ")
    except ValueError as exc:
        return None, str(exc)

    guard_mode = coerce_choice("guard_mode", body.get("guard_mode", cfg.guard_mode))
    tunnel_mode = coerce_choice("tunnel_mode", body.get("tunnel_mode", cfg.tunnel_mode))
    tunnel_protocol = coerce_choice("tunnel_protocol", body.get("tunnel_protocol", cfg.tunnel_protocol))
    secret_mode = coerce_choice("secret_mode", body.get("secret_mode", cfg.secret_mode))

    def _str_list(key: str, default: list[str], sep: str = ",") -> list[str]:
        if key not in body:
            return list(default)
        raw_v = body.get(key)
        if isinstance(raw_v, list):
            return [str(x).strip() for x in raw_v if str(x).strip()]
        if isinstance(raw_v, str):
            return [x.strip() for x in raw_v.replace("\n", sep).split(sep) if x.strip()]
        return list(default)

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
        no_confirm=no_confirm,
        stateless_http=bool(body.get("stateless_http", cfg.stateless_http)),
        max_chars=max_chars,
        sandbox=str(body.get("sandbox", cfg.sandbox)).strip(),
        sensitive_read_guard=bool(body.get("sensitive_read_guard", cfg.sensitive_read_guard)),
        sensitive_read_allow=_str_list("sensitive_read_allow", cfg.sensitive_read_allow, sep=os.pathsep),
        privacy_mask_enabled=bool(body.get("privacy_mask_enabled", cfg.privacy_mask_enabled)),
        privacy_mask_personal=bool(body.get("privacy_mask_personal", cfg.privacy_mask_personal)),
        privacy_mask_unmask_inbound=bool(body.get("privacy_mask_unmask_inbound", cfg.privacy_mask_unmask_inbound)),
        privacy_mask_words=_str_list("privacy_mask_words", cfg.privacy_mask_words, sep=","),
        privacy_mask_allow=_str_list("privacy_mask_allow", cfg.privacy_mask_allow, sep=","),
        tools_disable=_str_list("tools_disable", cfg.tools_disable, sep=","),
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
    if updated.public_domain and not public_base_url(updated.public_domain):
        return None, "公网域名格式无效，请仅填写主机名与可选端口"
    return updated, None


def create_control_app(
    supervisor: AgentDockSupervisor,
    updater: Optional[UpdateManager] = None,
) -> Starlette:
    """Build local Starlette control plane ASGI app backed by AgentDockSupervisor."""
    csrf_token = secrets.token_urlsafe(24)
    upd = updater or UpdateManager(supervisor)
    changes = SettingsChanges(supervisor.saved_cfg, supervisor.desktop_port)

    async def index(_request: Request) -> Response:
        if not _UI_PATH.is_file():
            return HTMLResponse("<h1>UI missing</h1>", status_code=500)
        html = _UI_PATH.read_text(encoding="utf-8")
        meta_tag = f'<meta name="ad-csrf" content="{csrf_token}" />\n</head>'
        if "</head>" in html:
            html = html.replace("</head>", meta_tag, 1)
        return HTMLResponse(html, headers={"Cache-Control": "no-store"})

    async def api_health(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, "service": "agentdock-control"})

    def public_config():
        with supervisor.control_lock:
            return changes.public()

    async def bootstrap(_request: Request) -> JSONResponse:
        status = await asyncio.to_thread(supervisor.probe_status, True, True)
        config = await asyncio.to_thread(public_config)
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
            "port_in_use": is_port_in_use(config["port"]),
            "autostart_enabled": is_autostart_enabled(),
            "config": config,
            "status": status,
        }, headers={"Cache-Control": "no-store"})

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
        return JSONResponse({"ok": True, "secret": sec, "eval": evaluate_secret(sec)}, headers={"Cache-Control": "no-store"})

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
        operation = request.url.path.rsplit("/", 1)[-1]
        return await asyncio.to_thread(persist, body, operation)

    def persist(body: dict, operation: str) -> JSONResponse:
        with supervisor.control_lock:
            try:
                return save_and_apply(body, operation)
            except OSError:
                return JSONResponse({"ok": False, "error": "配置文件读写失败，请检查目录权限并刷新"}, status_code=500)

    def runtime_state():
        # Starting, stopping, replacing a managed server instance, or changing tool
        # verification state invalidates an outstanding preview plan.
        return (
            supervisor.cfg,
            supervisor.wanted_running,
            supervisor.live_managed_server_instance(),
            supervisor.tools_state_unverified,
        )

    def save_and_apply(body: dict, operation: str) -> JSONResponse:
        cur = supervisor.saved_cfg
        conflict = JSONResponse({"ok": False, "error": "配置已变化或预演已过期，请刷新后重新预演。外部修改请重启桌面应用后核对"}, status_code=409)
        if (operation in ("preview", "apply") or "revision" in body) and not changes.matches(cur, body.get("revision")):
            return conflict
        if operation == "apply":
            plan = changes.plans.pop(str(body.get("plan")), None)
            if not plan or plan[0] <= time.monotonic() or plan[1] != runtime_state():
                return conflict
            target, plan_restart, plan_undo, plan_hot_reload = plan[2:]
            return commit(target, plan_restart, plan_undo, hot_reload=plan_hot_reload)

        if operation == "preview" and body.get("undo"):
            if changes.previous is None:
                return conflict
            target, restart = changes.previous
            # The gateway may have been started outside the settings page.
            if set(differences(supervisor.cfg, cur)) <= DESKTOP | IMMEDIATE:
                restart = restart or bool(set(differences(cur, target)) - DESKTOP - IMMEDIATE
                                          and supervisor.wanted_running)
            if supervisor.tools_state_unverified and "tools_disable" in differences(cur, target) and supervisor.wanted_running:
                restart = True
            # Undo restores settings, never a managed service the user has since stopped.
            if supervisor.backend() == "managed" and not supervisor.wanted_running:
                restart = False
            return preview(target, restart, True)
        if body.get("reset_onboarding") and operation == "config":
            cfg = load_config()
            cfg.onboarding_completed = False
            return commit(cfg, False, True)

        body.setdefault("onboarding_completed", True)
        if not str(body.get("secret", "")).strip() and cur.secret:
            body["secret"] = cur.secret
        if not str(body.get("tunnel_token", "")).strip() and cur.tunnel_token and body.get("keep_tunnel_token", True):
            body["tunnel_token"] = cur.tunnel_token

        updated, err = _apply_config_patch(cur, body)
        if err or updated is None:
            return JSONResponse({"ok": False, "error": err or "配置无效"}, status_code=400)

        if error := changes.validation_error(updated):
            return JSONResponse({"ok": False, "error": error}, status_code=400)
        restart = bool(body.get("start_now") or body.get("restart_now"))
        if operation == "preview":
            return preview(updated, restart, False)
        return commit(updated, restart, False, "autostart" in body)

    def _runtime_gateway_diffs(target: AgentDockConfig) -> set[str]:
        diffs = set(differences(supervisor.cfg, target)) - DESKTOP - IMMEDIATE
        if supervisor.tools_state_unverified:
            diffs.add("tools_disable")
        return diffs

    def _can_hot_reload_tools(cur: AgentDockConfig, target: AgentDockConfig, restart: bool) -> bool:
        if not restart:
            return False
        keys = differences(cur, target)
        runtime_gateway_diffs = _runtime_gateway_diffs(target)
        return (
            keys == ["tools_disable"]
            and runtime_gateway_diffs == {"tools_disable"}
            and not target.stateless_http
            and supervisor.backend() == "managed"
            and bool(supervisor.live_managed_server_instance())
        )

    def preview(target, restart, undo):
        hot = _can_hot_reload_tools(supervisor.saved_cfg, target, restart)
        data = changes.preview(target, restart, undo, runtime_state(), hot_reload=hot)
        # A restart also activates earlier saves. Disclose these even on another page.
        edited = {r["field"] for r in data["changes"]}
        data["pending"] = sorted(_runtime_gateway_diffs(target) - edited)
        return JSONResponse(data, headers={"Cache-Control": "no-store"})

    def commit(updated, restart, undo, force_autostart=False, hot_reload: Optional[bool] = None):
        cur = supervisor.saved_cfg
        keys = differences(cur, updated)
        if hot_reload is None:
            can_hot_reload = _can_hot_reload_tools(cur, updated, restart)
        else:
            can_hot_reload = bool(hot_reload)
        if can_hot_reload:
            # A hot-reload plan promises no restart; never fall back to restart_all().
            restart = False
        expected_inst = supervisor.live_managed_server_instance() if can_hot_reload else ""
        previous = (cur, restart) if keys and not undo and changes.reversible(updated) else None
        save_config(updated)
        supervisor.update_config(updated)
        # Applying a pending save without further edits keeps its undo available.
        if not keys and restart and not undo and changes.previous:
            previous = (changes.previous[0], True)
        warnings = []
        if resolve_runtime_backend(updated) == "systemd":
            try:
                if not sync_legacy_env(updated):
                    warnings.append("未找到 systemd 环境文件")
                    restart = False
            except OSError:
                warnings.append("systemd 环境文件同步失败")
                restart = False

        if force_autostart or "autostart" in keys:
            try:
                if not set_autostart(updated.autostart)[0]:
                    warnings.append("开机启动设置未同步")
            except OSError:
                warnings.append("开机启动设置未同步")

        action_res = None
        if can_hot_reload:
            try:
                try:
                    hot = supervisor.reload_tools(updated.tools_disable, expected_instance=expected_inst)
                except TypeError:
                    hot = supervisor.reload_tools(updated.tools_disable)
            except (OSError, RuntimeError, ValueError) as exc:
                hot = {"ok": False, "error": str(exc)}
            if isinstance(hot, dict) and hot.get("ok"):
                supervisor.adopt_hot_reloaded_tools(updated)
                action_res = {
                    "ok": True,
                    "hot_reloaded": True,
                    "hot_reload_state": "applied",
                    "notified": bool(hot.get("notified")),
                    "notified_sessions": int(hot.get("notified_sessions", 0)),
                    "sse_subscribers": int(hot.get("sse_subscribers", 0)),
                    "attempted_sessions": int(hot.get("attempted_sessions", 0)),
                }
                if previous is not None:
                    previous = (cur, True)
            else:
                raw_err = (
                    (hot.get("error") or hot.get("detail") or "热切换未确认生效")
                    if isinstance(hot, dict)
                    else "热切换未确认生效"
                )
                reason = supervisor._redact_text(str(raw_err))
                # Distinguish not_applied / applied (lost receipt) / unknown by querying the live server.
                rec = supervisor.reconcile_live_tools(expected_instance=expected_inst)
                rec_status = rec.get("status") if isinstance(rec, dict) else "unknown"
                if rec_status == "applied":
                    warnings.append(f"工具开关热切换响应异常（{reason}），已核对运行中网关确认生效")
                    action_res = {
                        "ok": True,
                        "hot_reloaded": True,
                        "reconciled": True,
                        "hot_reload_state": "applied",
                        "notified": False,
                        "notified_sessions": 0,
                        "sse_subscribers": 0,
                        "attempted_sessions": 0,
                    }
                    if previous is not None:
                        previous = (cur, True)
                elif rec_status == "not_applied":
                    warnings.append(f"工具开关热切换未生效，配置已保存为待生效：{reason}")
                    action_res = {
                        "ok": False,
                        "hot_reloaded": False,
                        "hot_reload_failed": True,
                        "hot_reload_state": "not_applied",
                        "unverified": False,
                        "pending": True,
                        "needs_restart": True,
                        "detail": reason,
                    }
                    if previous is not None:
                        matches_cur = supervisor._same_disabled_tools(
                            supervisor.cfg.tools_disable, cur.tools_disable
                        )
                        previous = (cur, not matches_cur)
                else:
                    supervisor.mark_tools_state_unverified()
                    warnings.append(f"工具开关热切换回执丢失且暂无法核对运行态，配置已保存为未确认待生效状态：{reason}")
                    action_res = {
                        "ok": False,
                        "hot_reloaded": False,
                        "hot_reload_failed": True,
                        "hot_reload_state": "unknown",
                        "unverified": True,
                        "pending": True,
                        "needs_restart": True,
                        "detail": reason,
                    }
                    if previous is not None:
                        previous = (cur, True)
        elif restart:
            try:
                action_res = supervisor.restart_all()
            except (OSError, RuntimeError) as exc:
                action_res = {"ok": False, "detail": supervisor._redact_text(str(exc))}

        changes.record(updated, previous)
        return JSONResponse({
            "ok": True,
            "config": changes.public(),
            "warnings": warnings,
            "action": supervisor._safe_snapshot(action_res),
        }, headers={"Cache-Control": "no-store"})

    async def api_status(request: Request) -> JSONResponse:
        inc_pub = request.query_params.get("public", "1") != "0"
        inc_clash = request.query_params.get("clash", "1") != "0"
        max_age = 0.0 if request.query_params.get("fresh") == "1" else 30.0
        snap = await asyncio.to_thread(supervisor.probe_status, inc_pub, inc_clash, max_age)
        return JSONResponse({"ok": True, "status": snap})

    # Lazy fan-out. Readers share one in-flight task and one serialized message per profile.
    streams = {}

    async def sample(clash: bool):
        version = supervisor.status_version
        snap = await asyncio.to_thread(supervisor.probe_status, True, clash, 30.0)
        payload = json.dumps({"ok": True, "status": snap}, ensure_ascii=False, separators=(",", ":"))
        return version, time.monotonic(), f"event: status\ndata: {payload}\n\n"

    async def event_snapshot(clash: bool):
        task = streams.get(clash)
        if task and task.done() and not task.cancelled() and task.exception() is None:
            version, sampled, message = task.result()
            age = time.monotonic() - sampled
            if age < 0.5 or (age < 3 and version == supervisor.status_version):
                return version, sampled, message
        if not task or task.done():
            task = streams[clash] = asyncio.create_task(sample(clash))
        return await asyncio.shield(task)

    async def api_events(request: Request) -> Response:
        """Server-sent events: push a status snapshot whenever the supervisor reports a change, at least every 3 s."""
        inc_clash = request.query_params.get("clash", "1") != "0"

        async def stream():
            yield "retry: 3000\n\n"
            # Recycle the connection every 5 minutes; EventSource reconnects on its own.
            deadline = time.monotonic() + 300.0
            while not supervisor.closed and time.monotonic() < deadline:
                version, sampled, message = await event_snapshot(inc_clash)
                yield message
                while not supervisor.closed and time.monotonic() - sampled < 3:
                    await asyncio.sleep(0.25)
                    if version != supervisor.status_version and time.monotonic() - sampled >= 0.5:
                        break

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
        try:
            res = await asyncio.to_thread(fn)
        except (OSError, RuntimeError) as exc:
            res = {"ok": False, "detail": str(exc)}
        return JSONResponse(supervisor._safe_snapshot(res))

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

    async def api_receipts(request: Request) -> JSONResponse:
        headers = {"Cache-Control": "no-store"}
        supplied = request.headers.get("x-agentdock-csrf", "")
        if not supplied.isascii() or not hmac.compare_digest(supplied, csrf_token):
            return JSONResponse({"ok": False, "error": "请刷新控制台"}, 403, headers=headers)
        body, err = await _read_json_dict(request)
        if err:
            return err
        try:
            result = await asyncio.to_thread(query_receipts, supervisor, body)
            return JSONResponse({"ok": True, **supervisor._safe_snapshot(result)}, headers=headers)
        except Conflict as exc:
            status, msg = 409, str(exc)
        except FileNotFoundError:
            status, msg = 404, "回执或相关文件不存在，可能已经过期"
        except (ValueError, KeyError, TypeError, RuntimeError):
            status, msg = 400, "无效的请求或回执记录"
        except OSError:
            status, msg = 503, "无法完成操作，请核对回执及文件状态"
        return JSONResponse({"ok": False, "error": msg}, status, headers=headers)

    def grant_action(body):
        db = get_data_dir() / "review-links.sqlite3"
        op = body.get("action", "list")
        if op == "issue":
            with supervisor.control_lock:
                if supervisor.backend() != "managed":
                    raise ValueError("临时授权需要使用桌面进程托管")
                token = connector_grants.issue(db, body.get("name"), body.get("role"),
                                               body.get("minutes"), body.get("files"))
                return {"endpoints": supervisor.review_endpoints(token)}
        if op == "list":
            return {"grants": connector_grants.manage(db)}
        if op == "revoke" and re.fullmatch("[a-f0-9]{16}", str(body.get("id"))):
            return {"grants": connector_grants.manage(db, str(body["id"]))}
        raise ValueError("无效的授权操作")

    async def api_grants(request: Request) -> JSONResponse:
        headers = {"Cache-Control": "no-store"}
        body, error = await _read_json_dict(request)
        if error is not None:
            return error
        try:
            data = await asyncio.to_thread(grant_action, body)
            return JSONResponse({"ok": True, **data}, headers=headers)
        except (OSError, sqlite3.Error):
            return JSONResponse({"ok": False, "error": "授权存储暂不可用"}, 503, headers=headers)
        except UnicodeError:
            return JSONResponse({"ok": False, "error": "文件需要 UTF-8 编码"}, 400, headers=headers)
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, 400, headers=headers)

    async def api_reveal_endpoints(_request: Request) -> JSONResponse:
        return JSONResponse({"ok": True, **supervisor.reveal_endpoints()}, headers={"Cache-Control": "no-store"})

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

                p = install_linux_desktop_entry()
                return True, f"已创建桌面与应用菜单图标: {p}"
            return False, "当前操作系统暂不支持自动创建桌面快捷方式"

        ok, msg = await asyncio.to_thread(_create)
        return JSONResponse({"ok": ok, "message": msg}, status_code=200 if ok else 400)

    async def api_masking_stats(_request: Request) -> JSONResponse:
        data = await asyncio.to_thread(supervisor.get_masking_stats)
        return JSONResponse(data, headers={"Cache-Control": "no-store"})

    routes = [
        Route("/", index, methods=["GET"]),
        Route("/api/health", api_health, methods=["GET"]),
        Route("/api/bootstrap", bootstrap, methods=["GET"]),
        Route("/api/secret/generate", api_secret_generate, methods=["POST"]),
        Route("/api/secret/validate", api_secret_validate, methods=["POST"]),
        Route("/api/cloudflared/install", api_install_cloudflared, methods=["POST"]),
        Route("/api/onboarding/complete", api_save_config, methods=["POST"]),
        Route("/api/config/preview", api_save_config, methods=["POST"]),
        Route("/api/config/apply", api_save_config, methods=["POST"]),
        Route("/api/config", api_save_config, methods=["POST"]),
        Route("/api/status", api_status, methods=["GET"]),
        Route("/api/events", api_events, methods=["GET"]),
        Route("/api/action/{name}", api_action, methods=["POST"]),
        Route("/api/clash/switch", api_clash_switch, methods=["POST"]),
        Route("/api/receipts", api_receipts, methods=["POST"]),
        Route("/api/logs", api_logs, methods=["GET"]),
        Route("/api/grants", api_grants, methods=["POST"]),
        Route("/api/reveal-endpoints", api_reveal_endpoints, methods=["POST"]),
        Route("/api/browse-folder", api_browse_folder, methods=["POST"]),
        Route("/api/update/check", api_update_check, methods=["GET"]),
        Route("/api/update/apply", api_update_apply, methods=["POST"]),
        Route("/api/update/status", api_update_status, methods=["GET"]),
        Route("/api/desktop-shortcut", api_desktop_shortcut, methods=["POST"]),
        Route("/api/masking-stats", api_masking_stats, methods=["GET"]),
    ]
    return Starlette(
        routes=routes,
        middleware=[Middleware(LocalhostSecurityMiddleware, csrf_token=csrf_token)],
    )
