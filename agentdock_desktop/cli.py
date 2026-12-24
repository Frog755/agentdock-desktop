"""CLI subcommands for AgentDock Desktop: config, status, service, and docs."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any, Optional

from . import __version__
from .config import (
    AgentDockConfig,
    config_file_path,
    legacy_env_path,
    load_config,
    resolve_runtime_backend,
    save_config,
)
from .docs_bundle import ensure_installed_docs, installed_docs_paths
from .platform_compat import get_data_dir, set_autostart
from .supervisor import AgentDockSupervisor, is_port_in_use, sync_legacy_env
from .web_api import _apply_config_patch

CLI_SUBCOMMANDS = ("config", "status", "service", "docs")

_READONLY_FIELDS = frozenset({"schema_version"})
_SECRET_FIELDS = frozenset({"secret", "tunnel_token"})
_EDITABLE_FIELDS = [f for f in dataclasses.fields(AgentDockConfig) if f.name not in _READONLY_FIELDS]
_VALID_FIELDS = frozenset(f.name for f in _EDITABLE_FIELDS)
# Typed by default value: f.type is only a string here (config.py uses `from __future__ import annotations`).
_BOOL_FIELDS = frozenset(f.name for f in _EDITABLE_FIELDS if type(f.default) is bool)
_INT_FIELDS = frozenset(f.name for f in _EDITABLE_FIELDS if type(f.default) is int)


def _control_plane_request(
    port: int,
    path: str,
    method: str = "GET",
    payload: Optional[dict[str, Any]] = None,
    timeout: float = 5.0,
) -> Optional[dict[str, Any]]:
    if not is_port_in_use(port):
        return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except Exception:
            return {"ok": False, "error": f"HTTP {exc.code}"}
    except Exception:
        return None


def _parse_typed_value(key: str, raw: str) -> Any:
    if key not in _VALID_FIELDS:
        valid = ", ".join(sorted(_VALID_FIELDS))
        raise ValueError(f"未知配置项 '{key}'；支持字段: {valid}")
    if key in _BOOL_FIELDS:
        low = raw.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
        raise ValueError(f"'{key}' 需要布尔值 (true/false/1/0)，收到: {raw!r}")
    if key in _INT_FIELDS:
        try:
            return int(raw.strip())
        except ValueError as exc:
            raise ValueError(f"'{key}' 需要整数，收到: {raw!r}") from exc
    if key == "roots":
        s = raw.strip()
        if s.startswith("["):
            parsed = json.loads(s)
            if not isinstance(parsed, list):
                raise ValueError("'roots' JSON 必须是数组")
            return [str(x).strip() for x in parsed if str(x).strip()]
        sep = "," if "," in s and os.pathsep != "," else os.pathsep
        items = [x.strip() for x in s.replace("\n", sep).split(sep) if x.strip()]
        return items
    return raw


def _cmd_config_show(args: argparse.Namespace) -> int:
    cfg = load_config()
    docs = ensure_installed_docs(force=False)
    data = {
        "ok": True,
        "version": __version__,
        "backend": resolve_runtime_backend(cfg),
        "control_url": f"http://127.0.0.1:{cfg.ctrl_port or 18322}",
        "paths": {
            "config_file": str(config_file_path()),
            "data_dir": str(get_data_dir()),
            "docs_dir": str(docs["docs_dir"]),
            "agent_guide": str(docs["agent_guide"]),
        },
        "config": cfg.to_public_dict(include_secrets=bool(args.show_secrets)),
    }
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    print(f"AgentDock Desktop v{__version__} (backend={data['backend']})")
    print(f"  Config : {data['paths']['config_file']}")
    print(f"  Docs   : {data['paths']['docs_dir']}")
    print(f"  Guide  : {data['paths']['agent_guide']}")
    print(f"  Web UI : {data['control_url']}")
    for k, v in data["config"].items():
        print(f"  {k} = {json.dumps(v, ensure_ascii=False)}")
    return 0


def _cmd_config_get(args: argparse.Namespace) -> int:
    key = args.key.strip()
    if key not in _VALID_FIELDS and key != "schema_version":
        print(f"错误: 未知配置项 '{key}'", file=sys.stderr)
        return 1
    cfg = load_config()
    pub = cfg.to_public_dict(include_secrets=bool(args.show_secrets))
    val = pub.get(key)
    if args.json:
        print(json.dumps({"ok": True, "key": key, "value": val}, ensure_ascii=False))
    elif isinstance(val, (list, dict)):
        print(json.dumps(val, ensure_ascii=False))
    else:
        print(val)
    return 0


def _cmd_config_set(args: argparse.Namespace) -> int:
    patch: dict[str, Any] = {}
    for item in args.items:
        if "=" not in item:
            print(f"错误: 参数格式必须为 key=value，收到: {item!r}", file=sys.stderr)
            return 1
        k, v = item.split("=", 1)
        k = k.strip()
        try:
            patch[k] = _parse_typed_value(k, v)
        except ValueError as exc:
            print(f"错误: {exc}", file=sys.stderr)
            return 1

    if "secret" in patch and "secret_mode" not in patch:
        patch["secret_mode"] = "custom"

    cur = load_config()
    ctrl_port = cur.ctrl_port or 18322
    updated, err = _apply_config_patch(cur, patch)
    if err or updated is None:
        print(f"错误: {err or '配置校验失败'}", file=sys.stderr)
        return 1

    save_config(updated)
    docs = ensure_installed_docs(force=False)
    backend = resolve_runtime_backend(updated)
    if backend == "systemd" or legacy_env_path().is_file():
        sync_legacy_env(updated)
    if "autostart" in patch:
        set_autostart(updated.autostart)

    # Notify running desktop control plane if alive so in-memory config/UI stays in sync
    api_res = _control_plane_request(
        ctrl_port,
        "/api/config",
        method="POST",
        payload={**patch, "restart_now": bool(args.restart)},
        timeout=20.0 if args.restart else 5.0,
    )
    action_res = api_res.get("action") if isinstance(api_res, dict) else None
    if api_res is None and args.restart:
        if backend == "systemd":
            sup = AgentDockSupervisor(updated, enable_watchdog_loop=False)
            action_res = sup.restart_all()
        else:
            action_res = {
                "ok": False,
                "backend": "managed",
                "detail": "desktop control plane is not running; config saved for next launch",
            }

    out = {
        "ok": True,
        "updated_keys": sorted(patch.keys()),
        "backend": backend,
        "notified_running_app": api_res is not None,
        "action": action_res,
        "agent_guide": str(docs["agent_guide"]),
        "config": updated.to_public_dict(include_secrets=False),
    }
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"已更新配置: {', '.join(out['updated_keys'])}")
        if action_res is not None:
            print(f"服务操作: ok={action_res.get('ok')} ({action_res.get('detail', '')})")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config()
    ctrl_port = cfg.ctrl_port or 18322
    inc_pub = "1" if args.public else "0"
    inc_clash = "1" if args.clash else "0"
    res = _control_plane_request(ctrl_port, f"/api/status?public={inc_pub}&clash={inc_clash}&fresh=1", timeout=8.0)
    if isinstance(res, dict) and res.get("ok") and isinstance(res.get("status"), dict):
        snap = res["status"]
    else:
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        snap = sup.probe_status(include_public=bool(args.public), include_clash=bool(args.clash))

    if args.json:
        print(json.dumps({"ok": True, "status": snap}, ensure_ascii=False, indent=2))
        return 0
    print(f"状态: {snap.get('overall')} — {snap.get('headline')}")
    print(f"模式: {snap.get('backend')} | 本地服务: {snap.get('server', {}).get('running')} | 隧道: {snap.get('tunnel', {}).get('running')}")
    eps = snap.get("endpoints", {})
    print(f"本地 MCP: {eps.get('local_mcp_masked', '')}")
    if eps.get("public_mcp_masked"):
        print(f"公网 MCP: {eps.get('public_mcp_masked')}")
    return 0


def _cmd_service(args: argparse.Namespace) -> int:
    cfg = load_config()
    ctrl_port = cfg.ctrl_port or 18322
    act = args.action
    res = _control_plane_request(ctrl_port, f"/api/action/{act}", method="POST", payload={}, timeout=25.0)
    if res is None:
        sup = AgentDockSupervisor(cfg, enable_watchdog_loop=False)
        if sup.backend() != "systemd" and act in ("start", "restart", "restart-server", "restart-tunnel"):
            res = {
                "ok": False,
                "backend": sup.backend(),
                "error": "managed 模式下需先启动 AgentDock 桌面端（或使用 systemd 后端）",
            }
        else:
            res = getattr(sup, act.replace("-", "_"))()

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"{act}: ok={res.get('ok')} {res.get('detail') or res.get('error') or ''}".strip())
    return 0 if res.get("ok") else 1


def _cmd_docs(args: argparse.Namespace) -> int:
    paths = installed_docs_paths()
    if args.sync or not paths["agent_guide"].is_file():
        paths = ensure_installed_docs(force=True)
    if args.print:
        guide = paths["agent_guide"]
        print(guide.read_text(encoding="utf-8") if guide.is_file() else "")
        return 0
    str_paths = {k: str(v) for k, v in paths.items()}
    if args.json:
        print(json.dumps({"ok": True, "paths": str_paths}, ensure_ascii=False, indent=2))
        return 0
    print("AgentDock Desktop 本地文档已就绪:")
    for k, v in str_paths.items():
        print(f"  {k}: {v}")
    return 0


def run_cli(argv: list[str]) -> int:
    """Dispatch CLI subcommands (`config`, `status`, `service`, `docs`)."""
    parser = argparse.ArgumentParser(prog="AgentDock", description="AgentDock Desktop CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_cfg = sub.add_parser("config", help="查看或修改 AgentDock 配置")
    cfg_sub = p_cfg.add_subparsers(dest="cfg_cmd", required=True)

    p_show = cfg_sub.add_parser("show", help="显示当前配置与路径")
    p_show.add_argument("--json", action="store_true", help="JSON 格式输出")
    p_show.add_argument("--show-secrets", action="store_true", help="显示完整 Secret/Token")
    p_show.set_defaults(func=_cmd_config_show)

    p_get = cfg_sub.add_parser("get", help="读取单个配置项")
    p_get.add_argument("key", help="配置字段名")
    p_get.add_argument("--json", action="store_true", help="JSON 格式输出")
    p_get.add_argument("--show-secrets", action="store_true", help="显示完整 Secret/Token")
    p_get.set_defaults(func=_cmd_config_get)

    p_set = cfg_sub.add_parser("set", help="设置一个或多个配置项 (key=value)")
    p_set.add_argument("items", nargs="+", help="形如 tunnel_protocol=http2 的键值对")
    p_set.add_argument("--restart", action="store_true", help="保存后重启服务使其生效")
    p_set.add_argument("--json", action="store_true", help="JSON 格式输出")
    p_set.set_defaults(func=_cmd_config_set)

    p_st = sub.add_parser("status", help="查看当前服务、隧道与公网状态")
    p_st.add_argument("--public", action="store_true", help="包含公网域名连通性探测")
    p_st.add_argument("--clash", action="store_true", help="包含 Clash 出口节点信息")
    p_st.add_argument("--json", action="store_true", help="JSON 格式输出")
    p_st.set_defaults(func=_cmd_status)

    p_srv = sub.add_parser("service", help="控制 MCP 服务与隧道启停")
    p_srv.add_argument("action", choices=["start", "stop", "restart", "restart-server", "restart-tunnel"])
    p_srv.add_argument("--json", action="store_true", help="JSON 格式输出")
    p_srv.set_defaults(func=_cmd_service)

    p_docs = sub.add_parser("docs", help="查看或刷新本机安装的使用与 Agent 指南文档")
    p_docs.add_argument("--sync", action="store_true", help="强制从安装包重新覆盖生成本地文档")
    p_docs.add_argument("--print", action="store_true", help="打印 AGENT_GUIDE.md 内容")
    p_docs.add_argument("--json", action="store_true", help="JSON 格式输出")
    p_docs.set_defaults(func=_cmd_docs)

    args = parser.parse_args(argv)
    return int(args.func(args))
