"""Cross-platform configuration management & secret validation for AgentDock."""

from __future__ import annotations

import json
import os
import pathlib
import secrets
import shutil
import string
import sys
from dataclasses import asdict, dataclass, field
from typing import Any, Optional

from .platform_compat import (
    get_config_dir,
    get_data_dir,
    get_default_workspace,
    has_agentdock_systemd,
)

_SECRET_ALPHABET = string.ascii_letters + string.digits + "-_"
_DEFAULT_PLACEHOLDER = "change-me-to-a-long-random-string"
_CONFIG_FILENAME = "config.json"


def generate_secret(length: int = 28) -> str:
    """Generate a URL-safe CSPRNG secret token without slashes or whitespace."""
    n = max(16, min(64, int(length)))
    return "".join(secrets.choice(_SECRET_ALPHABET) for _ in range(n))


def evaluate_secret(secret: str) -> dict[str, Any]:
    """Validate and rate a secret token while allowing user choice of fixed vs random."""
    s = (secret or "").strip()
    warnings: list[str] = []
    if not s:
        return {
            "valid": False,
            "length": 0,
            "strength": "invalid",
            "error": "Secret 不能为空",
            "warnings": [],
        }
    if s == _DEFAULT_PLACEHOLDER:
        return {
            "valid": False,
            "length": len(s),
            "strength": "invalid",
            "error": "不能使用默认占位符 Secret",
            "warnings": [],
        }
    if any(ch.isspace() or ch in "/?#&=%\\" for ch in s):
        return {
            "valid": False,
            "length": len(s),
            "strength": "invalid",
            "error": "Secret 不能包含空格或 URL 保留字符（/ ? # & = % \\）",
            "warnings": [],
        }
    if len(s) < 6:
        return {
            "valid": False,
            "length": len(s),
            "strength": "weak",
            "error": "Secret 过短，至少需要 6 个字符",
            "warnings": ["建议至少 12~24 位随机字符，避免公网 URL 路径被枚举"],
        }

    classes = sum([
        any(c.islower() for c in s),
        any(c.isupper() for c in s),
        any(c.isdigit() for c in s),
        any(c in "-_" for c in s),
    ])
    if len(s) < 12 or classes < 2:
        strength = "weak"
        warnings.append("长度较短或字符种类偏少，仅建议在个人固定低暴露场景使用；推荐 16~32 位混合字符。")
    elif len(s) < 20 or classes < 3:
        strength = "medium"
        if len(s) < 16:
            warnings.append("固定记忆型 Secret 可用；若追求更高公网抗爆破能力建议 20 位以上。")
    else:
        strength = "strong"

    return {
        "valid": True,
        "length": len(s),
        "strength": strength,
        "error": "",
        "warnings": warnings,
    }


def mask_secret(secret: str) -> str:
    """Return safely masked representation of a secret for UI/logs."""
    s = (secret or "").strip()
    if not s:
        return "(未设置)"
    if len(s) <= 8:
        return s[:2] + "•" * max(4, len(s) - 2)
    return f"{s[:4]}{'•' * 8}{s[-4:]}"


@dataclass
class AgentDockConfig:
    schema_version: int = 1
    onboarding_completed: bool = False
    secret_mode: str = "random"  # "random" | "custom"
    secret: str = ""
    port: int = 8322
    ctrl_port: int = 18322
    workspace: str = ""
    roots: list[str] = field(default_factory=list)
    guard_mode: str = "strict"  # "strict" | "compat"
    no_confirm: bool = False
    stateless_http: bool = True
    max_chars: int = 16000
    sandbox: str = ""  # "" | "bwrap" (Linux only)
    tunnel_mode: str = "quick"  # "named_token" | "named_config" | "quick" | "off"
    tunnel_token: str = ""
    tunnel_name: str = ""
    public_domain: str = ""
    tunnel_protocol: str = "auto"  # "auto" | "http2" | "quic"
    clash_enabled: bool = False
    clash_api: str = "http://127.0.0.1:9097"
    clash_group: str = ""
    runtime_backend: str = "auto"  # "auto" | "systemd" | "managed"
    autostart: bool = False
    update_prerelease: bool = True
    github_mirror: str = ""

    def __post_init__(self) -> None:
        if not self.workspace:
            self.workspace = str(get_default_workspace())
        if not self.roots:
            self.roots = [self.workspace]

    def mcp_local_url(self) -> str:
        sec = self.secret or "<SECRET>"
        return f"http://127.0.0.1:{self.port}/{sec}/mcp"

    def mcp_public_url(self) -> str:
        if not self.public_domain:
            return ""
        domain = self.public_domain.strip()
        if not domain.startswith(("http://", "https://")):
            domain = f"https://{domain}"
        domain = domain.rstrip("/")
        sec = self.secret or "<SECRET>"
        return f"{domain}/{sec}/mcp"

    def to_public_dict(self, include_secrets: bool = False) -> dict[str, Any]:
        """Return dict safe for UI rendering (masks secret/tunnel_token unless requested)."""
        d = asdict(self)
        d["secret_masked"] = mask_secret(self.secret)
        d["has_secret"] = bool(self.secret)
        d["has_tunnel_token"] = bool(self.tunnel_token)
        d["mcp_local_url_masked"] = f"http://127.0.0.1:{self.port}/{mask_secret(self.secret)}/mcp"
        if self.public_domain:
            dom = self.public_domain if self.public_domain.startswith("http") else f"https://{self.public_domain}"
            d["mcp_public_url_masked"] = f"{dom.rstrip('/')}/{mask_secret(self.secret)}/mcp"
        else:
            d["mcp_public_url_masked"] = ""
        if not include_secrets:
            d["secret"] = ""
            d["tunnel_token"] = ""
        return d


def config_file_path() -> pathlib.Path:
    return get_config_dir() / _CONFIG_FILENAME


def legacy_env_path() -> pathlib.Path:
    return get_config_dir() / "env"


def _parse_kv_env(path: pathlib.Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.is_file():
        return data
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        if k.startswith("export "):
            k = k[7:].strip()
        v = v.strip().strip('"').strip("'")
        data[k] = v
    return data


def _truthy(val: str) -> bool:
    return val.strip().lower() in ("1", "true", "on", "yes")


def detect_cloudflared_yml(target_port: int = 8322, cf_yml: Optional[pathlib.Path] = None) -> tuple[str, str]:
    """Read (tunnel_id_or_name, public_hostname) from ~/.cloudflared/config.yml if present."""
    yml_path = cf_yml or (pathlib.Path.home() / ".cloudflared" / "config.yml")
    if not yml_path.is_file():
        return "", ""
    try:
        import yaml

        data = yaml.safe_load(yml_path.read_text(encoding="utf-8", errors="replace")) or {}
        if not isinstance(data, dict):
            return "", ""
        tunnel_id = str(data.get("tunnel", "") or "").strip()
        ingress = data.get("ingress") or []
        fallback_host = ""
        if isinstance(ingress, list):
            for rule in ingress:
                if not isinstance(rule, dict):
                    continue
                host = str(rule.get("hostname", "") or "").strip()
                svc = str(rule.get("service", "") or "").strip()
                if not host or "*" in host:
                    continue
                if not fallback_host:
                    fallback_host = host
                if f":{target_port}" in svc or "127.0.0.1" in svc or "localhost" in svc:
                    return tunnel_id, host
        return tunnel_id, fallback_host
    except Exception:
        return "", ""


def import_legacy_env(env_path: Optional[pathlib.Path] = None) -> Optional[AgentDockConfig]:
    """Read existing ~/.config/agentdock/env into an AgentDockConfig without modifying env file."""
    path = env_path or legacy_env_path()
    kv = _parse_kv_env(path)
    if not kv or not kv.get("AGENTDOCK_SECRET"):
        return None

    raw_roots = kv.get("AGENTDOCK_ROOTS", "")
    roots = [r.strip() for r in raw_roots.split(os.pathsep) if r.strip()]
    workspace = kv.get("AGENTDOCK_WORKSPACE") or str(get_default_workspace())
    if not roots:
        roots = [workspace]

    port = int(kv.get("AGENTDOCK_PORT", "8322"))
    secret = kv["AGENTDOCK_SECRET"]
    domain = kv.get("AGENTDOCK_DOMAIN", "").strip()
    tunnel_name = kv.get("AGENTDOCK_TUNNEL_NAME", "").strip()
    tunnel_token = kv.get("AGENTDOCK_TUNNEL_TOKEN", "").strip()

    # Auto-discover hostname / tunnel ID from ~/.cloudflared/config.yml if env omitted AGENTDOCK_DOMAIN
    cf_tunnel, cf_host = detect_cloudflared_yml(target_port=port)
    if not domain and cf_host:
        domain = cf_host
    if not tunnel_name and cf_tunnel:
        tunnel_name = cf_tunnel

    tunnel_mode = "quick"
    if tunnel_token:
        tunnel_mode = "named_token"
    elif tunnel_name or domain:
        tunnel_mode = "named_config"

    return AgentDockConfig(
        onboarding_completed=True,
        secret_mode="custom" if len(secret) < 20 else "random",
        secret=secret,
        port=port,
        workspace=workspace,
        roots=roots,
        guard_mode=kv.get("AGENTDOCK_GUARD_MODE", "strict").lower() or "strict",
        no_confirm=_truthy(kv.get("AGENTDOCK_NO_CONFIRM", "0")),
        stateless_http=_truthy(kv.get("AGENTDOCK_STATELESS", "1")),
        max_chars=int(kv.get("AGENTDOCK_MAX_CHARS", "16000")),
        sandbox="" if kv.get("AGENTDOCK_SANDBOX", "") in ("", "off", "0") else "bwrap",
        tunnel_mode=tunnel_mode,
        tunnel_token=tunnel_token,
        tunnel_name=tunnel_name,
        public_domain=domain,
        tunnel_protocol=kv.get("AGENTDOCK_TUNNEL_PROTOCOL", "auto") or "auto",
        clash_enabled=has_agentdock_systemd() or bool(kv.get("AGENTDOCK_CLASH_API")),
        clash_api=kv.get("AGENTDOCK_CLASH_API", "http://127.0.0.1:9097"),
        clash_group=kv.get("AGENTDOCK_CLASH_GROUP", ""),
        runtime_backend="systemd" if has_agentdock_systemd() else "managed",
    )


def _coerce_bool(val: Any, default: bool) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("1", "true", "on", "yes"):
            return True
        if s in ("0", "false", "off", "no", ""):
            return False
    if isinstance(val, (int, float)):
        return bool(val)
    return default


def _coerce_int(val: Any, default: int, lo: int, hi: int) -> int:
    if isinstance(val, bool):
        return default
    try:
        n = int(val)
    except (TypeError, ValueError):
        return default
    return n if lo <= n <= hi else default


def _sanitize_config_dict(raw: dict[str, Any]) -> AgentDockConfig:
    """Coerce and sanitize loaded config.json values into a valid AgentDockConfig."""
    workspace_raw = raw.get("workspace", "")
    workspace = str(workspace_raw).strip() if isinstance(workspace_raw, str) else ""
    if not workspace:
        workspace = str(get_default_workspace())

    roots_raw = raw.get("roots")
    if isinstance(roots_raw, list):
        roots = [str(r).strip() for r in roots_raw if isinstance(r, (str, pathlib.Path)) and str(r).strip()]
    elif isinstance(roots_raw, str):
        roots = [r.strip() for r in roots_raw.replace("\n", os.pathsep).split(os.pathsep) if r.strip()]
    else:
        roots = [workspace]
    if not roots:
        roots = [workspace]

    guard_mode = str(raw.get("guard_mode", "strict") or "strict").strip().lower()
    if guard_mode not in ("strict", "compat"):
        guard_mode = "strict"

    tunnel_mode = str(raw.get("tunnel_mode", "quick") or "quick").strip()
    if tunnel_mode not in ("named_token", "named_config", "quick", "off"):
        tunnel_mode = "quick"

    tunnel_protocol = str(raw.get("tunnel_protocol", "auto") or "auto").strip()
    if tunnel_protocol not in ("auto", "http2", "quic"):
        tunnel_protocol = "auto"

    secret_mode = str(raw.get("secret_mode", "random") or "random").strip()
    if secret_mode not in ("random", "custom"):
        secret_mode = "random"

    runtime_backend = str(raw.get("runtime_backend", "auto") or "auto").strip()
    if runtime_backend not in ("auto", "systemd", "managed"):
        runtime_backend = "auto"

    return AgentDockConfig(
        schema_version=_coerce_int(raw.get("schema_version"), 1, 1, 10),
        onboarding_completed=_coerce_bool(raw.get("onboarding_completed"), False),
        secret_mode=secret_mode,
        secret=str(raw.get("secret", "") or "").strip() if isinstance(raw.get("secret", ""), str) else "",
        port=_coerce_int(raw.get("port"), 8322, 1024, 65535),
        ctrl_port=_coerce_int(raw.get("ctrl_port"), 18322, 1024, 65535),
        workspace=workspace,
        roots=roots,
        guard_mode=guard_mode,
        no_confirm=_coerce_bool(raw.get("no_confirm"), False),
        stateless_http=_coerce_bool(raw.get("stateless_http"), True),
        max_chars=_coerce_int(raw.get("max_chars"), 16000, 1000, 200000),
        sandbox=str(raw.get("sandbox", "") or "").strip() if isinstance(raw.get("sandbox", ""), str) else "",
        tunnel_mode=tunnel_mode,
        tunnel_token=str(raw.get("tunnel_token", "") or "").strip() if isinstance(raw.get("tunnel_token", ""), str) else "",
        tunnel_name=str(raw.get("tunnel_name", "") or "").strip() if isinstance(raw.get("tunnel_name", ""), str) else "",
        public_domain=str(raw.get("public_domain", "") or "").strip() if isinstance(raw.get("public_domain", ""), str) else "",
        tunnel_protocol=tunnel_protocol,
        clash_enabled=_coerce_bool(raw.get("clash_enabled"), False),
        clash_api=(str(raw.get("clash_api", "") or "").strip() if isinstance(raw.get("clash_api", ""), str) else "") or "http://127.0.0.1:9097",
        clash_group=str(raw.get("clash_group", "") or "").strip() if isinstance(raw.get("clash_group", ""), str) else "",
        runtime_backend=runtime_backend,
        autostart=_coerce_bool(raw.get("autostart"), False),
        update_prerelease=_coerce_bool(raw.get("update_prerelease"), True),
        github_mirror=str(raw.get("github_mirror", "") or "").strip() if isinstance(raw.get("github_mirror", ""), str) else "",
    )


def load_config() -> AgentDockConfig:
    """Load config.json if present; recover safely on corruption/bad types."""
    p = config_file_path()
    if p.is_file():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("config.json root must be a JSON object")
            cfg = _sanitize_config_dict(raw)
        except Exception as exc:
            print(f"[AgentDock] warning: failed to parse {p}: {exc}; falling back to defaults", file=sys.stderr)
            legacy = import_legacy_env()
            return legacy if legacy is not None else AgentDockConfig(onboarding_completed=False)

        if cfg.tunnel_mode in ("named_config", "named_token") and not cfg.public_domain:
            cf_tunnel, cf_host = detect_cloudflared_yml(target_port=cfg.port)
            if cf_host:
                cfg.public_domain = cf_host
            if not cfg.tunnel_name and cf_tunnel:
                cfg.tunnel_name = cf_tunnel
        return cfg

    legacy = import_legacy_env()
    if legacy is not None:
        return legacy
    return AgentDockConfig(onboarding_completed=False)


def save_config(cfg: AgentDockConfig) -> pathlib.Path:
    """Persist AgentDockConfig atomically with restrictive owner-only file mode on POSIX."""
    p = config_file_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".json.tmp")
    payload = json.dumps(asdict(cfg), ensure_ascii=False, indent=2) + "\n"
    tmp.write_text(payload, encoding="utf-8")
    if os.name == "posix":
        os.chmod(tmp, 0o600)
    shutil.move(str(tmp), str(p))
    return p


def build_server_env(cfg: AgentDockConfig) -> dict[str, str]:
    """Construct clean OS-native AGENTDOCK_* environment variables for server.py."""
    env = os.environ.copy()
    data_dir = get_data_dir()
    env.update({
        "AGENTDOCK_SECRET": cfg.secret,
        "AGENTDOCK_PORT": str(cfg.port),
        "AGENTDOCK_WORKSPACE": cfg.workspace,
        "AGENTDOCK_ROOTS": os.pathsep.join(cfg.roots),
        "AGENTDOCK_GUARD_MODE": cfg.guard_mode,
        "AGENTDOCK_NO_CONFIRM": "1" if cfg.no_confirm else "0",
        "AGENTDOCK_STATELESS": "1" if cfg.stateless_http else "0",
        "AGENTDOCK_MAX_CHARS": str(cfg.max_chars),
        "AGENTDOCK_SANDBOX": cfg.sandbox or "",
        "AGENTDOCK_DOMAIN": cfg.public_domain or "",
        "AGENTDOCK_LOG_DIR": str(data_dir / "logs"),
        "AGENTDOCK_BACKUP_DIR": str(data_dir / "backups"),
        "AGENTDOCK_MEMORY_DIR": str(data_dir / "memory"),
        "PYTHONUNBUFFERED": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
    })
    return env


def resolve_runtime_backend(cfg: AgentDockConfig) -> str:
    """Resolve 'auto' backend to 'systemd' (if installed on Linux) or 'managed'."""
    if cfg.runtime_backend in ("systemd", "managed"):
        if cfg.runtime_backend == "systemd" and not has_agentdock_systemd():
            return "managed"
        return cfg.runtime_backend
    return "systemd" if has_agentdock_systemd() else "managed"
