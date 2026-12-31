"""Cross-platform configuration management & secret validation for AgentDock."""

from __future__ import annotations

import json
import os
import pathlib
import re
import secrets
import tempfile
import string
import sys
from dataclasses import asdict, dataclass, field, fields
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


def _invalid_secret(length: int, error: str, strength: str = "invalid", warnings: tuple[str, ...] = ()) -> dict[str, Any]:
    return {
        "valid": False,
        "length": length,
        "strength": strength,
        "error": error,
        "warnings": list(warnings),
    }


def evaluate_secret(secret: str) -> dict[str, Any]:
    """Validate and rate a secret token while allowing user choice of fixed vs random."""
    s = (secret or "").strip()
    if not s:
        return _invalid_secret(0, "Secret 不能为空")
    if s == _DEFAULT_PLACEHOLDER:
        return _invalid_secret(len(s), "不能使用默认占位符 Secret")
    if any(ch.isspace() or ch in "/?#&=%\\" for ch in s):
        return _invalid_secret(len(s), "Secret 不能包含空格或 URL 保留字符（/ ? # & = % \\）")
    if len(s) < 6:
        return _invalid_secret(
            len(s),
            "Secret 过短，至少需要 6 个字符",
            strength="weak",
            warnings=("建议至少 12~24 位随机字符，避免公网 URL 路径被枚举",),
        )

    warnings: list[str] = []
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


def public_base_url(domain: str) -> str:
    domain = domain.strip().removesuffix("/")
    match = re.fullmatch(r"(?:https?://)?[a-zA-Z0-9.-]+(?::([0-9]{1,5}))?", domain)
    if not match or (match[1] and not 1 <= int(match[1]) <= 65535):
        return ""
    return domain if "://" in domain else f"https://{domain}"


def mask_secret(secret: str) -> str:
    """Return safely masked representation of a secret for UI/logs."""
    s = (secret or "").strip()
    if not s:
        return "(未设置)"
    if len(s) <= 12:
        return "•" * 8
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
    sensitive_read_guard: bool = True
    sensitive_read_allow: list[str] = field(default_factory=list)
    privacy_mask_enabled: bool = False
    privacy_mask_personal: bool = False
    privacy_mask_unmask_inbound: bool = True
    privacy_mask_words: list[str] = field(default_factory=list)
    privacy_mask_allow: list[str] = field(default_factory=list)
    tools_disable: list[str] = field(default_factory=list)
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

    def to_public_dict(self, include_secrets: bool = False) -> dict[str, Any]:
        """Return dict safe for UI rendering (masks secret/tunnel_token unless requested)."""
        d = asdict(self)
        d["secret_masked"] = mask_secret(self.secret)
        d["has_secret"] = bool(self.secret)
        d["has_tunnel_token"] = bool(self.tunnel_token)
        d["mcp_local_url_masked"] = f"http://127.0.0.1:{self.port}/{mask_secret(self.secret)}/mcp"
        dom = public_base_url(self.public_domain)
        if not dom and not include_secrets:
            # Legacy settings may contain a URL with embedded credentials.
            d["public_domain"] = ""
        if dom and self.tunnel_mode in ("named_token", "named_config"):
            d["mcp_public_url_masked"] = f"{dom.rstrip('/')}/{mask_secret(self.secret)}/mcp"
        else:
            d["mcp_public_url_masked"] = ""
        if not include_secrets:
            d["secret"] = ""
            d["tunnel_token"] = ""
        return d


# Allowed values of enum-like string fields; anything else falls back to the field default.
ENUM_CHOICES: dict[str, tuple[str, ...]] = {
    "secret_mode": ("random", "custom"),
    "guard_mode": ("strict", "compat"),
    "tunnel_mode": ("named_token", "named_config", "quick", "off"),
    "tunnel_protocol": ("auto", "http2", "quic"),
    "runtime_backend": ("auto", "systemd", "managed"),
}
# Inclusive (min, max) for integer fields loaded from config.json.
_INT_RANGES: dict[str, tuple[int, int]] = {
    "schema_version": (1, 10),
    "port": (1024, 65535),
    "ctrl_port": (1024, 65535),
    "max_chars": (1000, 200000),
}
_FIELD_DEFAULTS: dict[str, Any] = {f.name: f.default for f in fields(AgentDockConfig)}


def coerce_choice(name: str, value: Any) -> str:
    """Return str(value) stripped (and lower-cased for guard_mode) if allowed for *name*, else the field default."""
    choice = str(value).strip()
    if name == "guard_mode":
        choice = choice.lower()
    return choice if choice in ENUM_CHOICES[name] else _FIELD_DEFAULTS[name]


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

    # Empty workspace / roots are filled in by AgentDockConfig.__post_init__.
    return AgentDockConfig(
        onboarding_completed=True,
        secret_mode="custom" if len(secret) < 20 else "random",
        secret=secret,
        port=port,
        workspace=kv.get("AGENTDOCK_WORKSPACE", ""),
        roots=roots,
        guard_mode=kv.get("AGENTDOCK_GUARD_MODE", "strict").lower() or "strict",
        no_confirm=_coerce_bool(kv.get("AGENTDOCK_NO_CONFIRM", "0"), False),
        stateless_http=_coerce_bool(kv.get("AGENTDOCK_STATELESS", "1"), False),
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


def _sanitize_roots(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(r).strip() for r in raw if isinstance(r, (str, pathlib.Path)) and str(r).strip()]
    if isinstance(raw, str):
        return [r.strip() for r in raw.replace("\n", os.pathsep).split(os.pathsep) if r.strip()]
    return []


def _sanitize_str_list(raw: Any, sep: str = ",") -> list[str]:
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if isinstance(x, (str, pathlib.Path)) and str(x).strip()]
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return []
        if text.startswith("["):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except ValueError:
                pass
        return [x.strip() for x in text.replace("\n", sep).split(sep) if x.strip()]
    return []


def _sanitize_config_dict(raw: dict[str, Any]) -> AgentDockConfig:
    """Coerce and sanitize loaded config.json values into a valid AgentDockConfig.

    Empty workspace / roots are filled in by AgentDockConfig.__post_init__.
    """
    values: dict[str, Any] = {}
    for f in fields(AgentDockConfig):
        val = raw.get(f.name)
        if f.name == "roots":
            values[f.name] = _sanitize_roots(val)
        elif f.name == "sensitive_read_allow":
            values[f.name] = _sanitize_str_list(val, sep=os.pathsep)
        elif f.name in ("privacy_mask_words", "privacy_mask_allow", "tools_disable"):
            values[f.name] = _sanitize_str_list(val, sep=",")
        elif f.name in ENUM_CHOICES:
            values[f.name] = coerce_choice(f.name, val or f.default)
        elif f.name in _INT_RANGES:
            lo, hi = _INT_RANGES[f.name]
            values[f.name] = _coerce_int(val, f.default, lo, hi)
        elif isinstance(f.default, bool):
            values[f.name] = _coerce_bool(val, f.default)
        else:
            values[f.name] = (val.strip() if isinstance(val, str) else "") or f.default
    return AgentDockConfig(**values)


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


def write_private_file(p: pathlib.Path, payload: str) -> pathlib.Path:
    """Unique owner-only temporary file on the destination filesystem."""
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, p)
    finally:
        pathlib.Path(tmp).unlink(missing_ok=True)
    return p


def save_config(cfg: AgentDockConfig) -> pathlib.Path:
    return write_private_file(config_file_path(), json.dumps(asdict(cfg), ensure_ascii=False, indent=2) + "\n")


def agentdock_env_vars(cfg: AgentDockConfig, *, include_sandbox: bool) -> dict[str, str]:
    """Return the AGENTDOCK_* settings shared by the server process env and the legacy env file."""
    env = {
        "AGENTDOCK_SECRET": cfg.secret,
        "AGENTDOCK_PORT": str(cfg.port),
        "AGENTDOCK_WORKSPACE": cfg.workspace,
        "AGENTDOCK_ROOTS": os.pathsep.join(cfg.roots),
        "AGENTDOCK_GUARD_MODE": cfg.guard_mode,
        "AGENTDOCK_NO_CONFIRM": "1" if cfg.no_confirm else "0",
        "AGENTDOCK_STATELESS": "1" if cfg.stateless_http else "0",
        "AGENTDOCK_MAX_CHARS": str(cfg.max_chars),
    }
    if include_sandbox:
        env["AGENTDOCK_SANDBOX"] = cfg.sandbox or ""
    env["AGENTDOCK_DOMAIN"] = (cfg.public_domain if cfg.tunnel_mode in ("named_token", "named_config")
                                and public_base_url(cfg.public_domain) else "")
    if not cfg.sensitive_read_guard:
        env["AGENTDOCK_SENSITIVE_READ_GUARD"] = "0"
    if cfg.sensitive_read_allow:
        env["AGENTDOCK_SENSITIVE_READ_ALLOW"] = os.pathsep.join(cfg.sensitive_read_allow)
    if cfg.privacy_mask_enabled:
        env["AGENTDOCK_PRIVACY_MASK"] = "1"
    if cfg.privacy_mask_personal:
        env["AGENTDOCK_PRIVACY_MASK_PERSONAL"] = "1"
    if not cfg.privacy_mask_unmask_inbound:
        env["AGENTDOCK_PRIVACY_MASK_UNMASK"] = "0"
    if cfg.privacy_mask_words:
        env["AGENTDOCK_PRIVACY_MASK_WORDS"] = json.dumps(cfg.privacy_mask_words, ensure_ascii=False)
    if cfg.privacy_mask_allow:
        env["AGENTDOCK_PRIVACY_MASK_ALLOW"] = json.dumps(cfg.privacy_mask_allow, ensure_ascii=False)
    if cfg.tools_disable:
        env["AGENTDOCK_TOOLS_DISABLE"] = ",".join(cfg.tools_disable)
    return env


def build_server_env(cfg: AgentDockConfig) -> dict[str, str]:
    """Construct clean OS-native AGENTDOCK_* environment variables for server.py."""
    env = os.environ.copy()
    data_dir = get_data_dir()
    env.update(agentdock_env_vars(cfg, include_sandbox=True))
    env.update({
        "AGENTDOCK_LOG_DIR": str(data_dir / "logs"),
        "AGENTDOCK_GRANTS_DB": str(data_dir / "review-links.sqlite3"),
        "AGENTDOCK_BACKUP_DIR": str(data_dir / "backups"),
        "AGENTDOCK_MEMORY_DIR": str(data_dir / "memory"),
        "PYTHONUNBUFFERED": "1",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
    })
    return env


def resolve_runtime_backend(cfg: AgentDockConfig) -> str:
    """Resolve to 'managed', or to 'systemd' when not 'managed' and agentdock-server.service is installed."""
    if cfg.runtime_backend == "managed":
        return "managed"
    return "systemd" if has_agentdock_systemd() else "managed"
