"""Single-use settings plans. All writes run under the supervisor control lock."""
import hashlib
import os
from pathlib import Path
import secrets
import time
from dataclasses import fields

from .config import config_file_path, public_base_url

DESKTOP = {"ctrl_port"}
IMMEDIATE = {"autostart", "github_mirror", "update_prerelease", "secret_mode", "onboarding_completed"}
PRIVATE = {"secret", "tunnel_token", "clash_api", "github_mirror"}


def differences(old, new):
    return [f.name for f in fields(old) if getattr(old, f.name) != getattr(new, f.name)]


def disk_stamp():
    try:
        path = config_file_path()
        st = path.stat()
        # Editors and sync tools may preserve size and timestamps.
        return st.st_ino, st.st_size, st.st_mtime_ns, hashlib.sha256(path.read_bytes()).digest()
    except FileNotFoundError:
        return None


class SettingsChanges:
    def __init__(self, cfg, desktop_port):
        self.desktop_port = desktop_port
        self.plans = {}
        self.record(cfg)

    def record(self, cfg, previous=None):
        self.plans.clear()
        self.revision = secrets.token_urlsafe(16)
        self.current = cfg
        self.stamp = disk_stamp()
        self.previous = previous

    def public(self):
        return dict(self.current.to_public_dict(), revision=self.revision, can_undo=self.previous is not None)

    def matches(self, cfg, revision):
        return cfg == self.current and self.revision == revision and self.stamp == disk_stamp()

    def preview(self, target, restart, undo, runtime, *, hot_reload: bool = False):
        now = time.monotonic()
        self.plans = {k: p for k, p in self.plans.items() if p[0] > now}
        if len(self.plans) >= 8:
            self.plans.pop(next(iter(self.plans)))
        token = secrets.token_urlsafe(24)
        effective_restart = False if hot_reload else bool(restart)
        self.plans[token] = (now + 180, runtime, target, effective_restart, undo, bool(hot_reload))
        diff = []
        for key in differences(self.current, target):
            if hot_reload and key == "tools_disable":
                when = "hot_reload"
            else:
                when = "desktop" if key in DESKTOP else "now" if key in IMMEDIATE else "gateway"
            row = {"field": key, "when": when}
            if key not in PRIVATE and not (key == "public_domain" and self.current.public_domain
                                           and not public_base_url(self.current.public_domain)):
                row.update(before=getattr(self.current, key), after=getattr(target, key))
            diff.append(row)
        return {"ok": True, "plan": token, "changes": diff, "restart": effective_restart, "hot_reload": bool(hot_reload),
                "reversible": not undo and (self.reversible(target) if diff else bool(self.previous and effective_restart))}

    def validation_error(self, cfg):
        if cfg.public_domain and not public_base_url(cfg.public_domain):
            return "公网域名格式无效，请仅填写主机名与可选端口"
        if any(not Path(root).is_absolute() or os.pathsep in root or "\0" in root
               or "\n" in root or "\r" in root for root in cfg.roots):
            return "写入目录须为独立的绝对路径，不能包含路径列表分隔符或换行"
        if cfg.port == cfg.ctrl_port:
            return "网关与控制台需要不同的端口"
        if cfg.port == self.desktop_port:
            return "网关端口仍由控制台占用，请先重启桌面应用再修改"
        return ""

    def reversible(self, target):
        # A repair must never offer to reinstate an invalid legacy configuration.
        if self.validation_error(self.current):
            return False
        return self.current.onboarding_completed and not (
            {"secret", "tunnel_token"} & set(differences(self.current, target)))
