"""Bidirectional privacy masking engine (outbound redaction + inbound placeholder restoration).

All secret-to-placeholder mappings live strictly in bounded process memory (LRU + TTL) and are
never persisted to disk or written to audit logs.
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from typing import Any, Iterable, Optional

PLACEHOLDER_RE = re.compile(r"⟦AD_SECRET:([A-Z0-9_]{2,24}):([0-9a-f]{8})⟧")

# Only these tool arguments participate in inbound placeholder restoration.
UNMASK_ALLOWLIST: dict[str, frozenset[str]] = {
    "write_file": frozenset({"content"}),
    "edit_file": frozenset({"old_string", "new_string", "edits"}),
    "apply_patch": frozenset({"patch"}),
    "run_command": frozenset({"command", "commands", "stdin"}),
    "run_background": frozenset({"command"}),
}

# Arguments whose string value carries JSON-encoded structures that must be parsed before unmasking.
JSON_STRING_ARGS: dict[str, frozenset[str]] = {
    "edit_file": frozenset({"edits"}),
    "run_command": frozenset({"commands"}),
}


class UnresolvedPlaceholderError(ValueError):
    """Raised when a mutating/exec tool receives expired or unknown masking placeholders."""

    def __init__(self, placeholders: list[str]) -> None:
        self.placeholders = list(placeholders)
        shown = ", ".join(self.placeholders[:3])
        extra = f" 等 {len(self.placeholders)} 处" if len(self.placeholders) > 3 else ""
        super().__init__(
            f"隐私脱敏占位符已失效或不存在（{shown}{extra}），可能因服务重启或超过缓存有效期。"
            "为防止写坏文件，本次操作已中止；请重新读取源文件获取新占位符后再重试。"
        )

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,16384}?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")
_ANTHROPIC_KEY_RE = re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_STRIPE_KEY_RE = re.compile(r"\b[sr]k_(?:live|test)_[0-9a-zA-Z]{24,}\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{18,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_URL_PASS_RE = re.compile(
    r"\b((?:https?|postgres(?:ql)?|mysql|redis|rediss|amqp|amqps|mongodb(?:\+srv)?)://[^:\s/@]{1,64}:)([^@\s/]{4,128})(@)"
)
_KV_SECRET_RE = re.compile(
    r"""(?i)\b([A-Z0-9_]*(?:API_KEY|ACCESS_KEY|SECRET_KEY|CLIENT_SECRET|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|SIGNING_KEY))(\s*[:=]\s*)(["']?)([^\s"'`<>]{12,160})(\3)"""
)

# Layer 2 (optional personal PII)
_CN_ID_RE = re.compile(r"(?<!\d)([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?!\d)")
_CN_PHONE_RE = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
_BANK_CARD_RE = re.compile(r"(?<!\d)([3-6]\d{12,18})(?!\d)")
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,128}\.[A-Za-z]{2,24})\b")

_PLACEHOLDER_NOISE = (
    "change-me", "changeme", "your_", "your-", "example", "sample", "dummy", "placeholder",
    "redacted", "xxxxxxxx", "12345678", "test_key", "fake_key", "ad_secret",
)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = collections.Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_likely_secret_value(val: str) -> bool:
    if not val or "⟦AD_SECRET:" in val:
        return False
    low = val.lower()
    if any(tok in low for tok in _PLACEHOLDER_NOISE):
        return False
    if val.startswith(("$", "${", "%", "{{", "<")):
        return False
    if len(set(val)) < 5:
        return False
    return _shannon_entropy(val) >= 3.0


def _valid_cn_id(code: str) -> bool:
    if len(code) != 18 or not code[:17].isdigit():
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    checks = "10X98765432"
    total = sum(int(ch) * w for ch, w in zip(code[:17], weights))
    return code[17].upper() == checks[total % 11]


def _valid_luhn(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _parse_list_env(raw: str) -> list[str]:
    text = (raw or "").strip()
    if not text:
        return []
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except ValueError:
            pass
    return [x.strip() for x in text.replace("\n", ",").split(",") if x.strip()]


class BoundedSecretVault:
    """Thread-safe in-memory LRU+TTL bidirectional placeholder map (never persisted)."""

    def __init__(self, max_entries: int = 2048, ttl_sec: float = 7200.0) -> None:
        self._key = secrets.token_bytes(32)
        self._max_entries = max(16, int(max_entries))
        self._ttl_sec = max(60.0, float(ttl_sec))
        self._lock = threading.Lock()
        self._p2v: collections.OrderedDict[str, tuple[str, float]] = collections.OrderedDict()

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, (_v, exp) in self._p2v.items() if exp <= now]
        for k in expired:
            self._p2v.pop(k, None)
        while len(self._p2v) > self._max_entries:
            self._p2v.popitem(last=False)

    def mask(self, kind: str, raw: str) -> str:
        clean_kind = re.sub(r"[^A-Z0-9_]", "_", (kind or "SECRET").upper())[:24] or "SECRET"
        tag = hmac.new(self._key, f"{clean_kind}:{raw}".encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        placeholder = f"⟦AD_SECRET:{clean_kind}:{tag}⟧"
        now = time.monotonic()
        with self._lock:
            self._p2v[placeholder] = (raw, now + self._ttl_sec)
            self._p2v.move_to_end(placeholder)
            self._prune_locked(now)
        return placeholder

    def unmask_text_checked(self, text: str) -> tuple[str, int, list[str]]:
        if not text or "⟦AD_SECRET:" not in text:
            return text, 0, []
        now = time.monotonic()
        restored = 0
        missing: list[str] = []

        def _repl(match: re.Match[str]) -> str:
            nonlocal restored
            token = match.group(0)
            with self._lock:
                hit = self._p2v.get(token)
                if hit is None:
                    if token not in missing:
                        missing.append(token)
                    return token
                val, exp = hit
                if exp <= now:
                    self._p2v.pop(token, None)
                    if token not in missing:
                        missing.append(token)
                    return token
                self._p2v.move_to_end(token)
                restored += 1
                return val

        return PLACEHOLDER_RE.sub(_repl, text), restored, missing

    def unmask_text(self, text: str) -> tuple[str, int]:
        out, n, _missing = self.unmask_text_checked(text)
        return out, n

    def unmask_value_checked(self, obj: Any) -> tuple[Any, int, list[str]]:
        if isinstance(obj, str):
            return self.unmask_text_checked(obj)
        if isinstance(obj, list):
            out = []
            total = 0
            missing: list[str] = []
            for item in obj:
                v, n, m = self.unmask_value_checked(item)
                out.append(v)
                total += n
                for tok in m:
                    if tok not in missing:
                        missing.append(tok)
            return out, total, missing
        if isinstance(obj, dict):
            out_d = {}
            total = 0
            missing = []
            for k, val in obj.items():
                v, n, m = self.unmask_value_checked(val)
                out_d[k] = v
                total += n
                for tok in m:
                    if tok not in missing:
                        missing.append(tok)
            return out_d, total, missing
        return obj, 0, []

    def unmask_value(self, obj: Any) -> tuple[Any, int]:
        out, n, _missing = self.unmask_value_checked(obj)
        return out, n

    def size(self) -> int:
        with self._lock:
            self._prune_locked(time.monotonic())
            return len(self._p2v)


_READ_LINE_PREFIX_RE = re.compile(r"\n\s*\d+  ")


class PrivacyMaskEngine:
    """Redact outbound tool outputs and restore placeholders in allowed inbound arguments."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        personal: bool = False,
        unmask_inbound: bool = True,
        words: Iterable[str] = (),
        allow: Iterable[str] = (),
        max_entries: int = 2048,
        ttl_sec: float = 7200.0,
    ) -> None:
        self.enabled = bool(enabled)
        self.personal = bool(personal)
        self.unmask_inbound = bool(unmask_inbound)
        self._allow = frozenset(w.strip() for w in allow if w and w.strip())
        clean_words = sorted({w.strip() for w in words if w and len(w.strip()) >= 2}, key=len, reverse=True)
        self._words_re = (
            re.compile("|".join(re.escape(w) for w in clean_words))
            if clean_words
            else None
        )
        self.vault = BoundedSecretVault(max_entries=max_entries, ttl_sec=ttl_sec)
        self._stats_lock = threading.Lock()
        self._total_hits = 0
        self._total_unmasks = 0
        self._by_kind: dict[str, int] = {}
        self._recent: collections.deque[dict[str, Any]] = collections.deque(maxlen=60)

    @classmethod
    def from_env(cls, env: Optional[dict[str, str]] = None) -> "PrivacyMaskEngine":
        src = os.environ if env is None else env
        enabled = src.get("AGENTDOCK_PRIVACY_MASK", "").strip().lower() in ("1", "true", "yes", "on")
        personal = src.get("AGENTDOCK_PRIVACY_MASK_PERSONAL", "").strip().lower() in ("1", "true", "yes", "on")
        unmask = src.get("AGENTDOCK_PRIVACY_MASK_UNMASK", "1").strip().lower() not in ("0", "false", "no", "off")
        words = _parse_list_env(src.get("AGENTDOCK_PRIVACY_MASK_WORDS", ""))
        allow = _parse_list_env(src.get("AGENTDOCK_PRIVACY_MASK_ALLOW", ""))
        return cls(
            enabled=enabled,
            personal=personal,
            unmask_inbound=unmask,
            words=words,
            allow=allow,
        )

    def _allowed(self, raw: str) -> bool:
        return raw in self._allow or "⟦AD_SECRET:" in raw

    @staticmethod
    def _sub_unmasked(text: str, rx: re.Pattern[str], repl_fn) -> str:
        """Apply *rx* ONLY to segments outside already-emitted ⟦AD_SECRET:...⟧ placeholders."""
        if not text:
            return text
        if "⟦AD_SECRET:" not in text:
            return rx.sub(repl_fn, text)
        out: list[str] = []
        pos = 0
        for pm in PLACEHOLDER_RE.finditer(text):
            if pm.start() > pos:
                out.append(rx.sub(repl_fn, text[pos:pm.start()]))
            out.append(pm.group(0))
            pos = pm.end()
        if pos < len(text):
            out.append(rx.sub(repl_fn, text[pos:]))
        return "".join(out)

    def redact_text(self, text: str, tool: str = "") -> tuple[str, dict[str, int]]:
        if not self.enabled or not text:
            return text, {}
        counts: dict[str, int] = {}

        def _mask_token(kind: str, raw: str) -> str:
            if self._allowed(raw):
                return raw
            counts[kind] = counts.get(kind, 0) + 1
            return self.vault.mask(kind, raw)

        out = text
        # Layer 1: High-confidence secrets & credentials
        def _mask_pem(m: re.Match[str]) -> str:
            raw_pem = m.group(0)
            clean_pem = _READ_LINE_PREFIX_RE.sub("\n", raw_pem) if tool == "read_file" else raw_pem
            return _mask_token("PRIVATE_KEY", clean_pem)

        out = self._sub_unmasked(out, _PEM_PRIVATE_KEY_RE, _mask_pem)
        for kind, rx in (
            ("ANTHROPIC_KEY", _ANTHROPIC_KEY_RE),
            ("OPENAI_KEY", _OPENAI_KEY_RE),
            ("GITHUB_TOKEN", _GITHUB_TOKEN_RE),
            ("AWS_KEY", _AWS_KEY_RE),
            ("GOOGLE_KEY", _GOOGLE_KEY_RE),
            ("STRIPE_KEY", _STRIPE_KEY_RE),
            ("SLACK_TOKEN", _SLACK_TOKEN_RE),
            ("JWT", _JWT_RE),
        ):
            out = self._sub_unmasked(out, rx, lambda m, k=kind: _mask_token(k, m.group(0)))

        out = self._sub_unmasked(
            out,
            _URL_PASS_RE,
            lambda m: f"{m.group(1)}{_mask_token('URL_PASSWORD', m.group(2))}{m.group(3)}",
        )

        def _kv_repl(m: re.Match[str]) -> str:
            val = m.group(4)
            if not _is_likely_secret_value(val):
                return m.group(0)
            return f"{m.group(1)}{m.group(2)}{m.group(3)}{_mask_token('KV_SECRET', val)}{m.group(5)}"

        out = self._sub_unmasked(out, _KV_SECRET_RE, _kv_repl)

        # Layer 2: Optional personal PII
        if self.personal:
            out = self._sub_unmasked(
                out,
                _CN_ID_RE,
                lambda m: _mask_token("CN_ID", m.group(1)) if _valid_cn_id(m.group(1)) else m.group(0),
            )
            out = self._sub_unmasked(out, _CN_PHONE_RE, lambda m: _mask_token("CN_PHONE", m.group(1)))
            out = self._sub_unmasked(
                out,
                _BANK_CARD_RE,
                lambda m: _mask_token("BANK_CARD", m.group(1)) if _valid_luhn(m.group(1)) else m.group(0),
            )
            out = self._sub_unmasked(out, _EMAIL_RE, lambda m: _mask_token("EMAIL", m.group(1)))

        # Layer 3: User-defined custom words (guaranteed never to touch existing ⟦AD_SECRET:...⟧ spans)
        if self._words_re is not None:
            out = self._sub_unmasked(out, self._words_re, lambda m: _mask_token("CUSTOM_WORD", m.group(0)))

        if counts:
            with self._stats_lock:
                total = sum(counts.values())
                self._total_hits += total
                for k, v in counts.items():
                    self._by_kind[k] = self._by_kind.get(k, 0) + v
                self._recent.append({
                    "ts": round(time.time(), 3),
                    "tool": tool or "unknown",
                    "counts": dict(counts),
                })
        return out, counts

    def unmask_arguments(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]],
        *,
        fail_closed: bool = True,
    ) -> tuple[dict[str, Any], int]:
        if not self.enabled or not self.unmask_inbound or not arguments:
            return dict(arguments or {}), 0
        allowed_keys = UNMASK_ALLOWLIST.get(tool_name)
        if not allowed_keys:
            return dict(arguments), 0
        json_keys = JSON_STRING_ARGS.get(tool_name, frozenset())
        out = dict(arguments)
        restored_total = 0
        missing_all: list[str] = []

        for key in allowed_keys:
            if key not in out or out[key] is None:
                continue
            raw_val = out[key]
            if key in json_keys and isinstance(raw_val, str) and "AD_SECRET:" in raw_val:
                try:
                    parsed = json.loads(raw_val)
                except ValueError:
                    val, n, missing = self.vault.unmask_value_checked(raw_val)
                else:
                    unmasked_obj, n, missing = self.vault.unmask_value_checked(parsed)
                    val = json.dumps(unmasked_obj, ensure_ascii=False) if n else raw_val
            else:
                val, n, missing = self.vault.unmask_value_checked(raw_val)
            for tok in missing:
                if tok not in missing_all:
                    missing_all.append(tok)
            if n:
                out[key] = val
                restored_total += n

        if fail_closed and missing_all:
            raise UnresolvedPlaceholderError(missing_all)

        if restored_total:
            with self._stats_lock:
                self._total_unmasks += restored_total
        return out, restored_total

    def stats(self) -> dict[str, Any]:
        with self._stats_lock:
            return {
                "enabled": self.enabled,
                "personal": self.personal,
                "unmask_inbound": self.unmask_inbound,
                "vault_entries": self.vault.size(),
                "total_hits": self._total_hits,
                "total_unmasks": self._total_unmasks,
                "by_kind": dict(self._by_kind),
                "recent": list(self._recent)[-20:],
            }
