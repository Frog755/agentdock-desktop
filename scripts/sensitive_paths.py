"""Read-side sensitive path detection shared by MCP file tools and receipt helpers."""

from __future__ import annotations

import fnmatch
import os
import pathlib
from typing import Optional, Sequence

SENSITIVE_DIR_NAMES = frozenset({
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".azure",
    ".gcloud",
})

# Lowercased POSIX subpath fragments matched on path-segment boundaries.
SENSITIVE_SUBPATHS = (
    ".config/agentdock",
    ".config/gh",
    ".config/google-chrome",
    ".config/chromium",
    ".local/share/keyrings",
    "appdata/roaming/agentdock",
    "appdata/local/google/chrome/user data",
    "appdata/local/microsoft/edge/user data",
    "google/chrome/user data",
    "microsoft/edge/user data",
    "mozilla/firefox/profiles",
    "chromium/default",
)

SENSITIVE_FILE_NAMES = frozenset({
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "credentials",
    "credentials.json",
    "service-account.json",
    "shadow",
    "gshadow",
})

SENSITIVE_SUFFIXES = frozenset({
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".kdbx",
})

ENV_TEMPLATE_ALLOW = frozenset({
    ".env.example",
    ".env.template",
    ".env.sample",
    ".env.dist",
})


def _norm_posix(path: pathlib.Path | str) -> str:
    raw = str(path).strip()
    if raw.startswith("\\\\?\\"):
        raw = raw[4:]
    return raw.replace("\\", "/").lower()


def parse_allow_list(raw: str) -> tuple[str, ...]:
    """Parse an os.pathsep-separated (or newline-separated) allowlist string."""
    if not raw or not raw.strip():
        return ()
    items: list[str] = []
    for chunk in raw.replace("\n", os.pathsep).split(os.pathsep):
        s = chunk.strip()
        if s:
            items.append(s)
    return tuple(items)


def _is_allowed(resolved: pathlib.Path, allow_patterns: Sequence[str]) -> bool:
    if not allow_patterns:
        return False
    norm = _norm_posix(resolved)
    name = resolved.name.lower()
    for raw in allow_patterns:
        pat = raw.strip()
        if not pat:
            continue
        if any(ch in pat for ch in "*?["):
            pat_norm = _norm_posix(pat)
            if fnmatch.fnmatch(norm, pat_norm) or fnmatch.fnmatch(name, pat_norm):
                return True
            continue
        try:
            cand = pathlib.Path(pat).expanduser().resolve()
            if resolved == cand or resolved.is_relative_to(cand):
                return True
        except OSError:
            continue
    return False


def is_sensitive_dir_name(name: str) -> bool:
    return (name or "").strip().lower() in SENSITIVE_DIR_NAMES


def match_sensitive_path(
    resolved: pathlib.Path,
    allow_patterns: Sequence[str] = (),
) -> Optional[str]:
    """Return a short reason if *resolved* points to a sensitive credential/key/browser path."""
    if _is_allowed(resolved, allow_patterns):
        return None
    norm = _norm_posix(resolved)
    if not norm:
        return None
    padded = f"/{norm.strip('/')}/"
    for frag in SENSITIVE_SUBPATHS:
        if f"/{frag}/" in padded:
            return f"敏感目录 ({frag})"

    parts = [seg for seg in norm.split("/") if seg]
    for seg in parts:
        if seg in SENSITIVE_DIR_NAMES:
            return f"敏感目录 ({seg})"

    if parts:
        leaf = parts[-1]
        if leaf in SENSITIVE_FILE_NAMES:
            return f"敏感凭据文件 ({leaf})"
        if (leaf == ".env" or leaf.startswith(".env.")) and leaf not in ENV_TEMPLATE_ALLOW:
            return f"环境密钥文件 ({leaf})"
        for suffix in SENSITIVE_SUFFIXES:
            if leaf.endswith(suffix):
                return f"私钥/证书文件 ({suffix})"

    return None
