"""Cross-platform self-updater for AgentDock Desktop (frozen bundle, git source, and wheel)."""

from __future__ import annotations

import hashlib
import hmac
import html as _html
import json
import os
import pathlib
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from typing import Any, Callable, Optional

from . import __version__
from .platform_compat import (
    IS_LINUX,
    IS_WINDOWS,
    get_data_dir,
    repo_root,
    subprocess_kwargs,
)

GITHUB_REPO = "Frog755/agentdock-desktop"
RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=15"
RELEASES_ATOM_URL = f"https://github.com/{GITHUB_REPO}/releases.atom"
RELEASES_ASSETS_URL_TMPL = f"https://github.com/{GITHUB_REPO}/releases/expanded_assets/{{tag}}"
RELEASES_LATEST_MANIFEST_URL = f"https://github.com/{GITHUB_REPO}/releases/latest/download/latest.json"
RELEASES_TAG_MANIFEST_TMPL = f"https://github.com/{GITHUB_REPO}/releases/download/{{tag}}/latest.json"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_REPO}/releases"

_VERSION_RE = re.compile(
    r"^v?(?P<maj>\d+)\.(?P<min>\d+)(?:\.(?P<pat>\d+))?"
    r"(?:[-.]?(?P<stage>dev|alpha|a|beta|b|rc)[-.]?(?P<num>\d+))?",
    re.IGNORECASE,
)
_STAGE_RANK = {
    "dev": 0,
    "a": 1,
    "alpha": 1,
    "b": 2,
    "beta": 2,
    "rc": 3,
    "": 4,
}


def parse_version(raw: str) -> tuple[int, int, int, int, int]:
    """Parse PEP 440 or SemVer tag (e.g. '3.0.0a3' or 'v3.0.0-alpha.3') into comparable tuple."""
    s = (raw or "").strip()
    m = _VERSION_RE.match(s)
    if not m:
        return (0, 0, 0, 0, 0)
    maj = int(m.group("maj"))
    min_v = int(m.group("min"))
    pat = int(m.group("pat") or 0)
    stage = (m.group("stage") or "").lower()
    rank = _STAGE_RANK.get(stage, 4)
    num = int(m.group("num") or 0) if stage else 0
    return (maj, min_v, pat, rank, num)


def compare_versions(a: str, b: str) -> int:
    """Return 1 if a > b, -1 if a < b, 0 if equal."""
    pa = parse_version(a)
    pb = parse_version(b)
    if pa > pb:
        return 1
    if pa < pb:
        return -1
    return 0


def is_prerelease_version(raw: str) -> bool:
    return parse_version(raw)[3] < 4


def normalize_github_mirror(raw: str) -> str:
    """Validate optional GitHub download mirror prefix (empty or https://... / local http)."""
    s = (raw or "").strip()
    if not s:
        return ""
    try:
        parsed = urllib.parse.urlsplit(s)
    except ValueError:
        return ""
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        return s.rstrip("/") + "/"
    if parsed.scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return s.rstrip("/") + "/"
    return ""


def build_download_url(url: str, mirror: str = "") -> str:
    m = normalize_github_mirror(mirror)
    if not m:
        return url
    if url.startswith(m):
        return url
    return f"{m}{url}"


def expected_asset_name(
    os_name: Optional[str] = None,
    machine: Optional[str] = None,
    install_mode: str = "",
) -> str:
    """Return expected GitHub Release archive/binary name for current OS/architecture/mode."""
    plat = os_name or sys.platform
    arch = (machine or platform.machine()).lower()
    is_x64 = arch in ("x86_64", "amd64")
    if install_mode == "appimage" and plat.startswith("linux") and is_x64:
        return "AgentDock-x86_64.AppImage"
    if plat == "win32" and is_x64:
        return "AgentDock-windows-x64.zip"
    if plat.startswith("linux") and is_x64:
        return "AgentDock-linux-x86_64.tar.gz"
    return ""


def _dir_is_writable(path: pathlib.Path) -> bool:
    if not path.is_dir():
        return False
    probe = path / f".agentdock-write-test-{os.getpid()}"
    try:
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def detect_install_mode(
    root: Optional[pathlib.Path] = None,
    frozen: Optional[bool] = None,
    appimage_path: Optional[str] = None,
) -> dict[str, Any]:
    """Detect how AgentDock Desktop is running: 'appimage' | 'frozen' | 'git' | 'wheel'."""
    is_frozen = bool(getattr(sys, "frozen", False)) if frozen is None else frozen
    if appimage_path is not None:
        appimage = appimage_path.strip()
    elif is_frozen:
        appimage = os.environ.get("APPIMAGE", "").strip()
        appdir = os.environ.get("APPDIR", "").strip()
        if appimage and appdir:
            try:
                if not pathlib.Path(sys.executable).resolve().is_relative_to(pathlib.Path(appdir).resolve()):
                    appimage = ""
            except Exception:
                appimage = ""
    else:
        appimage = ""

    if IS_LINUX and appimage and pathlib.Path(appimage).is_file():
        img_file = pathlib.Path(appimage).resolve()
        asset = expected_asset_name(install_mode="appimage")
        writable = _dir_is_writable(img_file.parent)
        reason = ""
        if not asset:
            reason = f"当前平台架构（{sys.platform}/{platform.machine()}）暂无 AppImage 构建"
        elif not writable:
            reason = f"AppImage 所在目录无写入权限（{img_file.parent}），请移至用户目录后重试"
        return {
            "mode": "appimage",
            "label": "Linux AppImage",
            "root": str(img_file),
            "writable": writable,
            "can_auto_update": bool(asset and writable),
            "reason": reason,
        }
    if is_frozen:
        install_dir = pathlib.Path(sys.executable).resolve().parent
        asset = expected_asset_name()
        writable = _dir_is_writable(install_dir)
        reason = ""
        if not asset:
            reason = f"当前平台架构（{sys.platform}/{platform.machine()}）暂无预编译安装包"
        elif not writable:
            reason = f"安装目录无写入权限（{install_dir}），请以管理员权限运行或手动覆盖更新"
        return {
            "mode": "frozen",
            "label": "预编译包 (PyInstaller)",
            "root": str(install_dir),
            "writable": writable,
            "can_auto_update": bool(asset and writable),
            "reason": reason,
        }

    base = root or repo_root()
    if (base / ".git").exists():
        has_git = shutil.which("git") is not None
        reason = "" if has_git else "系统未检测到 git 命令"
        return {
            "mode": "git",
            "label": "Git 源码部署",
            "root": str(base),
            "writable": _dir_is_writable(base),
            "can_auto_update": has_git,
            "reason": reason,
        }

    return {
        "mode": "wheel",
        "label": "Python 包 (pip)",
        "root": str(pathlib.Path(__file__).resolve().parent),
        "writable": True,
        "can_auto_update": True,
        "reason": "",
    }


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse standard sha256sum output (`<hex>  <filename>`) into {basename: hex}."""
    out: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([a-fA-F0-9]{64})\s+[*]?(.+)$", line)
        if not m:
            continue
        digest = m.group(1).lower()
        name = pathlib.PurePosixPath(m.group(2).strip().replace("\\", "/")).name
        if name:
            out[name] = digest
    return out


def compute_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower()


def verify_file_sha256(path: pathlib.Path, expected_hex: str) -> bool:
    if not expected_hex or not path.is_file():
        return False
    actual = compute_sha256(path)
    return hmac.compare_digest(actual, expected_hex.strip().lower())


def download_file(
    url: str,
    dest: pathlib.Path,
    timeout: float = 120.0,
    on_progress: Optional[Callable[[int, int], None]] = None,
) -> None:
    """Stream *url* into *dest* through a `.part` file that is renamed only after a complete download."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": f"AgentDock-Desktop/{__version__}"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as resp:
            total = int(resp.headers.get("Content-Length") or 0)
            done = 0
            with open(tmp, "wb") as fh:
                while chunk := resp.read(65536):
                    fh.write(chunk)
                    done += len(chunk)
                    if on_progress is not None:
                        on_progress(done, total)
        shutil.move(str(tmp), str(dest))
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def safe_extract_archive(archive_path: pathlib.Path, dest_dir: pathlib.Path) -> pathlib.Path:
    """Safely extract .zip or .tar.gz into dest_dir, blocking path traversal & unsafe symlinks."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()
    name = archive_path.name.lower()

    if name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                rel = pathlib.PurePosixPath(info.filename)
                if rel.is_absolute() or ".." in rel.parts:
                    raise ValueError(f"Unsafe zip member path: {info.filename}")
                target = (dest_resolved / pathlib.Path(*rel.parts)).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ValueError(f"Zip traversal blocked: {info.filename}")
                # Reject symlinks inside zip archives
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError(f"Symlink not allowed in update zip: {info.filename}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, open(target, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    mode = (info.external_attr >> 16) & 0o777
                    if os.name == "posix" and mode:
                        os.chmod(target, mode)
    elif name.endswith(".tar.gz") or name.endswith(".tgz"):
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                rel = pathlib.PurePosixPath(member.name)
                if rel.is_absolute() or ".." in rel.parts:
                    raise ValueError(f"Unsafe tar member path: {member.name}")
                target = (dest_resolved / pathlib.Path(*rel.parts)).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ValueError(f"Tar traversal blocked: {member.name}")
                if member.issym() or member.islnk():
                    link_target = pathlib.Path(member.linkname)
                    if link_target.is_absolute():
                        raise ValueError(f"Absolute symlink blocked: {member.name}")
                    resolved_link = (target.parent / link_target).resolve()
                    if not resolved_link.is_relative_to(dest_resolved):
                        raise ValueError(f"Escaping symlink blocked: {member.name}")
            try:
                tf.extractall(dest_resolved, filter="data")
            except TypeError:
                tf.extractall(dest_resolved)
    else:
        raise ValueError(f"Unsupported archive format: {archive_path.name}")

    return resolve_payload_root(dest_resolved)


def resolve_payload_root(extracted_dir: pathlib.Path) -> pathlib.Path:
    """Unwrap single top-level AgentDock/ folder if present (Linux tar.gz vs Windows zip)."""
    exe_names = ("AgentDock.exe", "AgentDock")
    for exe in exe_names:
        if (extracted_dir / exe).is_file():
            return extracted_dir
    nested = extracted_dir / "AgentDock"
    if nested.is_dir():
        for exe in exe_names:
            if (nested / exe).is_file():
                return nested
    return extracted_dir


def select_target_release(
    releases: list[dict[str, Any]],
    current_version: str = __version__,
    include_prerelease: bool = True,
    install_mode: str = "",
) -> Optional[dict[str, Any]]:
    """Pick newest eligible GitHub release from API payload."""
    candidates: list[dict[str, Any]] = []
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft"):
            continue
        if not include_prerelease and rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name") or "").strip()
        if not tag or parse_version(tag) == (0, 0, 0, 0, 0):
            continue
        candidates.append(rel)

    if not candidates:
        return None

    candidates.sort(key=lambda r: parse_version(str(r.get("tag_name") or "")), reverse=True)
    best = candidates[0]
    tag = str(best.get("tag_name") or "").strip()
    assets = best.get("assets") or []
    wanted_asset = expected_asset_name(install_mode=install_mode)

    matched_asset: Optional[dict[str, Any]] = None
    checksum_asset: Optional[dict[str, Any]] = None
    wheel_asset: Optional[dict[str, Any]] = None
    for a in assets:
        if not isinstance(a, dict):
            continue
        aname = str(a.get("name") or "")
        if wanted_asset and aname == wanted_asset:
            matched_asset = a
        elif aname.upper() in ("SHA256SUMS.TXT", "SHA256SUMS"):
            checksum_asset = a
        elif aname.endswith(".whl"):
            wheel_asset = a

    return {
        "tag_name": tag,
        "name": str(best.get("name") or tag),
        "prerelease": bool(best.get("prerelease")),
        "published_at": str(best.get("published_at") or ""),
        "body": str(best.get("body") or ""),
        "html_url": str(best.get("html_url") or RELEASES_PAGE_URL),
        "has_update": compare_versions(tag, current_version) > 0,
        "matched_asset": matched_asset,
        "checksum_asset": checksum_asset,
        "wheel_asset": wheel_asset,
    }


def _relaunch_args_from_argv(argv: Optional[list[str]] = None) -> list[str]:
    raw = list(sys.argv[1:] if argv is None else argv)
    kept: list[str] = []
    for flag in ("--no-tray", "--no-open"):
        if flag in raw:
            kept.append(flag)
    return kept


def _spawn_helper_and_exit(
    mode: str,
    install_dir: Optional[pathlib.Path] = None,
    payload_dir: Optional[pathlib.Path] = None,
    backup_dir: Optional[pathlib.Path] = None,
    relaunch_args: Optional[list[str]] = None,
) -> None:
    """Spawn a detached OS helper script to finish swapping files / relaunching after PID exits."""
    old_pid = os.getpid()
    args = relaunch_args if relaunch_args is not None else _relaunch_args_from_argv()
    helper_dir = get_data_dir() / "updates"
    helper_dir.mkdir(parents=True, exist_ok=True)

    if getattr(sys, "frozen", False):
        exe_cmd = [sys.executable, *args]
    else:
        exe_cmd = [sys.executable, "-m", "agentdock_desktop", *args]

    if IS_WINDOWS:
        pwsh = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
        script_path = helper_dir / "apply_update.ps1"
        ps_args = ", ".join("'" + a.replace("'", "''") + "'" for a in exe_cmd[1:])
        arg_list_expr = f"@({ps_args})" if ps_args else "@()"
        if mode == "frozen" and install_dir and payload_dir and backup_dir:
            work_dir = str(install_dir)
            swap_block = (
                f"$inst = '{str(install_dir).replace(chr(39), chr(39)*2)}'\n"
                f"$pay  = '{str(payload_dir).replace(chr(39), chr(39)*2)}'\n"
                f"$bak  = '{str(backup_dir).replace(chr(39), chr(39)*2)}'\n"
                "if (Test-Path $bak) { Remove-Item -Recurse -Force $bak -ErrorAction SilentlyContinue }\n"
                "New-Item -ItemType Directory -Force -Path $bak | Out-Null\n"
                "Copy-Item -Path (Join-Path $inst '*') -Destination $bak -Recurse -Force -ErrorAction SilentlyContinue\n"
                "try {\n"
                "  Copy-Item -Path (Join-Path $pay '*') -Destination $inst -Recurse -Force\n"
                "} catch {\n"
                "  Copy-Item -Path (Join-Path $bak '*') -Destination $inst -Recurse -Force -ErrorAction SilentlyContinue\n"
                "  exit 1\n"
                "}\n"
            )
        else:
            work_dir = str(repo_root())
            swap_block = ""

        script = (
            f"$oldPid = {old_pid}\n"
            "for ($i = 0; $i -lt 80; $i++) {\n"
            "  if (-not (Get-Process -Id $oldPid -ErrorAction SilentlyContinue)) { break }\n"
            "  Start-Sleep -Milliseconds 250\n"
            "}\n"
            "Start-Sleep -Milliseconds 300\n"
            f"{swap_block}"
            f"$exe = '{exe_cmd[0].replace(chr(39), chr(39)*2)}'\n"
            f"$wd  = '{work_dir.replace(chr(39), chr(39)*2)}'\n"
            f"$a   = {arg_list_expr}\n"
            "if ($a.Count -gt 0) {\n"
            "  Start-Process -FilePath $exe -ArgumentList $a -WorkingDirectory $wd\n"
            "} else {\n"
            "  Start-Process -FilePath $exe -WorkingDirectory $wd\n"
            "}\n"
        )
        script_path.write_text(script, encoding="utf-8")
        subprocess.Popen(
            [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **subprocess_kwargs(detached=True),
        )
        return

    # POSIX (Linux / macOS)
    import shlex

    script_path = helper_dir / "apply_update.sh"
    quoted_cmd = " ".join(shlex.quote(c) for c in exe_cmd)
    if mode == "appimage" and install_dir and payload_dir and backup_dir:
        # install_dir holds target .AppImage path, payload_dir holds staged .AppImage path
        work_dir = str(install_dir.parent)
        swap_block = (
            f"TARGET={shlex.quote(str(install_dir))}\n"
            f"NEW_IMG={shlex.quote(str(payload_dir))}\n"
            f"BAK={shlex.quote(str(backup_dir))}\n"
            "cp -f \"$TARGET\" \"$BAK\" 2>/dev/null || true\n"
            "if ! cp -f \"$NEW_IMG\" \"$TARGET\"; then\n"
            "  cp -f \"$BAK\" \"$TARGET\" 2>/dev/null || true\n"
            "  exit 1\n"
            "fi\n"
            "chmod +x \"$TARGET\" 2>/dev/null || true\n"
        )
        quoted_cmd = " ".join(shlex.quote(c) for c in [str(install_dir), *args])
    elif mode == "frozen" and install_dir and payload_dir and backup_dir:
        work_dir = str(install_dir)
        swap_block = (
            f"INST={shlex.quote(str(install_dir))}\n"
            f"PAY={shlex.quote(str(payload_dir))}\n"
            f"BAK={shlex.quote(str(backup_dir))}\n"
            "rm -rf \"$BAK\"\n"
            "mkdir -p \"$BAK\"\n"
            "cp -a \"$INST/.\" \"$BAK/\" 2>/dev/null || true\n"
            "if ! cp -af \"$PAY/.\" \"$INST/\"; then\n"
            "  cp -af \"$BAK/.\" \"$INST/\" 2>/dev/null || true\n"
            "  exit 1\n"
            "fi\n"
            f"chmod +x {shlex.quote(exe_cmd[0])} 2>/dev/null || true\n"
        )
    else:
        work_dir = str(repo_root())
        swap_block = ""

    script = (
        "#!/usr/bin/env bash\n"
        f"OLD_PID={old_pid}\n"
        "for _ in $(seq 1 80); do\n"
        "  kill -0 \"$OLD_PID\" 2>/dev/null || break\n"
        "  sleep 0.25\n"
        "done\n"
        "sleep 0.3\n"
        f"{swap_block}"
        f"cd {shlex.quote(work_dir)} || exit 1\n"
        f"nohup {quoted_cmd} >/dev/null 2>&1 &\n"
    )
    script_path.write_text(script, encoding="utf-8")
    os.chmod(script_path, 0o755)
    subprocess.Popen(
        [shutil.which("bash") or "/bin/bash", str(script_path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **subprocess_kwargs(detached=True),
    )


def parse_releases_atom(xml_text: str) -> list[dict[str, Any]]:
    """Parse GitHub releases.atom feed into GitHub-API-compatible release dicts."""
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(xml_text)
    out: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ns):
        link_el = entry.find("atom:link", ns)
        href = (link_el.attrib.get("href") or "") if link_el is not None else ""
        tag = ""
        if "/releases/tag/" in href:
            tag = urllib.parse.unquote(href.rsplit("/releases/tag/", 1)[-1].strip("/"))
        if not tag:
            id_el = entry.find("atom:id", ns)
            if id_el is not None and id_el.text and "/" in id_el.text:
                tag = id_el.text.rsplit("/", 1)[-1].strip()
        if not tag or parse_version(tag) == (0, 0, 0, 0, 0):
            continue
        title_el = entry.find("atom:title", ns)
        upd_el = entry.find("atom:updated", ns)
        cnt_el = entry.find("atom:content", ns)
        raw_html = (cnt_el.text or "") if cnt_el is not None else ""
        plain = re.sub(r"<br\s*/?>", "\n", raw_html, flags=re.IGNORECASE)
        plain = re.sub(r"</p\s*>|</li\s*>", "\n", plain, flags=re.IGNORECASE)
        plain = re.sub(r"<[^>]+>", "", plain)
        plain = re.sub(r"\n{3,}", "\n\n", _html.unescape(plain)).strip()
        out.append({
            "tag_name": tag,
            "name": (title_el.text or tag).strip() if title_el is not None else tag,
            "prerelease": is_prerelease_version(tag),
            "draft": False,
            "published_at": (upd_el.text or "").strip() if upd_el is not None else "",
            "body": plain,
            "html_url": href or f"{RELEASES_PAGE_URL}/tag/{urllib.parse.quote(tag)}",
            "assets": [],
        })
    return out


def parse_expanded_assets_html(html_text: str, tag: str, base_origin: str = "https://github.com") -> list[dict[str, Any]]:
    """Extract release asset download URLs from GitHub expanded_assets HTML fragment."""
    assets: list[dict[str, Any]] = []
    seen: set[str] = set()
    origin = base_origin.rstrip("/")
    for m in re.finditer(r'href="([^"]*/releases/download/[^"]+)"', html_text or ""):
        href = _html.unescape(m.group(1))
        name = urllib.parse.unquote(href.rsplit("/", 1)[-1].split("?")[0])
        if not name or name in seen:
            continue
        seen.add(name)
        dl_url = href if href.startswith(("http://", "https://")) else f"{origin}{href}"
        assets.append({
            "name": name,
            "size": 0,
            "browser_download_url": dl_url,
        })
    return assets


class UpdateManager:
    """Coordinates release checking, integrity verification, and self-updating."""

    def __init__(
        self,
        supervisor: Any,
        on_request_exit: Optional[Callable[[], None]] = None,
        releases_api_url: str = RELEASES_API_URL,
        releases_atom_url: str = RELEASES_ATOM_URL,
        assets_url_tmpl: str = RELEASES_ASSETS_URL_TMPL,
        latest_manifest_url: str = RELEASES_LATEST_MANIFEST_URL,
        tag_manifest_tmpl: str = RELEASES_TAG_MANIFEST_TMPL,
        prefer_web: Optional[bool] = None,
    ) -> None:
        self.supervisor = supervisor
        self._on_request_exit = on_request_exit
        self.releases_api_url = releases_api_url
        self.releases_atom_url = releases_atom_url
        self.assets_url_tmpl = assets_url_tmpl
        self.latest_manifest_url = latest_manifest_url
        self.tag_manifest_tmpl = tag_manifest_tmpl
        self.prefer_web = prefer_web
        self._lock = threading.RLock()
        self._job_thread: Optional[threading.Thread] = None
        self._last_check: Optional[dict[str, Any]] = None
        self._last_check_ts: float = 0.0
        self._last_check_pre: Optional[bool] = None
        self._status: dict[str, Any] = {
            "state": "idle",  # idle | checking | downloading | verifying | extracting | installing | restarting | done | error
            "progress": 0,
            "downloaded_bytes": 0,
            "total_bytes": 0,
            "target_version": "",
            "install_mode": detect_install_mode()["mode"],
            "message": "",
            "error": "",
            "restart_required": False,
        }

    def set_exit_callback(self, fn: Callable[[], None]) -> None:
        self._on_request_exit = fn

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._status)

    def _set_status(self, **kwargs: Any) -> None:
        with self._lock:
            self._status.update(kwargs)

    def _fetch_text(self, url: str, accept: str, timeout: float = 12.0, use_gh_token: bool = False) -> str:
        ctx = ssl.create_default_context()
        hdrs = {
            "Accept": accept,
            "User-Agent": f"AgentDock-Desktop/{__version__}",
        }
        if use_gh_token:
            tok = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
            if tok:
                hdrs["Authorization"] = f"Bearer {tok}"
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.read().decode("utf-8", errors="replace")

    def _fetch_releases_via_web(self, include_prerelease: bool, mirror: str = "") -> list[dict[str, Any]]:
        """Query GitHub releases without REST API quota via latest.json + releases.atom + expanded_assets."""
        if not include_prerelease and self.latest_manifest_url:
            try:
                m_url = build_download_url(self.latest_manifest_url, mirror)
                manifest = json.loads(self._fetch_text(m_url, "application/json", timeout=10.0))
                if isinstance(manifest, dict) and manifest.get("tag_name"):
                    manifest.setdefault("draft", False)
                    manifest.setdefault("body", "")
                    return [manifest]
            except Exception:
                pass

        if not self.releases_atom_url:
            raise RuntimeError("No releases.atom URL configured")

        atom_url = build_download_url(self.releases_atom_url, mirror)
        atom_xml = self._fetch_text(atom_url, "application/atom+xml,application/xml", timeout=12.0)
        releases = parse_releases_atom(atom_xml)
        releases.sort(key=lambda r: parse_version(str(r.get("tag_name") or "")), reverse=True)
        parsed_atom = urllib.parse.urlsplit(self.releases_atom_url)
        base_origin = f"{parsed_atom.scheme}://{parsed_atom.netloc}" if parsed_atom.scheme and parsed_atom.netloc else "https://github.com"

        checked = 0
        populated: list[dict[str, Any]] = []
        for rel in releases:
            if not include_prerelease and rel.get("prerelease"):
                continue
            tag = rel["tag_name"]
            if checked < 4:
                checked += 1
                got_manifest = False
                if self.tag_manifest_tmpl:
                    try:
                        tm_url = build_download_url(self.tag_manifest_tmpl.format(tag=urllib.parse.quote(tag)), mirror)
                        manifest = json.loads(self._fetch_text(tm_url, "application/json", timeout=8.0))
                        if isinstance(manifest, dict) and isinstance(manifest.get("assets"), list):
                            rel["assets"] = manifest["assets"]
                            rel["prerelease"] = bool(manifest.get("prerelease", rel["prerelease"]))
                            if manifest.get("published_at"):
                                rel["published_at"] = str(manifest["published_at"])
                            if manifest.get("body"):
                                rel["body"] = str(manifest["body"])
                            got_manifest = True
                    except Exception:
                        pass
                if not got_manifest and self.assets_url_tmpl:
                    try:
                        assets_url = build_download_url(self.assets_url_tmpl.format(tag=urllib.parse.quote(tag)), mirror)
                        html_frag = self._fetch_text(assets_url, "text/html", timeout=10.0)
                        rel["assets"] = parse_expanded_assets_html(html_frag, tag, base_origin=base_origin)
                    except Exception:
                        pass
            if rel.get("assets"):
                populated.append(rel)

        # Prefer releases whose CI assets are already uploaded (avoid half-built tags)
        return populated if populated else releases

    def _fetch_releases(self, include_prerelease: bool) -> list[dict[str, Any]]:
        cfg = self.supervisor.cfg
        mirror = getattr(cfg, "github_mirror", "") or ""
        has_token = bool((os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip())
        custom_api = self.releases_api_url != RELEASES_API_URL
        use_web_first = (not has_token and not custom_api) if self.prefer_web is None else self.prefer_web

        # Use zero-quota unauthenticated web path by default unless token or custom API override is active
        if use_web_first and (self.releases_atom_url or self.latest_manifest_url):
            try:
                return self._fetch_releases_via_web(include_prerelease, mirror=mirror)
            except Exception:
                pass

        try:
            raw = self._fetch_text(
                self.releases_api_url,
                "application/vnd.github+json",
                timeout=12.0,
                use_gh_token=True,
            )
            data = json.loads(raw)
            if isinstance(data, list):
                return data
            raise ValueError("GitHub Releases API 返回格式异常")
        except urllib.error.HTTPError as exc:
            if exc.code not in (403, 429) or not self.releases_atom_url:
                raise
        except Exception:
            if not self.releases_atom_url:
                raise

        return self._fetch_releases_via_web(include_prerelease, mirror=mirror)

    def _download_file(self, url: str, dest: pathlib.Path, timeout: float = 120.0) -> None:
        def _progress(done: int, total: int) -> None:
            pct = int(done * 100 / total) if total > 0 else 0
            self._set_status(
                downloaded_bytes=done,
                total_bytes=total,
                progress=min(95, max(5, pct)) if total > 0 else 40,
            )

        download_file(url, dest, timeout, _progress)

    def check_for_updates(self, include_prerelease: Optional[bool] = None, force: bool = False) -> dict[str, Any]:
        cfg = self.supervisor.cfg
        use_pre = bool(cfg.update_prerelease) if include_prerelease is None else bool(include_prerelease)
        with self._lock:
            if (
                not force
                and self._last_check is not None
                and self._last_check_pre == use_pre
                and (time.monotonic() - self._last_check_ts) < 300.0
            ):
                return dict(self._last_check)

        mode_info = detect_install_mode()
        releases = self._fetch_releases(use_pre)

        selected = select_target_release(
            releases,
            current_version=__version__,
            include_prerelease=use_pre,
            install_mode=mode_info["mode"],
        )
        if selected is None:
            result = {
                "ok": True,
                "current_version": __version__,
                "latest_version": __version__,
                "latest_tag": f"v{__version__}",
                "has_update": False,
                "is_prerelease": is_prerelease_version(__version__),
                "include_prerelease": use_pre,
                "published_at": "",
                "release_notes": "",
                "html_url": RELEASES_PAGE_URL,
                "install_mode": mode_info["mode"],
                "install_label": mode_info["label"],
                "install_root": mode_info["root"],
                "can_auto_update": False,
                "reason": "未找到匹配的 GitHub Release 版本",
                "asset_name": "",
                "asset_size": 0,
                "has_checksum": False,
            }
            with self._lock:
                self._last_check = result
                self._last_check_ts = time.monotonic()
                self._last_check_pre = use_pre
            return result

        matched_asset = selected.get("matched_asset")
        can_auto = bool(mode_info["can_auto_update"])
        reason = mode_info["reason"]
        if mode_info["mode"] in ("frozen", "appimage") and can_auto and not matched_asset:
            can_auto = False
            wanted = expected_asset_name(install_mode=mode_info["mode"]) or sys.platform
            reason = f"该 Release 暂未包含当前系统安装包（{wanted}，若刚发版可能仍在构建中）"

        result = {
            "ok": True,
            "current_version": __version__,
            "latest_version": selected["tag_name"].lstrip("v"),
            "latest_tag": selected["tag_name"],
            "release_name": selected["name"],
            "has_update": selected["has_update"],
            "is_prerelease": selected["prerelease"],
            "include_prerelease": use_pre,
            "published_at": selected["published_at"],
            "release_notes": selected["body"],
            "html_url": selected["html_url"],
            "install_mode": mode_info["mode"],
            "install_label": mode_info["label"],
            "install_root": mode_info["root"],
            "can_auto_update": can_auto,
            "reason": reason,
            "asset_name": (matched_asset or {}).get("name", ""),
            "asset_size": int((matched_asset or {}).get("size") or 0),
            "asset_url": (matched_asset or {}).get("browser_download_url", ""),
            "checksum_url": (selected.get("checksum_asset") or {}).get("browser_download_url", ""),
            "wheel_url": (selected.get("wheel_asset") or {}).get("browser_download_url", ""),
            "has_checksum": bool(selected.get("checksum_asset")),
        }
        with self._lock:
            self._last_check = result
            self._last_check_ts = time.monotonic()
            self._last_check_pre = use_pre
        return result

    def start_update(
        self,
        include_prerelease: Optional[bool] = None,
        mirror: Optional[str] = None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            if self._job_thread is not None and self._job_thread.is_alive():
                return {"ok": False, "error": "已有更新任务正在进行中"}
            mode_info = detect_install_mode()
            self._status = {
                "state": "checking",
                "progress": 5,
                "downloaded_bytes": 0,
                "total_bytes": 0,
                "target_version": "",
                "install_mode": mode_info["mode"],
                "message": "正在检查最新版本...",
                "error": "",
                "restart_required": False,
            }
            self._job_thread = threading.Thread(
                target=self._run_update_job,
                args=(include_prerelease, mirror, dry_run),
                daemon=True,
            )
            self._job_thread.start()
        return {"ok": True, "started": True, "status": self.get_status()}

    def _run_update_job(
        self,
        include_prerelease: Optional[bool],
        mirror: Optional[str],
        dry_run: bool,
    ) -> None:
        cfg = self.supervisor.cfg
        mirror_prefix = cfg.github_mirror if mirror is None else mirror
        try:
            info = self.check_for_updates(include_prerelease=include_prerelease, force=True)
            if not info.get("has_update"):
                self._set_status(
                    state="done",
                    progress=100,
                    target_version=info["latest_tag"],
                    message=f"当前已是最新版本（{__version__}）",
                )
                return
            if not info.get("can_auto_update"):
                raise RuntimeError(info.get("reason") or "当前环境不支持自动更新")

            mode = info["install_mode"]
            tag = info["latest_tag"]
            self._set_status(target_version=tag)

            if mode == "appimage":
                self._update_appimage(info, mirror_prefix, dry_run=dry_run)
            elif mode == "frozen":
                self._update_frozen(info, mirror_prefix, dry_run=dry_run)
            elif mode == "git":
                self._update_git(tag, dry_run=dry_run)
            else:
                self._update_wheel(info, mirror_prefix, dry_run=dry_run)
        except Exception as exc:
            self._set_status(
                state="error",
                message=f"更新失败：{exc}",
                error=str(exc),
            )

    def _update_frozen(self, info: dict[str, Any], mirror_prefix: str, dry_run: bool = False) -> None:
        tag = info["latest_tag"]
        asset_name = info["asset_name"]
        asset_url = build_download_url(info["asset_url"], mirror_prefix)
        checksum_url = build_download_url(info["checksum_url"], mirror_prefix) if info.get("checksum_url") else ""

        safe_tag = re.sub(r"[^A-Za-z0-9._-]+", "_", tag)
        stage_root = get_data_dir() / "updates" / safe_tag
        if stage_root.exists():
            shutil.rmtree(stage_root, ignore_errors=True)
        stage_root.mkdir(parents=True, exist_ok=True)
        archive_path = stage_root / asset_name

        self._set_status(state="downloading", progress=10, message=f"正在下载 {asset_name}...")
        self._download_file(asset_url, archive_path)

        if checksum_url:
            self._set_status(state="verifying", progress=96, message="正在校验 SHA256 完整性...")
            sums_path = stage_root / "SHA256SUMS.txt"
            self._download_file(checksum_url, sums_path, timeout=30.0)
            sums = parse_sha256sums(sums_path.read_text(encoding="utf-8", errors="replace"))
            expected = sums.get(asset_name)
            if not expected:
                raise RuntimeError(f"SHA256SUMS.txt 中未找到 {asset_name} 的校验值")
            if not verify_file_sha256(archive_path, expected):
                raise RuntimeError("SHA256 校验失败，已中止更新")

        self._set_status(state="extracting", progress=97, message="正在解压更新包...")
        extract_dir = stage_root / "extracted"
        payload_dir = safe_extract_archive(archive_path, extract_dir)
        exe_name = "AgentDock.exe" if IS_WINDOWS else "AgentDock"
        if not (payload_dir / exe_name).is_file():
            raise RuntimeError(f"更新包中未找到 {exe_name}")

        install_dir = pathlib.Path(info["install_root"])
        backup_dir = get_data_dir() / "updates" / f"backup-{safe_tag}"

        self._set_status(
            state="restarting",
            progress=99,
            restart_required=True,
            message=f"已就绪（{tag}），正在停止旧服务并替换重启...",
        )
        if dry_run:
            self._set_status(state="done", progress=100, message=f"模拟预编译更新就绪: {payload_dir}")
            return

        self.supervisor.stop_all()
        _spawn_helper_and_exit("frozen", install_dir=install_dir, payload_dir=payload_dir, backup_dir=backup_dir)
        self._trigger_exit()

    def _update_appimage(self, info: dict[str, Any], mirror_prefix: str, dry_run: bool = False) -> None:
        tag = info["latest_tag"]
        asset_name = info["asset_name"]
        asset_url = build_download_url(info["asset_url"], mirror_prefix)
        checksum_url = build_download_url(info["checksum_url"], mirror_prefix) if info.get("checksum_url") else ""

        safe_tag = re.sub(r"[^A-Za-z0-9._-]+", "_", tag)
        stage_root = get_data_dir() / "updates" / safe_tag
        if stage_root.exists():
            shutil.rmtree(stage_root, ignore_errors=True)
        stage_root.mkdir(parents=True, exist_ok=True)
        new_img = stage_root / asset_name

        self._set_status(state="downloading", progress=10, message=f"正在下载 {asset_name}...")
        self._download_file(asset_url, new_img)

        if checksum_url:
            self._set_status(state="verifying", progress=96, message="正在校验 SHA256 完整性...")
            sums_path = stage_root / "SHA256SUMS.txt"
            self._download_file(checksum_url, sums_path, timeout=30.0)
            sums = parse_sha256sums(sums_path.read_text(encoding="utf-8", errors="replace"))
            expected = sums.get(asset_name)
            if not expected:
                raise RuntimeError(f"SHA256SUMS.txt 中未找到 {asset_name} 的校验值")
            if not verify_file_sha256(new_img, expected):
                raise RuntimeError("SHA256 校验失败，已中止更新")

        if new_img.stat().st_size < 1024:
            raise RuntimeError("下载的 AppImage 文件异常过小")
        os.chmod(new_img, 0o755)

        target_img = pathlib.Path(info["install_root"])
        backup_img = get_data_dir() / "updates" / f"backup-{safe_tag}.AppImage"
        self._set_status(
            state="restarting",
            progress=99,
            restart_required=True,
            message=f"已就绪（{tag}），正在替换 AppImage 并重启...",
        )
        if dry_run:
            self._set_status(state="done", progress=100, message=f"模拟 AppImage 更新就绪: {new_img}")
            return

        self.supervisor.stop_all()
        _spawn_helper_and_exit("appimage", install_dir=target_img, payload_dir=new_img, backup_dir=backup_img)
        self._trigger_exit()

    def _update_git(self, tag: str, dry_run: bool = False) -> None:
        root = repo_root()
        self._set_status(state="installing", progress=25, message="正在检查 Git 工作区状态...")
        st = subprocess.run(["git", "status", "--porcelain"], cwd=str(root), capture_output=True, text=True, timeout=15)
        if st.returncode != 0:
            raise RuntimeError(f"git status 执行失败: {st.stderr.strip()}")
        if st.stdout.strip():
            raise RuntimeError("源码工作区存在未提交改动，已中止自动拉取（请先提交或清理改动）")

        self._set_status(state="downloading", progress=45, message="正在从 GitHub 拉取最新源码...")
        ft = subprocess.run(["git", "fetch", "origin", "--tags"], cwd=str(root), capture_output=True, text=True, timeout=60)
        if ft.returncode != 0:
            raise RuntimeError(f"git fetch 失败: {ft.stderr.strip() or ft.stdout.strip()}")

        old_pyproject = (root / "pyproject.toml").read_text(encoding="utf-8", errors="replace") if (root / "pyproject.toml").is_file() else ""
        br = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=str(root), capture_output=True, text=True, timeout=10)
        branch = br.stdout.strip()
        if branch and branch != "HEAD":
            pull_cmd = ["git", "pull", "--ff-only", "origin", branch]
        else:
            pull_cmd = ["git", "checkout", "--detach", tag]
        pl = subprocess.run(pull_cmd, cwd=str(root), capture_output=True, text=True, timeout=60)
        if pl.returncode != 0:
            raise RuntimeError(f"源码更新失败: {pl.stderr.strip() or pl.stdout.strip()}")

        new_pyproject = (root / "pyproject.toml").read_text(encoding="utf-8", errors="replace") if (root / "pyproject.toml").is_file() else ""
        if new_pyproject != old_pyproject:
            self._set_status(state="installing", progress=75, message="检测到依赖变更，正在同步安装...")
            pip_r = subprocess.run(
                [sys.executable, "-m", "pip", "install", "-e", "."],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=180,
            )
            if pip_r.returncode != 0:
                raise RuntimeError(f"pip install -e . 失败: {pip_r.stderr.strip()}")

        self._set_status(
            state="restarting",
            progress=95,
            restart_required=True,
            message=f"源码已更新到 {tag}，正在重启服务与控制台...",
        )
        if dry_run:
            self._set_status(state="done", progress=100, message=f"模拟 Git 更新完成: {tag}")
            return

        if self.supervisor.backend() == "systemd":
            self.supervisor.restart_server()
        else:
            self.supervisor.stop_all()
        _spawn_helper_and_exit("git")
        self._trigger_exit()

    def _update_wheel(self, info: dict[str, Any], mirror_prefix: str, dry_run: bool = False) -> None:
        tag = info["latest_tag"]
        wheel_url = info.get("wheel_url")
        if wheel_url:
            target_spec = build_download_url(wheel_url, mirror_prefix)
        else:
            target_spec = f"git+https://github.com/{GITHUB_REPO}.git@{tag}"

        self._set_status(state="installing", progress=55, message=f"正在通过 pip 升级到 {tag}...")
        if not dry_run:
            r = subprocess.run(
                [sys.executable, "-m", "pip", "install", "--upgrade", target_spec],
                capture_output=True,
                text=True,
                timeout=240,
            )
            if r.returncode != 0:
                raise RuntimeError(f"pip 升级失败: {r.stderr.strip() or r.stdout.strip()}")

        self._set_status(
            state="restarting",
            progress=95,
            restart_required=True,
            message=f"已升级到 {tag}，正在重启控制台...",
        )
        if dry_run:
            self._set_status(state="done", progress=100, message=f"模拟 pip 更新完成: {tag}")
            return

        self.supervisor.stop_all()
        _spawn_helper_and_exit("wheel")
        self._trigger_exit()

    def _trigger_exit(self) -> None:
        def _exit_soon() -> None:
            time.sleep(0.4)
            if self._on_request_exit is not None:
                try:
                    self._on_request_exit()
                except Exception:
                    pass
            time.sleep(2.5)
            os._exit(0)

        threading.Thread(target=_exit_soon, daemon=True).start()
