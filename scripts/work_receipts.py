"""Durable file-tool results shared by the MCP worker and local console."""
from __future__ import annotations

import contextlib
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile

RECEIPT_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[a-f0-9]{6}")
PREVIEW_LIMIT = 256 * 1024


def sensitive(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith(".env") or path.suffix.lower() in {".key", ".pem", ".p12", ".pfx"} or name in {
        "id_rsa", "id_ed25519", ".netrc", ".npmrc", "credentials", "credentials.json"
    }


def identity(path: Path) -> list[int]:
    """Detect replacements and permission changes even when the bytes still match."""
    st = path.stat()
    return [st.st_dev, st.st_ino, st.st_mode, st.st_mtime_ns]


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


@contextlib.contextmanager
def mutation_lock(root: Path):
    """Coordinate the separate desktop and MCP processes, including batch preflight."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = root / ".writes.lock"
    if lock_path.is_symlink():
        raise OSError("refusing symlink mutation lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "r+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                lock.seek(0)
                with contextlib.suppress(OSError):
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                with contextlib.suppress(OSError):
                    fcntl.flock(lock, fcntl.LOCK_UN)


def location(root: Path, bid: str) -> Path:
    if not RECEIPT_ID.fullmatch(bid):
        raise ValueError("回执编号无效")
    day = dt.datetime.strptime(bid[:8], "%Y%m%d").date().isoformat()
    path = root / day / "receipts" / (bid + ".json")
    if path.resolve() != path:
        raise ValueError("回执路径已变化")
    return path


def save(path: Path, rec: dict):
    out = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False)
    tmp = Path(out.name)
    try:
        with out:
            json.dump(rec, out, ensure_ascii=False)
            out.flush()
            os.fsync(out.fileno())
        # Windows requires closing the temporary file before replacing the journal.
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def private_copy(src: Path, dest: Path):
    with os.fdopen(
        os.open(dest, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600), "wb"
    ) as out, src.open("rb") as inp:
        shutil.copyfileobj(inp, out)
        out.flush()
        os.fsync(out.fileno())


@contextlib.contextmanager
def record(root: Path, bid: str, tool: str, actor: str, files):
    """Persist intent before mutation, confirm only after a successful return.

    Each entry is (canonical target, pre-image path or "", planned SHA256 or "").
    Keep bounded post-images alongside the snapshots so later edits cannot change a diff.
    """
    path = location(root.resolve(), bid)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        raise FileExistsError("回执编号已存在，未执行写入")
    items = [{"target": str(t), "backup": str(bk) if bk else "",
              "before": digest(Path(bk)) if bk else "", "expected": expected,
              "backup_mode": Path(bk).stat().st_mode if bk else None} for t, bk, expected in files]
    rec = dict(id=bid, ts=dt.datetime.now().astimezone().isoformat(timespec="microseconds"),
               actor=actor, tool=tool, file_count=len(items), files=items, status="pending")
    save(path, rec)
    try:
        yield
    except BaseException:
        rec["status"] = "unconfirmed"
        save(path, rec)
        raise
    try:
        budget = PREVIEW_LIMIT * 4
        for i, item in enumerate(items):
            target = Path(item["target"])
            if target.resolve() != target or not target.is_file():
                raise ValueError("文件类型变化")
            item["identity"] = identity(target)
            actual = digest(target)
            if item["expected"] and item["expected"] != actual:
                raise ValueError("内容变化")
            item["expected"] = actual
            size = target.stat().st_size
            if size <= min(budget, PREVIEW_LIMIT) and not sensitive(target):
                after = path.with_suffix(f".{i}.after")
                private_copy(target, after)
                if digest(after) != actual:
                    raise ValueError("写后副本内容变化")
                budget -= size
            if identity(target) != item["identity"]:
                raise ValueError("文件已被替换")
        rec["status"] = "done"
        save(path, rec)
    except (ValueError, RuntimeError, OSError) as exc:
        rec["status"] = "unconfirmed"
        with contextlib.suppress(OSError):
            save(path, rec)
        raise OSError(f"写入已执行，回执 {bid} 未能确认，请核对文件，勿重复操作") from exc
