"""Local receipt queries and guarded whole-batch undo."""
from __future__ import annotations

import difflib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

from send2trash import send2trash

from .platform_compat import get_data_dir, get_config_dir

if getattr(sys, "frozen", False):
    import trash_core
    import work_receipts as journal
elif (Path(__file__).parent / "_server").is_dir():
    from ._server import trash_core, work_receipts as journal
else:
    from scripts import trash_core, work_receipts as journal


class Conflict(Exception):
    pass


def _receipt_backup_root() -> Path:
    return (get_data_dir() / "backups").resolve()


def _receipt_project(path: Path, workspace: Path) -> tuple[str, str]:
    if path.is_relative_to(workspace):
        relative = path.relative_to(workspace)
        if len(relative.parts) > 1 and not (workspace / ".git").exists():
            return relative.parts[0], str(Path(*relative.parts[1:]))
        return workspace.name, str(relative)
    return path.parent.name, path.name


def _receipt_diff(target: Path, backup: Path | None, after: Path, expected: str) -> dict:
    limit = journal.PREVIEW_LIMIT
    if journal.sensitive(target):
        return {"diff": "敏感文件不预览内容"}
    if not after.is_file() or (backup and backup.stat().st_size > limit):
        return {"diff": "超出预览预算或写后副本已过期"}
    if after.resolve() != after or after.stat().st_size > limit or journal.digest(after) != expected:
        return {"diff": "写后副本校验失败"}
    try:
        old = backup.read_bytes().decode() if backup else ""
        new = after.read_bytes().decode()
        if "\0" in old + new:
            raise ValueError
    except ValueError:
        return {"diff": "二进制或非 UTF-8 文件，无法预览"}
    if old == new:
        return {"diff": "没有内容差异" if backup else "新建空文件", "added": 0, "removed": 0}
    # Only CR, LF and CRLF end a file line. str.splitlines also splits on
    # form feeds and Unicode separators, creating bogus "no newline" markers.
    def file_lines(text):
        return re.findall(r"[^\r\n]*(?:\r\n?|\n)|[^\r\n]+$", text)

    before, current = file_lines(old), file_lines(new)
    if len(before) + len(current) > 8000:
        return {"diff": "行数过多，跳过预览"}
    lines = list(difflib.unified_diff(before, current, fromfile="写入前", tofile="写入后", n=3))
    # Browsers normalize carriage returns. Preserve the distinction in the preview.
    def display(line: str) -> str:
        if line.endswith("\r\n"):
            return line[:-2] + " ⟨CRLF⟩\n"
        if line.endswith("\r"):
            return line[:-1] + " ⟨CR⟩\n"
        return line if line.endswith("\n") else line + "\n\\ 文件末尾无换行\n"

    out = "".join(map(display, lines))
    # Count the complete patch before clipping. The first two lines are file headers.
    return {
        "diff": out[:32000] + ("\n… 差异已截断" if len(out) > 32000 else ""),
        "added": sum(line.startswith("+") for line in lines[2:]),
        "removed": sum(line.startswith("-") for line in lines[2:]),
    }


def _read(path: Path) -> dict:
    if not path.is_file() or path.resolve() != path:
        raise FileNotFoundError()
    rec = json.loads(path.read_text(encoding="utf-8"))
    files = rec["files"]
    if (rec["id"] != path.stem or journal.location(path.parents[2], path.stem) != path
            or not isinstance(files, list) or not files
            or len({Path(it["target"]) for it in files}) != len(files)
            or not all(isinstance(rec[k], str) for k in ("ts", "actor", "status", "tool"))
            or not all(isinstance(it[k], str) for it in files for k in ("target", "backup", "before", "expected"))):
        raise ValueError("无效回执")
    return rec


def _allowed(t: Path, sup, root: Path) -> bool:
    if not t.is_absolute() or t.resolve() != t or t.is_relative_to(root):
        return False
    if t.is_relative_to(get_config_dir().resolve()) or t.is_relative_to(get_data_dir().resolve()):
        return False
    for cfg in (sup.cfg, sup.saved_cfg):
        roots = [Path(r).resolve() for r in cfg.roots if r.strip()]
        if not roots or not any(t.is_relative_to(r) for r in roots):
            return False
        if trash_core.rm_target_check(str(t), t.parent, roots, Path(cfg.workspace).resolve(), True):
            return False
    return not trash_core.system_problem(str(t))


def _snapshot(path: Path, item: dict, *, verify: bool = True) -> Path | None:
    if not item["backup"] and not item["before"]:
        # Only explicit new-file records may send a target to the recycle bin.
        if "backup_mode" not in item or item["backup_mode"] is not None:
            raise Conflict("无法确认新建文件，已停用撤回")
        return None
    bk = Path(item["backup"])
    if (bk.resolve() != bk or bk.parent.parent != path.parents[2]
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", bk.parent.name)
            or not bk.name.endswith("-" + Path(item["target"]).name)
            or not bk.is_file() or bk.stat().st_mode != item.get("backup_mode")
            or (verify and journal.digest(bk) != item["before"])):
        raise Conflict("快照缺失或校验失败")
    return bk


def _unchanged(t: Path, item: dict):
    if (not t.is_file() or t.resolve() != t
            or journal.identity(t) != item.get("identity")
            or journal.digest(t) != item["expected"]):
        raise Conflict("文件已变化或移走，请保留后续修改")


def _check_batch(path: Path, rec: dict):
    # Old receipts lack a count. For new batches, reject incomplete lists or orphaned post-images.
    files = rec["files"]
    count = rec.get("file_count", len(files))
    if type(count) is not int or count != len(files):
        raise Conflict("回执文件清单不完整，已停用整批撤回")
    prefix = path.stem + "."
    for extra in path.parent.glob(f"{path.stem}.*.after"):
        mid = extra.name[len(prefix):-len(".after")]
        if not mid.isdigit() or int(mid) >= len(files):
            raise Conflict("回执文件清单不完整，已停用整批撤回")


def _describe(path, rec, sup, detail=False):
    root = path.parents[2]
    row = {k: rec[k] for k in ("id", "ts", "actor", "tool", "status")}
    row["files"] = []
    row["can_undo"] = detail and rec["status"] == "done"
    if detail and rec["status"] in ("undoing", "partial", "undone"):
        row["restored"] = rec.get("restored", 0)
        name = rec.get("recovery", "")
        if isinstance(name, str) and re.fullmatch(re.escape(path.stem) + r"-[a-z0-9_]+", name):
            recovery = path.parent / name
            if recovery.resolve() == recovery and recovery.is_dir():
                row["recovery"] = str(recovery)
    budget = 96000
    for i, item in enumerate(rec["files"]):
        t = Path(item["target"])
        f = {"created": not item["backup"], "project": "受限目录", "name": "路径已隐藏"}
        row["files"].append(f)
        try:
            _check_batch(path, rec)
            if not _allowed(t, sup, root):
                raise Conflict("路径已变化或不在当前允许范围")
            f["project"], f["name"] = _receipt_project(t, Path(sup.cfg.workspace).resolve())
            # Lists poll frequently. Check availability here, hash on detail and undo.
            bk = _snapshot(path, item, verify=detail)
            if not detail:
                continue
            f["path"] = str(t)
            if rec["status"] in ("done", "undone", "undoing", "partial"):
                if budget > 0:
                    f.update(_receipt_diff(t, bk, path.with_suffix(f".{i}.after"), item["expected"]))
                    budget -= len(f["diff"])
                else:
                    f["diff"] = "本批次预览已达上限"
            if rec["status"] == "done":
                _unchanged(t, item)
        except (Conflict, OSError, RuntimeError, ValueError) as e:
            f["problem"] = str(e) if isinstance(e, Conflict) else "无法核对该文件"
            row["can_undo"] = False
    return row


def _receipt_records(sup, query: str, limit: int):
    root = _receipt_backup_root()
    if not root.is_dir():
        return []
    if journal.RECEIPT_ID.fullmatch(query.lower()):
        try:
            path = journal.location(root, query.lower())
            return [_describe(path, _read(path), sup)]
        except (KeyError, TypeError, ValueError, OSError, RuntimeError):
            return []
    needle = query.casefold().replace("\\", "/")
    results = []
    for day in sorted(root.glob("????-??-??"), reverse=True):
        folder = day / "receipts"
        if folder.resolve() != folder or not folder.is_dir():
            continue
        paths = sorted(folder.glob("*.json"), key=lambda p: p.name[:15], reverse=True)
        for path in paths:
            if not journal.RECEIPT_ID.fullmatch(path.stem):
                continue
            if len(results) >= limit and path.stem[:15] < results[-1]["id"][:15]:
                break
            try:
                row = _describe(path, _read(path), sup)
            except (KeyError, TypeError, ValueError, OSError, RuntimeError):
                continue
            if needle and not any(needle in row[k].casefold() for k in ("id", "actor", "tool")):
                # Point the search result at the matched file without changing recovery order.
                match = next((i for i, f in enumerate(row["files"])
                              if needle in (f["project"] + "/" + f["name"]).casefold().replace("\\", "/")), None)
                if match is None:
                    continue
                row["match_index"] = match
            results.append(row)
        if len(results) >= limit:
            break
    return sorted(results, key=lambda r: r["ts"], reverse=True)[:limit]


def _undo(root, path, rec, sup):
    if rec["status"] != "done":
        raise Conflict("回执当前状态不允许撤回")
    _check_batch(path, rec)
    plan = []
    for item in rec["files"]:
        t = Path(item["target"])
        if not _allowed(t, sup, root):
            raise Conflict("权限或路径已变化，未撤回")
        bk = _snapshot(path, item)
        _unchanged(t, item)
        plan.append((t, bk, item))
    # Preserve every current version before changing the first target.
    recovery = Path(tempfile.mkdtemp(prefix=path.stem + "-", dir=path.parent))
    try:
        for i, (t, _, item) in enumerate(plan):
            dest = recovery / str(i)
            journal.private_copy(t, dest)
            if journal.digest(dest) != item["expected"]:
                raise Conflict("保存安全副本时文件已变化，未撤回")
    except BaseException:
        shutil.rmtree(recovery, ignore_errors=True)
        raise
    rec.update(status="undoing", recovery=recovery.name, restored=0)
    journal.save(path, rec)
    try:
        for t, bk, item in plan:
            if not _allowed(t, sup, root):
                raise Conflict("权限已变化")
            if bk is None:
                _unchanged(t, item)
                send2trash(str(t))
            else:
                with tempfile.TemporaryDirectory(prefix=".agentdock-undo-", dir=t.parent) as tmp:
                    staged = Path(tmp) / "restore"
                    shutil.copy2(bk, staged)
                    if staged.stat().st_mode != item["backup_mode"] or journal.digest(staged) != item["before"]:
                        raise Conflict("快照已变化")
                    _unchanged(t, item)
                    os.replace(staged, t)
            rec["restored"] += 1
            journal.save(path, rec)
    except Exception as exc:
        rec["status"] = "partial"
        journal.save(path, rec)
        raise Conflict(f"撤回中止，已完成 {rec['restored']}/{len(plan)}，安全副本已保留") from exc
    rec["status"] = "undone"
    journal.save(path, rec)


def query_receipts(sup, body):
    bid = body.get("id")
    action = body.get("action", "list")
    if action == "list":
        query = str(body.get("query", "")).strip()[:256]
        return {"receipts": _receipt_records(sup, query, 60 if body.get("more") else 3)}
    if action not in ("detail", "undo") or not isinstance(bid, str):
        raise ValueError()
    root = _receipt_backup_root()
    path = journal.location(root, bid)
    if action == "undo":
        if body.get("confirm") != bid:
            raise ValueError()
        # Keep the permission snapshot stable for the entire batch.
        with sup.control_lock, journal.mutation_lock(root):
            rec = _read(path)
            _undo(root, path, rec, sup)
            return {"receipt": _describe(path, _read(path), sup, detail=True)}
    return {"receipt": _describe(path, _read(path), sup, detail=True)}
