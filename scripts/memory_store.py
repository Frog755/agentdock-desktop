"""AgentDock 跨平台共享本机记忆存储引擎（纯标准库）。

设计目标：
  1. 多网页端（Gemini / ChatGPT / Claude / 任意 MCP 客户端）共享同一份本机记忆。
  2. 两级加载：INDEX.md / get_system_info 只给精简目录，按需 get 全文，省 Token。
  3. 防并发盲覆盖：replace 强制 expected_version 乐观锁；低摩擦写入走 inbox.jsonl，
     定期 consolidate 归并去重；写前回调 AgentDock 快照并自动本地 git commit。
  4. 安全护栏：拦截目录穿越与常见明文密钥/Token，强制只记录密钥文件路径指针。
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import pathlib
import re
import subprocess
import threading
import uuid
from typing import Callable, Optional

DEFAULT_MEMORY_DIR = pathlib.Path.home() / ".local" / "share" / "agentdock" / "memory"
SOFT_LINE_LIMIT = 150
_MEM_LOCK = threading.Lock()

_TOPIC_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")

# 常见明文密钥/凭证拦截规则（宁可保守拦截，提示改为路径指针）
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("私钥块", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("OpenAI/API Key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AgentDock 隧道 Secret URL", re.compile(r"https?://[^\s/]+/[A-Za-z0-9_-]{8,}/mcp\b")),
    (
        "显式密码/Token 赋值",
        re.compile(
            r"(?i)\b(?:password|passwd|access_?token|api_?key|client_?secret|httpAccessToken)\b"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{8,})['\"]?"
        ),
    ),
]


def get_memory_dir(override: Optional[pathlib.Path | str] = None) -> pathlib.Path:
    if override is not None:
        return pathlib.Path(override).expanduser().resolve()
    env = os.environ.get("AGENTDOCK_MEMORY_DIR", "").strip()
    if env:
        return pathlib.Path(env).expanduser().resolve()
    return DEFAULT_MEMORY_DIR.expanduser().resolve()


def _now_iso() -> str:
    return _dt.datetime.now().astimezone().replace(microsecond=0).isoformat()


def _validate_topic_id(topic_id: str) -> str:
    tid = (topic_id or "").strip()
    if not _TOPIC_ID_RE.match(tid):
        raise ValueError(
            f"非法 topic_id: {topic_id!r}（仅允许小写字母/数字/下划线/短横线，长度 2-64，且以字母或数字开头）"
        )
    return tid


def check_no_secrets(text: str) -> None:
    """拦截明显明文密钥/密码，要求改存路径指针。"""
    if not text:
        return
    for label, pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            if label == "显式密码/Token 赋值":
                val = m.group(1)
                # 放行占位符、路径指针或变量名
                if (
                    val.startswith(("/", "~", "$", "<"))
                    or val.lower() in {"placeholder", "redacted", "changeme", "secret", "token", "password"}
                    or ".json" in val
                    or ".yaml" in val
                    or ".env" in val
                ):
                    continue
            raise ValueError(
                f"检测到疑似明文凭证（{label}），已拒绝写入共享记忆。"
                "请勿保存明文密码/Token/密钥，改为记录其所在配置文件路径指针（例如 ~/.config/agentdock/env）。"
            )


def ensure_store(memory_dir: pathlib.Path, *, init_git: bool = True) -> None:
    memory_dir.mkdir(parents=True, exist_ok=True)
    (memory_dir / "topics").mkdir(exist_ok=True)
    (memory_dir / "archive").mkdir(exist_ok=True)
    inbox_p = memory_dir / "inbox.jsonl"
    if not inbox_p.exists():
        inbox_p.write_text("", encoding="utf-8")
    if init_git and not (memory_dir / ".git").exists():
        _try_git(memory_dir, ["init", "-q"])
        _try_git(memory_dir, ["config", "user.name", "AgentDock Memory"])
        _try_git(memory_dir, ["config", "user.email", "agentdock-memory@local"])


def _try_git(memory_dir: pathlib.Path, args: list[str]) -> bool:
    try:
        r = subprocess.run(
            ["git", *args],
            cwd=str(memory_dir),
            capture_output=True,
            text=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
        )
        return r.returncode == 0
    except Exception:
        return False


def _git_commit(memory_dir: pathlib.Path, message: str) -> None:
    if not (memory_dir / ".git").exists():
        return
    _try_git(memory_dir, ["add", "-A"])
    # 无变更时 commit 返回非 0，直接忽略即可
    _try_git(memory_dir, ["commit", "-q", "-m", message])


def _atomic_write(path: pathlib.Path, text: str) -> None:
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}.{uuid.uuid4().hex[:6]}")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _parse_topic_file(path: pathlib.Path) -> dict:
    raw = path.read_text(encoding="utf-8", errors="replace")
    meta = {
        "id": path.stem,
        "summary": "",
        "tags": [],
        "version": 1,
        "updated_at": "",
        "updated_by": "unknown",
    }
    body = raw
    if raw.startswith("---\n"):
        end = raw.find("\n---\n", 4)
        if end != -1:
            fm = raw[4:end]
            body = raw[end + 5 :].lstrip("\n")
            for ln in fm.splitlines():
                if ":" not in ln:
                    continue
                k, v = ln.split(":", 1)
                k = k.strip()
                v = v.strip()
                if k == "id" and v:
                    meta["id"] = v.strip("\"'")
                elif k == "summary":
                    meta["summary"] = v.strip("\"'")
                elif k == "tags":
                    inner = v.strip("[] ")
                    meta["tags"] = [t.strip().strip("\"'") for t in inner.split(",") if t.strip()]
                elif k == "version":
                    try:
                        meta["version"] = int(v)
                    except ValueError:
                        meta["version"] = 1
                elif k == "updated_at":
                    meta["updated_at"] = v.strip("\"'")
                elif k == "updated_by":
                    meta["updated_by"] = v.strip("\"'")
    meta["body"] = body
    meta["path"] = str(path)
    meta["lines"] = len(body.splitlines()) if body else 0
    return meta


def _format_topic_file(meta: dict, body: str) -> str:
    tags_str = ", ".join(meta.get("tags") or [])
    summary_safe = str(meta.get("summary") or "").replace("\n", " ").strip()
    lines = [
        "---",
        f"id: {meta['id']}",
        f"summary: {summary_safe}",
        f"tags: [{tags_str}]",
        f"version: {int(meta.get('version', 1))}",
        f"updated_at: {meta.get('updated_at') or _now_iso()}",
        f"updated_by: {meta.get('updated_by') or 'unknown'}",
        "---",
        "",
        body.rstrip() + "\n",
    ]
    return "\n".join(lines)


def _list_topics_unlocked(memory_dir: pathlib.Path) -> list[dict]:
    topics_dir = memory_dir / "topics"
    if not topics_dir.is_dir():
        return []
    out = []
    for p in sorted(topics_dir.glob("*.md")):
        try:
            out.append(_parse_topic_file(p))
        except OSError:
            continue
    return out


def _read_inbox_unlocked(memory_dir: pathlib.Path) -> list[dict]:
    inbox_p = memory_dir / "inbox.jsonl"
    if not inbox_p.is_file():
        return []
    items: list[dict] = []
    for ln in inbox_p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            items.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    return items


def _rebuild_index_unlocked(memory_dir: pathlib.Path) -> tuple[list[dict], int]:
    topics = _list_topics_unlocked(memory_dir)
    inbox_items = _read_inbox_unlocked(memory_dir)
    pending = sum(1 for it in inbox_items if it.get("status", "pending") == "pending")
    lines = [
        "# AgentDock 共享本机记忆索引（自动生成，勿手改）",
        f"> 更新时间: {_now_iso()} | 主题数: {len(topics)} | 待整理收件箱: {pending} 条",
        "",
    ]
    for t in topics:
        tag_s = f" [{', '.join(t['tags'])}]" if t["tags"] else ""
        lines.append(f"- `{t['id']}` (v{t['version']}, {t['lines']}行): {t['summary']}{tag_s}")
    if not topics:
        lines.append("- （暂无主题记忆，使用 `memory(action='upsert', ...)` 创建）")
    _atomic_write(memory_dir / "INDEX.md", "\n".join(lines) + "\n")
    return topics, pending


def brief_for_sysinfo(memory_dir: Optional[pathlib.Path] = None) -> list[str]:
    """返回供 get_system_info 附带的极简记忆目录行（失败时静默返回空列表）。"""
    try:
        mdir = get_memory_dir(memory_dir)
        if not (mdir / "topics").is_dir():
            return []
        with _MEM_LOCK:
            topics = _list_topics_unlocked(mdir)
            inbox_items = _read_inbox_unlocked(mdir)
        pending = sum(1 for it in inbox_items if it.get("status", "pending") == "pending")
        if not topics and pending == 0:
            return []
        lines = [
            f"共享本机记忆 ({len(topics)} 项，目录 {mdir}；按需调用 memory(action=\"get\", ids=\"...\")):"
        ]
        for t in topics:
            lines.append(f"  - {t['id']} (v{t['version']}): {t['summary']}")
        if pending > 0:
            hint = "（建议空闲时调用 memory(action=\"consolidate\") 归并）" if pending >= 5 else ""
            lines.append(f"  待整理收件箱: {pending} 条{hint}")
        return lines
    except Exception:
        return []


def action_index(memory_dir: pathlib.Path) -> str:
    with _MEM_LOCK:
        ensure_store(memory_dir)
        topics, pending = _rebuild_index_unlocked(memory_dir)
    lines = [f"共享本机记忆索引（目录: {memory_dir} | 共 {len(topics)} 项 | 待整理 inbox: {pending} 条）:"]
    for t in topics:
        tags = ", ".join(t["tags"])
        upd = (t["updated_at"] or "")[:16].replace("T", " ")
        lines.append(
            f"- {t['id']} (v{t['version']}, {t['lines']}行, 更新 {upd} by {t['updated_by']}): "
            f"{t['summary']}" + (f" [tags: {tags}]" if tags else "")
        )
    if not topics:
        lines.append("（当前无主题记忆）")
    lines.append(
        '→ 读详情: memory(action="get", ids="id1|id2") | 查关键词: memory(action="search", query="...") '
        '| 随手记新事实: memory(action="inbox", fact="...", topic_hint="...")'
    )
    return "\n".join(lines)


def action_get(memory_dir: pathlib.Path, ids: str) -> str:
    id_list = [x.strip() for x in (ids or "").split("|") if x.strip()]
    if not id_list:
        raise ValueError('get 需要 ids 参数（单个如 "dev_environment"，或多个用 | 分隔如 "dev_environment|qq_bot_and_delivery"）')
    with _MEM_LOCK:
        ensure_store(memory_dir)
        blocks = []
        missing = []
        for raw_id in id_list:
            tid = _validate_topic_id(raw_id)
            p = memory_dir / "topics" / f"{tid}.md"
            if not p.is_file():
                missing.append(tid)
                continue
            t = _parse_topic_file(p)
            hdr = (
                f"===== {t['id']} (v{t['version']} | {t['lines']}行 | "
                f"更新 {t['updated_at']} by {t['updated_by']}) =====\n"
                f"摘要: {t['summary']}\n"
                f"标签: {', '.join(t['tags'])}\n\n"
                f"{t['body'].rstrip()}"
            )
            blocks.append(hdr)
    if missing:
        blocks.append(f"[未找到主题: {', '.join(missing)}；请先调用 memory(action=\"index\") 查看可用 ID]")
    return "\n\n".join(blocks)


def action_search(memory_dir: pathlib.Path, query: str, max_results: int = 20) -> str:
    q = (query or "").strip()
    if not q:
        raise ValueError("search 需要 query 关键词")
    q_low = q.lower()
    cap = max(1, min(int(max_results or 20), 100))
    hits: list[str] = []
    with _MEM_LOCK:
        ensure_store(memory_dir)
        for t in _list_topics_unlocked(memory_dir):
            hay_meta = f"{t['id']} {t['summary']} {' '.join(t['tags'])}".lower()
            if q_low in hay_meta:
                hits.append(f"[topic:{t['id']} v{t['version']} 元信息] {t['summary']}")
            for idx, ln in enumerate(t["body"].splitlines(), 1):
                if q_low in ln.lower():
                    hits.append(f"[topic:{t['id']}:{idx}] {ln.strip()}")
                    if len(hits) >= cap:
                        break
            if len(hits) >= cap:
                break
        if len(hits) < cap:
            for it in _read_inbox_unlocked(memory_dir):
                if it.get("status", "pending") != "pending":
                    continue
                txt = f"{it.get('topic_hint', '')} {it.get('fact', '')}"
                if q_low in txt.lower():
                    hits.append(f"[inbox:{it.get('id')} hint={it.get('topic_hint') or '-'}] {it.get('fact')}")
                    if len(hits) >= cap:
                        break
    if not hits:
        return f"未找到与 {q!r} 相关的共享记忆。可调用 memory(action=\"index\") 查看全部主题。"
    return f"共享记忆检索 {q!r}（命中 {len(hits)} 条）:\n" + "\n".join(hits)


def action_inbox(
    memory_dir: pathlib.Path,
    fact: str,
    topic_hint: str = "",
    source_client: str = "unknown",
) -> str:
    txt = (fact or "").strip()
    if not txt:
        raise ValueError("inbox 需要 fact（一句简洁、已验证的新事实/偏好/避坑点）")
    check_no_secrets(txt)
    hint = (topic_hint or "").strip()
    if hint:
        hint = _validate_topic_id(hint)
    entry = {
        "id": f"inb-{_dt.datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}",
        "ts": _now_iso(),
        "source_client": (source_client or "unknown").strip()[:40],
        "topic_hint": hint,
        "fact": txt,
        "status": "pending",
    }
    with _MEM_LOCK:
        ensure_store(memory_dir)
        inbox_p = memory_dir / "inbox.jsonl"
        with open(inbox_p, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        _, pending = _rebuild_index_unlocked(memory_dir)
        _git_commit(memory_dir, f"inbox({entry['source_client']}): {entry['id']}")
    extra = "（待整理条目较多，建议尽快 consolidate 归并）" if pending >= 8 else ""
    return f"已收入共享记忆收件箱：{entry['id']}（topic_hint={hint or '未指定'}，当前待整理 {pending} 条）{extra}"


def action_upsert(
    memory_dir: pathlib.Path,
    topic_id: str,
    content: str,
    *,
    summary: str = "",
    tags: str = "",
    expected_version: Optional[int] = None,
    mode: str = "replace",
    source_client: str = "unknown",
    snapshot_fn: Optional[Callable[[pathlib.Path], str]] = None,
) -> str:
    tid = _validate_topic_id(topic_id)
    body_in = (content or "").strip()
    if not body_in:
        raise ValueError("upsert 需要非空 content")
    check_no_secrets(body_in)
    check_no_secrets(summary or "")

    m = (mode or "replace").strip().lower()
    if m not in ("replace", "append"):
        raise ValueError('mode 仅支持 "replace" 或 "append"')

    client = (source_client or "unknown").strip()[:40]
    with _MEM_LOCK:
        ensure_store(memory_dir)
        p = memory_dir / "topics" / f"{tid}.md"
        existed = p.is_file()
        snap_info = ""
        if existed:
            cur = _parse_topic_file(p)
            cur_ver = int(cur["version"])
            if m == "replace":
                if expected_version is None:
                    raise ValueError(
                        f"覆盖已有主题 {tid!r}（当前 v{cur_ver}）必须提供 expected_version={cur_ver}，"
                        f'请先调用 memory(action="get", ids="{tid}") 确认最新内容，防止盲覆盖。'
                    )
                if int(expected_version) != cur_ver:
                    raise ValueError(
                        f"版本冲突：{tid!r} 当前为 v{cur_ver}，但传入 expected_version={expected_version}。"
                        f'请重新 memory(action="get", ids="{tid}") 合并后再写。'
                    )
                new_body = body_in
            else:
                if expected_version is not None and int(expected_version) != cur_ver:
                    raise ValueError(
                        f"版本冲突：{tid!r} 当前为 v{cur_ver}，但传入 expected_version={expected_version}。"
                    )
                new_body = cur["body"].rstrip() + "\n" + body_in

            new_summary = (summary or "").strip() or cur["summary"]
            if (tags or "").strip():
                new_tags = [x.strip() for x in tags.split(",") if x.strip()]
            else:
                new_tags = cur["tags"]
            new_ver = cur_ver + 1
            if snapshot_fn is not None:
                snap_info = snapshot_fn(p) or ""
        else:
            if not (summary or "").strip():
                raise ValueError(f"新建主题 {tid!r} 必须提供 summary（一句话摘要，供全局索引展示）")
            new_body = body_in
            new_summary = summary.strip()
            new_tags = [x.strip() for x in (tags or "").split(",") if x.strip()]
            new_ver = 1

        meta = {
            "id": tid,
            "summary": new_summary,
            "tags": new_tags,
            "version": new_ver,
            "updated_at": _now_iso(),
            "updated_by": client,
        }
        _atomic_write(p, _format_topic_file(meta, new_body))
        _rebuild_index_unlocked(memory_dir)
        _git_commit(memory_dir, f"upsert({client}): {tid} v{new_ver}")

    line_count = len(new_body.splitlines())
    msg = f"已{'更新' if existed else '创建'}共享记忆主题 `{tid}` → v{new_ver}（{line_count} 行，by {client}）"
    if snap_info:
        msg += f"\n写前快照: {snap_info}"
    if line_count > SOFT_LINE_LIMIT:
        msg += f"\n⚠ 该主题已达 {line_count} 行（超过软上限 {SOFT_LINE_LIMIT} 行），建议精简或拆分子主题。"
    return msg


def action_consolidate(
    memory_dir: pathlib.Path,
    *,
    mark_done: str = "",
    source_client: str = "unknown",
) -> str:
    client = (source_client or "unknown").strip()[:40]
    with _MEM_LOCK:
        ensure_store(memory_dir)
        items = _read_inbox_unlocked(memory_dir)
        if not (mark_done or "").strip():
            pending = [it for it in items if it.get("status", "pending") == "pending"]
            topics = _list_topics_unlocked(memory_dir)
            if not pending:
                return "收件箱为空，无需整理。"
            lines = [f"待整理收件箱共 {len(pending)} 条:"]
            for it in pending:
                lines.append(
                    f"- [{it.get('id')}] ({it.get('ts', '')[:16]} by {it.get('source_client', '?')}, "
                    f"hint={it.get('topic_hint') or '-'}): {it.get('fact')}"
                )
            lines.append("\n当前已有主题: " + (", ".join(f"{t['id']}(v{t['version']})" for t in topics) or "无"))
            lines.append(
                '→ 整理步骤: 1) memory(action="get", ids="...") 读相关主题 → '
                '2) 去重合并后 memory(action="upsert", ...) 更新 → '
                '3) memory(action="consolidate", mark_done="id1|id2" 或 "all") 标记已归并。'
            )
            return "\n".join(lines)

        want_all = mark_done.strip().lower() == "all"
        want_ids = {x.strip() for x in mark_done.split("|") if x.strip()}
        changed = 0
        now = _now_iso()
        for it in items:
            if it.get("status", "pending") != "pending":
                continue
            if want_all or it.get("id") in want_ids:
                it["status"] = "done"
                it["consolidated_at"] = now
                it["consolidated_by"] = client
                changed += 1
        out_text = "".join(json.dumps(it, ensure_ascii=False) + "\n" for it in items)
        _atomic_write(memory_dir / "inbox.jsonl", out_text)
        _, rem = _rebuild_index_unlocked(memory_dir)
        if changed:
            _git_commit(memory_dir, f"consolidate({client}): marked {changed} done")
    return f"已标记 {changed} 条收件箱记录为已归并，剩余待整理 {rem} 条。"


def action_archive(
    memory_dir: pathlib.Path,
    topic_id: str,
    *,
    source_client: str = "unknown",
    snapshot_fn: Optional[Callable[[pathlib.Path], str]] = None,
) -> str:
    tid = _validate_topic_id(topic_id)
    client = (source_client or "unknown").strip()[:40]
    with _MEM_LOCK:
        ensure_store(memory_dir)
        src = memory_dir / "topics" / f"{tid}.md"
        if not src.is_file():
            raise FileNotFoundError(f"未找到可归档的主题: {tid!r}")
        if snapshot_fn is not None:
            snapshot_fn(src)
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        dst = memory_dir / "archive" / f"{tid}-{stamp}.md"
        os.replace(src, dst)
        _rebuild_index_unlocked(memory_dir)
        _git_commit(memory_dir, f"archive({client}): {tid} -> {dst.name}")
    return f"已归档主题 `{tid}` → `{dst}`，全局索引已刷新。"
