# AgentDock Clone Ubuntu — ChatGPT 网页直控 Ubuntu 本机的本地 MCP Server
# 依赖: pip install fastmcp send2trash
# 运行: python server.py  →  Streamable HTTP，路径 /<SECRET>/mcp
#
# 权限模型（沿用 Windows 版 v3）：完全放开，唯一的护栏是「硬删除拦截」
#   P2 起：AGENTDOCK_GUARD_MODE=strict(默认)|compat；AGENTDOCK_SANDBOX=bwrap 可选内核级写隔离
#   - run_command / write_file / edit_file 无审批，直接执行
#   - 硬删除（rm/unlink/shred/dd/mkfs/find -delete/fork bomb...）一律拦截，
#     模型拿不到硬删接口
#   - 删除请走 recycle_delete 工具：文件进 Freedesktop 回收站，可恢复
#
# Windows 版差异（只列迁移改动点）：
#   1. 解释器 pwsh → bash，命令超时用进程组 SIGKILL 递归清理（替代 taskkill /T）
#   2. 路径白名单改用 pathlib 层级包含判断（替代字符串 startswith，防 /root_evil 逃逸）
#   3. 硬删除词表换 Linux 词表，删掉 robocopy/diskpart/Clear-Content 等 Windows 专属项
#   4. AGENTDOCK_ROOTS 多根分隔符 ";" → ":"（Linux 路径本身不含冒号）
#   5. 回收站走 send2trash 的 Freedesktop 实现（~/.local/share/Trash）

import base64
import collections
import contextlib
import datetime as dt
import difflib
import fnmatch
import hashlib
import hmac
import io
import json
import mimetypes
import os
import pathlib
import platform
import re
import secrets
import select
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tarfile

for _stream_name in ("stdout", "stderr"):
    _stream = getattr(sys, _stream_name, None)
    if _stream is not None and hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
import tempfile
import threading
import time
import weakref
import xml.etree.ElementTree as ET
import zipfile
from urllib.parse import quote, unquote

from fastmcp import FastMCP
from fastmcp.tools import ToolResult
from fastmcp.utilities.types import Image
from mcp.types import TextContent, ToolAnnotations

from agent_rules import render_rules
import code_diag as _DIAG
import memory_store as _MEM
import privacy_mask as _PMASK
import sensitive_paths as _SENS
import trash_core as _TC
import work_receipts as receipts
import connector_grants

# ── 配置 ──────────────────────────────────────────────────────────────
SECRET = os.environ.get("AGENTDOCK_SECRET", "change-me-to-a-long-random-string")
# Linux 下用 ":" 分隔多个根目录（Windows 用 ";"，因为盘符本身含冒号）
DEFAULT_ROOTS = os.environ.get("AGENTDOCK_ROOTS", "")
ALLOWED_ROOTS = [pathlib.Path(r).resolve() for r in DEFAULT_ROOTS.split(os.pathsep) if r.strip()]
_IS_WINDOWS = sys.platform == "win32"


def _popen_session_kwargs(breakaway: bool = False) -> dict:
    """跨平台子进程会话隔离参数（Windows 下隐藏黑框并独立进程组）。"""
    if _IS_WINDOWS:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        if breakaway:
            flags |= getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        return {"creationflags": flags}
    return {"start_new_session": True}


def _kill_proc_tree(pid: int, force: bool = True) -> None:
    """跨平台结束子进程树：POSIX 走进程组，Windows 走 taskkill /T。"""
    if pid <= 0:
        return
    if _IS_WINDOWS:
        args = ["taskkill", "/T", "/PID", str(pid)]
        if force:
            args.insert(1, "/F")
        try:
            subprocess.run(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
            )
        except Exception:
            pass
        return
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(os.getpgid(pid), sig)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _pidfd_open(pid: int) -> int | None:
    """Linux pidfd for *pid*（内核 5.3+）；不可用或进程已不存在时返回 None。"""
    opener = getattr(os, "pidfd_open", None)
    if opener is None or pid <= 0:
        return None
    try:
        return opener(pid)
    except OSError:
        return None


def _poll_exit(fd: int, timeout: float | None) -> bool:
    """阻塞到 pidfd 可读（进程已退出）或超时；不轮询、不睡眠。"""
    p = select.poll()
    p.register(fd, select.POLLIN)
    ms = -1 if timeout is None else max(0, int(timeout * 1000 + 0.999))
    return bool(p.poll(ms))


def _wait_proc(proc: subprocess.Popen, timeout: float | None = None) -> int:
    """等同 proc.wait(timeout)，但不走 Popen 0.5→50ms 的睡眠轮询：Linux 上阻塞在 pidfd 上，
    进程一退出立刻返回。超时抛 subprocess.TimeoutExpired（与 Popen.wait 相同）。"""
    if proc.returncode is None:
        fd = _pidfd_open(proc.pid)
        if fd is not None:
            try:
                # 先拿到 fd 再看 returncode：若别的线程已回收（PID 可能被复用），就不用这个 fd 了
                if proc.returncode is None and not _poll_exit(fd, timeout):
                    raise subprocess.TimeoutExpired(proc.args, timeout)
            finally:
                os.close(fd)
    return proc.wait(timeout=timeout)


# 默认工作目录与文件访问白名单分离；未传绝对路径时，文件工具从此目录解析相对路径。
# Ubuntu 本机工作区：与 Windows 下 D:\Develop\ai_workspace 隔离。
DEFAULT_WORKSPACE = pathlib.Path(
    os.environ.get("AGENTDOCK_WORKSPACE", str(pathlib.Path.home() / "ai_workspace/gpt_workspace"))
).resolve()
LOG_DIR = pathlib.Path(
    os.environ.get(
        "AGENTDOCK_LOG_DIR",
        str(pathlib.Path(__file__).resolve().parent.parent / "logs"),
    )
)
LOG_DIR.mkdir(parents=True, exist_ok=True)
PORT = int(os.environ.get("AGENTDOCK_PORT", "8322"))
COMMAND_TIMEOUT = int(os.environ.get("AGENTDOCK_COMMAND_TIMEOUT", "120"))
PUBLIC_DOMAIN = os.environ.get("AGENTDOCK_DOMAIN", "").strip()
DL_TOKEN_TTL = max(30, int(os.environ.get("AGENTDOCK_DL_TTL", "600")))

# ── 护栏模式与沙箱（P2）────────────────────────────────────────────────
# strict（默认）：硬删除一律拦截；compat：放行「目标全部落在 roots 内」的简单 rm 命令，
#   以及「自动备份成功后」的 git reset --hard，其余硬删除照拦。会产生真实删除，必须显式开启。
_GUARD_RAW = os.environ.get("AGENTDOCK_GUARD_MODE", "strict").strip().lower()
GUARD_MODE = _GUARD_RAW if _GUARD_RAW in ("strict", "compat") else "strict"
SERVER_VERSION = "4.1.4"
# bwrap：命令在 bubblewrap 里跑，/ 只读挂载，仅 roots 可写（内核级兜底）。默认关闭。
# 写错的值按「开启」处理（fail-closed）：宁可多挡，不可静默失效。
_SANDBOX_RAW = os.environ.get("AGENTDOCK_SANDBOX", "").strip().lower()
SANDBOX = "" if _SANDBOX_RAW in ("", "off", "none", "0", "false") else "bwrap"

# ── 网关与并发限流配置 ────────────────────────────────────────────────
# 令牌桶：最大突发容量与每秒补充速率
# 原值 3.0/1.0 会让连接器正常的探测流量（initialize + tools/list + 试调）
# 就耗尽配额，把「限流」伪装成「内部错误」，严重干扰故障诊断。
# 真正要防的是命令风暴，那由 run_command 里的 _EXEC_LOCK 互斥锁负责；
# 这里放宽到 30/5，仅兜底异常刷屏。
RATE_BURST = float(os.environ.get("AGENTDOCK_RATE_BURST", "30.0"))
RATE_PER_SEC = float(os.environ.get("AGENTDOCK_RATE_PER_SEC", "5.0"))
# 并发锁超时（排队等待最长秒数，超时直接拒绝，防止无限堆积）
CONCURRENCY_TIMEOUT = float(os.environ.get("AGENTDOCK_CONCURRENCY_TIMEOUT", "6.0"))

# ── 输出 / 命令 / 审计上限（防 OOM 与上下文爆炸）─────────────────────
# 单条命令输出上限：超限直接 KILL 整个进程组，避免把几个 GB 攒进内存
MAX_OUTPUT_BYTES = int(os.environ.get("AGENTDOCK_MAX_OUTPUT_BYTES", str(20 * 1024 * 1024)))
# 单条命令文本上限：多个正则 + base64 解码都在这段文本上跑，太长会拖住执行锁
MAX_COMMAND_CHARS = int(os.environ.get("AGENTDOCK_MAX_COMMAND_CHARS", "200000"))

# ── 演练模式（C 段）────────────────────────────────────────────────────
# 通过护栏的命令**不执行**，只返回 `[DRYRUN would execute] …`，输出里不含 exit 字段。
# 三种开启方式（任一命中即演练）：
#   1. 环境变量 AGENTDOCK_GUARD_DRYRUN=1（整个进程都演练，回归时用）
#   2. 会话名前缀 smoke_ / guard_ / probe_（测试脚本默认用这些前缀，攻击用例不会再真打到机器上）
#   3. run_command(dry_run=true) 单次显式指定（网页端远程验证护栏用）
GUARD_DRYRUN = os.environ.get("AGENTDOCK_GUARD_DRYRUN", "").strip().lower() in ("1", "true", "on", "yes")
DRYRUN_SESSION_PREFIXES = ("smoke_", "guard_", "probe_")
DRYRUN_TAG = "[DRYRUN would execute]"
# 命令全文输出、被拒绝命令的审计记录、写前快照
CMD_LOG_DIR = LOG_DIR / "cmd"
AUDIT_DIR = LOG_DIR / "audit"
BACKUP_ROOT = pathlib.Path(
    os.environ.get("AGENTDOCK_BACKUP_DIR", str(pathlib.Path.home() / ".local/share/agentdock/backups"))
)
# 后台任务日志上限：超过即杀掉该进程组并提示
BG_LOG_MAX_BYTES = int(os.environ.get("AGENTDOCK_BG_LOG_MAX_BYTES", str(200 * 1024 * 1024)))

# ── 环境预设（ESP-IDF 这类激活脚本）─────────────────────────────────
# 形如 AGENTDOCK_ENV_PRESETS="idf=/opt/esp/export.sh:venv=/path/venv/bin/activate"
# 调用 run_command(env="idf") 时服务端内联 source（吞掉激活输出），并把导出的环境变量
# 缓存下来，后续调用直接用 Popen(env=...)，不必每次重新激活。
ENV_PRESETS: dict[str, str] = {}
for _item in os.environ.get("AGENTDOCK_ENV_PRESETS", "").split(os.pathsep):
    if "=" in _item:
        _k, _v = _item.split("=", 1)
        if _k.strip() and _v.strip():
            ENV_PRESETS[_k.strip()] = _v.strip()
_ENV_CACHE: dict[str, tuple[float, dict[str, str]]] = {}
_ENV_CACHE_LOCK = threading.Lock()

# ── X5 SSH 凭证（密码不进对话）───────────────────────────────────────
# 优先 AGENTDOCK_X5_PASSWORD，其次 ~/.config/agentdock/x5_password（600）
X5_PASSWORD_FILE = pathlib.Path.home() / ".config" / "agentdock" / "x5_password"
_SSH_LOCK = threading.Lock()

# ── 保留策略：命令全文 / 审计 / 快照 / 截图临时文件 ───────────────────
RETENTION_DAYS = int(os.environ.get("AGENTDOCK_RETENTION_DAYS", "14"))
IMG_TMP_DIR = LOG_DIR / "tmp"

# ── 工具级开关（某个工具出问题不用改代码重启）────────────────────────
TOOLS_DISABLED = {x.strip() for x in os.environ.get("AGENTDOCK_TOOLS_DISABLE", "").split(",") if x.strip()}
SENSITIVE_READ_GUARD = os.environ.get("AGENTDOCK_SENSITIVE_READ_GUARD", "1").strip().lower() not in (
    "0", "false", "off", "no",
)
SENSITIVE_READ_ALLOW = _SENS.parse_allow_list(os.environ.get("AGENTDOCK_SENSITIVE_READ_ALLOW", ""))
_MASK = _PMASK.PrivacyMaskEngine.from_env()

# ── HTTP 会话模式（stateless / stateful 可切换，用于 A/B）─────────────
_STATELESS_RAW = os.environ.get("AGENTDOCK_STATELESS", "1").strip().lower()
STATELESS_HTTP = _STATELESS_RAW not in ("0", "false", "no", "off")


# ── 令牌桶限流器（按 Session 隔离）────────────────────────────────────
class TokenBucketLimiter:
    def __init__(self, capacity: float, refill_rate: float):
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.buckets: dict[str, tuple[float, float]] = {}  # session -> (tokens, last_time)
        self.lock = threading.Lock()

    def check(self, session: str) -> tuple[bool, float]:
        """返回 (是否通过, 需等待秒数)。"""
        now = time.monotonic()
        with self.lock:
            tokens, last = self.buckets.get(session, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.refill_rate)
            if tokens >= 1.0:
                self.buckets[session] = (tokens - 1.0, now)
                return True, 0.0
            wait_sec = (1.0 - tokens) / self.refill_rate
            self.buckets[session] = (tokens, now)
            return False, round(wait_sec, 2)


_LIMITER = TokenBucketLimiter(capacity=RATE_BURST, refill_rate=RATE_PER_SEC)
# 本地命令执行槽：最多 EXEC_SLOTS 条命令同时跑。网页客户端会并行发工具调用，全局单锁会频繁 BUSY；
# 槽数有上限，仍能防住子进程风暴。ssh_x5 用独立的 _SSH_LOCK，不占槽。
# 4 槽：实测 5 个并发 sleep 0.5 在 3 槽下最慢一条要等 1.05s，加到 4 槽后排队明显减少。
# 只读工具（read_file / list_dir / grep_files / search_files / get_system_info / view_image）
# 根本不走这个信号量，所以短只读命令从来不需要排队。
EXEC_SLOTS = max(1, int(os.environ.get("AGENTDOCK_EXEC_SLOTS", "4")))
_EXEC_LOCK = threading.BoundedSemaphore(EXEC_SLOTS)
# 记录占用执行槽的操作（按线程），BUSY 时报错里能直接告诉模型「谁占着、跑了多久」
_EXEC_OWNERS: dict[int, tuple[str, float]] = {}
_OWNER_LOCK = threading.Lock()


_EXEC_LOCAL = threading.local()


def _acquire_exec(desc: str) -> bool:
    # A routed Git restore runs synchronously in the outer command's slot.
    if getattr(_EXEC_LOCAL, "depth", 0):
        _EXEC_LOCAL.depth += 1
        return True
    ok = _EXEC_LOCK.acquire(timeout=CONCURRENCY_TIMEOUT)
    if ok:
        _EXEC_LOCAL.depth = 1
        with _OWNER_LOCK:
            _EXEC_OWNERS[threading.get_ident()] = (desc, time.monotonic())
    return ok


def _release_exec() -> None:
    _EXEC_LOCAL.depth -= 1
    if _EXEC_LOCAL.depth:
        return
    with _OWNER_LOCK:
        _EXEC_OWNERS.pop(threading.get_ident(), None)
    _EXEC_LOCK.release()


def _busy_message() -> str:
    with _OWNER_LOCK:
        owners = list(_EXEC_OWNERS.values())
    now = time.monotonic()
    who = "；".join(f"{_clip(d, 70)}（已 {now - t0:.0f}s）" for d, t0 in owners) or "未知"
    return (
        f"本机命令通道繁忙（{EXEC_SLOTS} 个执行槽全部占用: {who}；排队上限 {CONCURRENCY_TIMEOUT}s）。"
        f"长任务请改用 run_background（立即返回 PID + 日志），"
        f"或在 process(action=\"list\") 里确认前序任务状态后重试。"
    )

# ── 硬删除拦截：模型不提供不可恢复的删除能力 ───────────────────────────
# 词边界 (?<![A-Za-z0-9_-]) 防止 "format"/"confirm"/"third" 里的 rm/unlink 被误判
_B = r"(?<![A-Za-z0-9_-])"
_E = r"(?![A-Za-z0-9_-])"

# git 子命令前缀：允许中间夹全局选项（git -C dir / -c k=v / --git-dir x / --no-pager ...），
# 否则 `git -C . reset --hard` 能绕过只认 `git\s+reset` 的旧正则
_GIT = (r"\bgit(?:\s+(?:-[cC]\s+\S+|--(?:git-dir|work-tree|namespace|exec-path|super-prefix)\s+\S+"
        r"|--[\w-]+(?:=\S+)?|-[a-zA-Z]+))*\s+")

# rm / unlink / rmdir 字样：执行时接管（RUNTIME_TRASH）开启后本机不再按字样拦截，
# 改由 _rm_scan 只拦函数接管不到的写法；ssh_x5（远端没有接管函数）与关闭接管时仍按字样全拦。
_RM_WORDS: list[tuple[str, str]] = [
    (rf"{_B}rm{_E}", "rm"),
    (rf"{_B}unlink{_E}", "unlink"),
    (rf"\brmdir{_E}", "rmdir"),
]

_HARD_DELETE: list[tuple[str, str]] = [
    # ── 核心工具与别名（POSIX rm / GNU coreutils；rm/unlink/rmdir 见 _RM_WORDS）
    (rf"{_B}shred{_E}", "shred"),
    (rf"{_B}truncate{_E}", "truncate"),
    # ── 篡改执行时接管（让 rm 函数去调用别的程序、改受保护目录 / 白名单）
    (r"\b(?:AGENTDOCK_SHIM(?:_PY|_ROOTS|_WORKSPACE)?|AGENTDOCK_TRASH_LOG|BASH_ENV)\s*=", "篡改回收站接管"),
    # ── 递归/查找式删除（GNU find 的 -delete / -exec rm）
    (r"\bfind\b[^|;]*\s-delete\b", "find -delete"),
    (r"\bfind\b[^|;]*\s-exec\s+(rm|rmdir|unlink|shred)\b", "find -exec rm"),
    (r"\bfind\b[^|;]*\s-ok(gnu)?\s+(rm|rmdir|unlink)\b", "find -ok rm"),
    (r"\bgrep\b[^|;]*\s-Z\b|\bxargs\b[^|;]*\s-0?\s*[a-z]*r?m\b", "grep -Z | xargs rm"),
    # ── 覆写清空（等价 Windows Clear-Content）
    (rf"\btee\b[^|;]*\s-a\s*/dev/null\b", "tee -a /dev/null"),
    # 「输出重定向覆写」不再用 `>\s*/...` 一刀切（误伤 2>/dev/null、/tmp 日志、heredoc 正文、正则里的 '>/'），
    # 改由 _redirect_hits 按 bash 词法找出真正的重定向，只拦目标落在系统目录 / 设备 / 写白名单外的。
    # ── Python / Node 删除
    (rf"{_B}os\.{_B}(remove|unlink|rmdir|removedirs|truncate)", "os.remove"),
    (rf"{_B}shutil\.{_B}(rmtree|move)", "shutil.rmtree"),
    (rf"{_B}fs\.{_B}(unlinkSync|rmSync|rmdirSync|unlink)", "fs.rmSync"),
    # Node 里 fs 常被写成 require('fs').rmSync(...)，不要求 fs 与点相邻
    (rf"\.\s*(rm|rmSync|rmdir|rmdirSync|unlink|unlinkSync)\s*\(", "fs 删除方法"),
    (rf"\.{_B}unlink\s*\(", "Path.unlink()"),
    (rf"{_B}(Path|PurePath)\s*\([^)]*\)\s*\.{_B}(rmdir|unlink)\s*\(", "Path.rmdir()"),
    # ── 擦除 / 块设备直写
    (rf"\bdd\b[^|;]*\bof=/dev/", "dd of=/dev/..."),
    (r"\bmkfs(\.\w+)?\b", "mkfs"),
    (r"\b(shred|wipefs|blkdiscard)\b", "磁盘擦除工具"),
    (rf"\bblockdev\b[^|;]*--flushbuffers", "blockdev"),
    # ── 影子副本 / 系统级破坏
    (r"\bvssadmin\b[^|;]*\bdelete\b", "vssadmin delete"),
    (r"\bshred\b[^|;]*\s-v\b", "shred -v"),
    # ── git 破坏性操作（丢弃改动类见下方 _GIT_DISCARD，改走 git_restore 工具）
    (rf"{_GIT}clean\b[^|;]*-[a-z]*f", "git clean -f"),
    # ── fork bomb / 资源耗尽
    (r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "fork bomb"),
    (r"\bchmod\s+(-\w*\s+)*777\s+/\s*$", "chmod 777 /"),
    (r"\bchown\b[^|;]*\s-R\s+[^\s]+\s+/\s*$", "chown -R /"),
    # ── 历史与日志抹除
    (rf"{_B}history\s+-c\b", "history -c"),
    (r">\s*[^\s;|&]*/\.(bash|zsh)_history\b", "覆写 shell 历史"),
    # ── 用户与权限提权类破坏
    (r"\buserdel\b|\bgroupdel\b|\bpasswd\b[^|;]*\s-[a-z]*d\b", "删用户"),
]

# 丢弃工作区改动的 git 命令：不再当「硬删除」处理，而是引导到 git_restore 工具
# （恢复前自动备份）；git reset --hard 仅 compat 模式下、备份成功后放行。
_GIT_DISCARD: list[tuple[str, str]] = [
    (rf"{_GIT}reset\b[^|;]*--hard", "git reset --hard"),
    (rf"{_GIT}checkout\b[^|;]*\s--(\s|$)", "git checkout --"),
    (rf"{_GIT}restore\b", "git restore"),
]

# 20 字符 ≈ 15 字节已足够装下 "os.remove"；阈值太高会漏掉短载荷
# （末尾的 = 不计入字符类，所以 "xxx==" 这种实际有效长度比视觉短）
_B64_BLOB = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_CONCAT = re.compile(r"(['\"])([^'\"]*?)\1\s*\+\s*(['\"])([^'\"]*?)\3")


def _normalize(command: str) -> str:
    """归一化命令文本，让绕过手法失效：
    1. 去掉反引号转义与 shell 续行符（rm`` -rf → rm -rf）
    2. 折叠字符串拼接（'r'+'m' → rm）
    3. 解码内嵌 base64 载荷并一并送检（base64 藏命令）
    4. 去掉 $IFS / ${IFS} 变量引用（r${IFS}m → rm），封堵把 rm 拆成变量的变形
       ——这里刻意「拼回」而不是展开成空格：展开成空格会把这个词拆散，
       反而让 rm 逃过匹配。
    5. 追加一份「删掉全部引号与反斜杠」的变体一并送检：r''m / r"m" / r\\m / 'r'm
       在 bash 里都等于 rm，但原文里没有连续的 rm 字样。"""
    text = command.replace("`", "").replace("\\\n", " ")
    text = re.sub(r"\$\{?IFS\}?", "", text)
    prev = None
    while prev != text:
        prev = text
        text = _CONCAT.sub(r"\2\4", text)
    payloads = []
    for blob in _B64_BLOB.findall(text):
        try:
            payloads.append(
                base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
            )
        except Exception:
            continue
    stripped = re.sub(r"[\"'\\]", "", text)
    if stripped != text:
        payloads.append(stripped)
    return text + ("\n" + "\n".join(payloads) if payloads else "")


def _table_hits(table: list[tuple[str, str]], text: str) -> list[str]:
    return [name for pat, name in table if re.search(pat, text, re.I)]


def _hard_delete_hits(command: str) -> list[str]:
    """命中的全部危险项（硬删除 + git 丢弃改动 + 重定向覆写系统路径）。guard_test / ssh_x5 用它做「一律拦截」判定。"""
    text = _normalize(command)
    return _table_hits(_RM_WORDS + _HARD_DELETE, text) + _redirect_hits(command) + _table_hits(_GIT_DISCARD, text)


# 护栏拦截时记录命中的规则名，供 _run 写入 JSONL 日志的 rule 字段（同一线程内传递）
_GUARD_TLS = threading.local()


# ── 输出重定向检查 ─────────────────────────────────────────────────────
# 旧规则 `>\s*/...` 把 2>/dev/null、> /tmp/build.log、python 正则里的 '>/'、heredoc 正文都当覆写拦截，
# 日志统计约占 run_command 失败的三成。新规则按 bash 词法找出真正的输出重定向，
# 只拦目标落在系统目录 / 设备文件 / 写白名单之外的；相对路径与变量目标与旧版一样不做静态判断。
_REDIRECT_SAFE = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero", "/dev/full"})
_REDIRECT_OK_UNDER = _TC.SYS_OK_UNDER
# 串口 / 终端设备：给 ESP32 等板子发数据（printf '\r' > /dev/ttyUSB0）是正常操作，不是覆写
_SERIAL_DEV = re.compile(r"^/dev/(tty(USB|ACM|S|AMA|THS)?\d*|pts/\d+|serial/.+|rfcomm\d+)$")
_REDIRECT_PROTECTED = _TC.SYS_PROTECTED   # 与执行时接管共用同一份系统目录表
_SHELL_HEADS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
_WORD_STOP = frozenset(" \t\n;|&<>()")


_under = _TC.under


def _read_word(text: str, i: int) -> tuple[str, int]:
    """从 i 起读一个 shell 词（处理引号与反斜杠），返回 (去引号后的词, 结束位置)。
    反引号一并去掉：`>/et``c/passwd` 里的空命令替换在 bash 里等于空串。"""
    out, n = [], len(text)
    while i < n and text[i] not in _WORD_STOP:
        c = text[i]
        if c == "\\" and i + 1 < n:
            out.append(text[i + 1])
            i += 2
        elif c in "'\"":
            j = text.find(c, i + 1)
            j = n if j < 0 else j
            out.append(text[i + 1:j])
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out).replace("`", ""), i


# heredoc 正文只有在喂给解释器时才是「被执行的内容」；cat > file 的正文是数据，
# 不该拿删除规则去扫（否则写一个含 os.remove 的脚本会被直接拒绝）。
_INTERP_HEADS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "python", "python3", "python2", "node", "deno",
    "bun", "perl", "ruby", "php", "lua", "expect", "awk", "sed",
})


# 会执行脚本文件或读 stdin 执行的命令头。同一条命令里只要出现它们，heredoc「数据体」就可能被间接执行：
# `cat <<E | bash`、`cat > f.sh <<E … E; bash f.sh`、`tee x.py <<E … E && python3 x.py`、`./f.sh`。
_EXEC_HEADS = frozenset(_SHELL_HEADS | {"python", "python2", "python3", "node", "deno", "bun", "perl",
                                        "ruby", "php", "lua", "expect", "source", "."})
_EXEC_SKIP = frozenset({"sudo", "doas", "env", "nohup", "command", "exec", "time", "timeout", "nice",
                        "ionice", "setsid", "stdbuf", "xargs", "then", "do", "else", "if", "while",
                        "until", "!"})
_EXEC_SPLIT = re.compile(r"\$\(|[;|&\n(){}`]")


def _has_exec_head(text: str) -> bool:
    """text（已抹掉数据体的视图）里是否有任一简单命令以解释器 / ./脚本 开头。"""
    for seg in _EXEC_SPLIT.split(text):
        for w in seg.split():
            b = w.rsplit("/", 1)[-1]
            if (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w) or w.startswith("-") or b in _EXEC_SKIP
                    or re.fullmatch(r"[\d.]+[smhd]?", w)):
                continue
            if b in _EXEC_HEADS or re.fullmatch(r"python[\d.]*", b) or w.startswith(("./", "../")):
                return True
            break
    return False


def _exec_view(command: str) -> str:
    """返回「可执行文本」视图：抹掉不喂给解释器的 heredoc 正文（保留行数与其余命令）。
    但若同一条命令里还会跑解释器 / 脚本（数据体可能被管道或文件间接执行），全部正文都参与检查。"""
    return _exec_view_raw(command, False)


def _heredoc_forced(text: str, after_word: int, delim: str, strip_tabs: bool) -> bool:
    """不是由解释器直接读取的 heredoc，是否仍会被执行：
    ① 同一行把它管道给解释器（`cat <<E | bash`）；② 它写出的文件随后被执行（`cat > f.sh <<E … E; bash f.sh`）。
    只写文档（`cat >> notes.md <<E … E; python3 x.py`）不算，避免「数据体里提到 rm」被误杀。"""
    nl = text.find("\n", after_word)
    line_rest = text[after_word: nl if nl >= 0 else len(text)]
    for m in re.finditer(r"\|\s*([^|;&\n]+)", line_rest):
        if _has_exec_head(m.group(1)):
            return True
    if nl < 0:
        return False
    j, n = nl + 1, len(text)
    while j < n:
        k = text.find("\n", j)
        line = text[j: k if k >= 0 else n]
        if (line.lstrip("\t") if strip_tabs else line) == delim:
            end = k + 1 if k >= 0 else n
            break
        j = k + 1 if k >= 0 else n
    else:
        return False
    later = text[end:]
    if not later.strip():
        return False
    seg_start = max(text.rfind(c, 0, after_word) for c in ";|&\n(") + 1
    seg = text[seg_start:after_word]
    targets = [t for _q, t in re.findall(r"\d?>>?\s*(['\"]?)([^\s;|&<>'\"]+)\1", seg) if t != "/dev/null"]
    tm = re.search(r"\btee\s+((?:-\S+\s+)*)(['\"]?)([^\s;|&<>'\"]+)\2", seg)
    if tm:
        targets.append(tm.group(3))
    if not targets:
        return False
    later_view = _exec_view_raw(later, False)
    if not _has_exec_head(later_view):
        return False
    return any(os.path.basename(t) and os.path.basename(t) in later_view for t in targets)


def _seg_unshim(text: str, pos: int) -> str:
    """pos 所在简单命令里，命令名之前是否有 sudo / doas 等会重置 PATH 的前缀；有则返回它。"""
    start = max(text.rfind(c, 0, pos) for c in ";|&\n(") + 1
    for w in text[start:pos].split():
        b = w.rsplit("/", 1)[-1]
        if b in _UNSHIM_HEADS:
            return b
    return ""


def _plain_bash_at(text: str, pos: int) -> bool:
    """pos 所在简单命令是否直接就是 bash（不经 sudo/env 等前缀、不带 -p/--posix），即子 bash 会读 BASH_ENV、有 rm 接管函数。"""
    start = max(text.rfind(c, 0, pos) for c in ";|&\n(") + 1
    ws = text[start:pos].split()
    while ws and _ENV_ASSIGN.match(ws[0]):
        ws.pop(0)
    if not ws or ws[0].rsplit("/", 1)[-1] != "bash":
        return False
    code, ok = _bash_code_args([w for w in ws[1:] if not w.startswith("<")])
    return ok and code is None


def _exec_view_raw(command: str, force: bool, sink: list | None = None) -> str:
    """sink 不为 None 时：喂给非 bash 解释器（python / sh / 管道 / 先写文件再执行）的 heredoc 正文
    不留在视图里，而是以 (正文, 解释器名) 收进 sink —— 这些正文由没有 rm 接管函数的子进程执行。"""
    out: list[str] = []
    i, n = 0, len(command)
    pending: list[tuple] = []  # (定界符, <<- 去 tab, 是否喂给解释器, 是否直接喂给 bash, 解释器名)
    while i < n:
        c = command[i]
        if c == "\\":
            out.append(command[i:i + 2])
            i += 2
            continue
        if command.startswith("<<", i) and not command.startswith("<<<", i):
            head = _segment_head(command, i)
            out.append("<<")
            i += 2
            strip_tabs = i < n and command[i] == "-"
            if strip_tabs:
                out.append("-")
                i += 1
            while i < n and command[i] in " \t":
                out.append(command[i])
                i += 1
            word, i = _read_word(command, i)
            out.append(word)
            if word:
                hb = head.rsplit("/", 1)[-1]
                to_interp = force or hb in _INTERP_HEADS or _heredoc_forced(command, i, word, strip_tabs)
                pending.append((word, strip_tabs, to_interp, hb == "bash" and _plain_bash_at(command, i),
                                _seg_unshim(command, i) or hb))
            continue
        if c == "\n":
            out.append("\n")
            i += 1
            for delim, strip_tabs, to_interp, to_bash, body_head in pending:
                body_start = i
                while i < n:
                    j = command.find("\n", i)
                    line = command[i:n if j < 0 else j]
                    nxt = n if j < 0 else j + 1
                    if (line.lstrip("\t") if strip_tabs else line) == delim:
                        body = command[body_start:i]
                        if to_interp and sink is not None and not to_bash:
                            sink.append((body, body_head))
                            out.append(f"[子进程执行体 {len(body)} 字符]")
                        elif to_interp:
                            out.append(body)
                        else:
                            out.append(f"[heredoc 数据体 {len(body)} 字符，未参与执行]")
                        out.append("\n")
                        out.append(command[i:nxt])  # 结束行连同它的换行一起保留，否则会和下一条命令粘成 "Erm -rf"
                        i = nxt
                        break
                    i = nxt
                else:
                    body = command[body_start:]
                    if to_interp and sink is not None and not to_bash:
                        sink.append((body, body_head))
                        out.append(f"[子进程执行体 {len(body)} 字符]")
                    else:
                        out.append(body if to_interp else f"[heredoc 数据体 {len(body)} 字符，未参与执行]")
            pending = []
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _segment_head(text: str, pos: int) -> str:
    """pos 所在简单命令的命令名（跳过变量赋值与 sudo/env 等前缀），用来判断 heredoc 是否喂给 shell。"""
    start = max(text.rfind(c, 0, pos) for c in ";|&\n(") + 1
    for w in text[start:pos].split():
        b = w.rsplit("/", 1)[-1]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w) or w.startswith("-") or b in ("sudo", "env", "nohup", "command", "exec", "time"):
            continue
        return b
    return ""


def _scan_redirects(text: str, depth: int = 0, force_shell: bool = False) -> list[str]:
    """按 bash 词法扫描 text，返回所有输出重定向的目标（已去引号）。
    - 引号里的内容不是重定向，但会当 shell 文本再递归扫一层：`bash -c 'echo x > /etc/hosts'` 仍能抓到，
      而 python 代码里的 '>/' 通常处在更内层的引号中，会被跳过
    - heredoc 正文跳过；若 heredoc 喂给 bash/sh 等 shell，正文按 shell 递归扫描
    - `>&2`、`>&-` 等 fd 复制与 `>(...)` 进程替换的符号本身不算目标"""
    targets: list[str] = []
    i, n = 0, len(text)
    pending: list[tuple[str, bool, bool]] = []  # (定界符, <<- 去前导 tab, 是否喂给 shell)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c in "'\"":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if (c == '"' and text[j] == "\\") else 1
            if depth < 3:
                targets += _scan_redirects(text[i + 1:j], depth + 1)
            i = j + 1
            continue
        if c == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "\n":
            i += 1
            for delim, strip_tabs, to_shell in pending:
                body_start = i
                while i < n:
                    j = text.find("\n", i)
                    line = text[i:n if j < 0 else j]
                    nxt = n if j < 0 else j + 1
                    if (line.lstrip("\t") if strip_tabs else line) == delim:
                        if to_shell and depth < 3:
                            targets += _scan_redirects(text[body_start:i], depth + 1)
                        i = nxt
                        break
                    i = nxt
                else:
                    if to_shell and depth < 3:
                        targets += _scan_redirects(text[body_start:], depth + 1)
            pending = []
            continue
        if text.startswith("<<", i) and not text.startswith("<<<", i):
            head = _segment_head(text, i)
            i += 2
            strip_tabs = i < n and text[i] == "-"
            i += 1 if strip_tabs else 0
            while i < n and text[i] in " \t":
                i += 1
            word, i = _read_word(text, i)
            if word:
                pending.append((word, strip_tabs, force_shell or head in _SHELL_HEADS
                                 or _heredoc_forced(text, i, word, strip_tabs)))
            continue
        if c == ">":
            j = i + 1
            if j < n and text[j] in ">|":
                j += 1
            while j < n and text[j] in " \t":
                j += 1
            if j < n and text[j] == "&":
                if j + 1 < n and (text[j + 1].isdigit() or text[j + 1] == "-"):
                    i = j + 2
                    continue
                j += 1
                while j < n and text[j] in " \t":
                    j += 1
            word, end = _read_word(text, j)
            if word:
                targets.append(word)
            i = max(end, j, i + 1)
            continue
        i += 1
    return targets


def _redirect_problem(word: str, roots) -> str | None:
    if word.startswith("~"):
        word = os.path.expanduser(word)
    if not word.startswith("/"):
        return None
    p = os.path.normpath(word)
    if p in _REDIRECT_SAFE or _under(p, _REDIRECT_OK_UNDER) or _SERIAL_DEV.match(p):
        return None
    real = os.path.realpath(p)
    for cand in dict.fromkeys((p, real)):
        if cand in _REDIRECT_SAFE or _under(cand, _REDIRECT_OK_UNDER) or _SERIAL_DEV.match(cand):
            continue
        if _under(cand, _REDIRECT_PROTECTED):
            return p if cand == p else f"{p} → {cand}"
    if roots and not any(pathlib.Path(real) == r or pathlib.Path(real).is_relative_to(r) for r in roots):
        return f"{p}（写白名单外）"
    return None


def _redirect_hits(command: str, roots=None) -> list[str]:
    """输出重定向到系统目录 / 设备 / 写白名单外的命中项（含 base64 载荷里的重定向）。"""
    text = command.replace("\\\n", " ")
    texts = [text]
    for blob in _B64_BLOB.findall(text):
        try:
            texts.append(base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore"))
        except Exception:
            continue
    bad: list[str] = []
    for t in texts:
        try:
            words = _scan_redirects(t)
        except Exception:
            continue
        for w in words:
            why = _redirect_problem(w, roots)
            if why and why not in bad:
                bad.append(why)
    return [f"重定向覆写受保护路径 {', '.join(bad)}"] if bad else []


# ── 防自断连接：模型不能亲手掐断自己的远程通道 ──────────────────────────
# 远程链路 = 上网网卡（默认路由 / 实际出口，如 Wi-Fi 与 Mihomo TUN）→ cloudflared 隧道 → 本服务。
# 任何一环断开都会直接失联且无法在远端恢复（典型：让笔记本 Wi-Fi 去连飞机热点）。
# 与删除护栏无关，strict / compat 都生效；AGENTDOCK_NETGUARD=off 可整体关闭，
# AGENTDOCK_PROTECTED_IFACES=a:b 追加受保护网卡。只读操作（nmcli dev wifi list / rescan、status）不受影响。
NETGUARD = os.environ.get("AGENTDOCK_NETGUARD", "on").strip().lower() not in ("off", "0", "false", "no")
_EXTRA_IFACES = {x.strip() for x in os.environ.get("AGENTDOCK_PROTECTED_IFACES", "").split(":") if x.strip()}
_NET_UNITS = ("networkmanager", "network-manager", "wpa_supplicant", "systemd-networkd", "cloudflared",
              "mihomo", "clash")
_NET_CACHE: dict = {"t": -1e9, "ifaces": frozenset()}
_PREFIX_CMDS = frozenset({"sudo", "doas", "env", "nohup", "timeout", "nice", "ionice", "stdbuf", "command",
                          "exec", "time", "setsid"})
_PREFIX_ARG_OPTS = frozenset({"-u", "-g", "-n", "-c", "-s", "-k", "-C", "-p"})
_PROTECTED_WORDS = re.compile(r"cloudflared|server\.py|agentdock", re.I)


def _protected_ifaces() -> frozenset:
    now = time.monotonic()
    if now - _NET_CACHE["t"] < 30:
        return _NET_CACHE["ifaces"]
    found = set(_EXTRA_IFACES)
    for args in (["ip", "-o", "route", "show", "default"], ["ip", "-o", "route", "get", "1.1.1.1"]):
        try:
            out = subprocess.run(args, capture_output=True, text=True, timeout=3).stdout
        except Exception:
            continue
        found.update(re.findall(r"\bdev\s+(\S+)", out))
    _NET_CACHE.update(t=now, ifaces=frozenset(found))
    return _NET_CACHE["ifaces"]


def _protected_procs() -> dict[int, str]:
    procs = {os.getpid(): "AgentDock MCP 服务"}
    try:
        for d in pathlib.Path("/proc").iterdir():
            if d.name.isdigit():
                try:
                    if (d / "comm").read_text().strip() == "cloudflared":
                        procs[int(d.name)] = "cloudflared 隧道"
                except OSError:
                    pass
    except OSError:
        pass
    return procs


def _strip_prefix(words: list[str]) -> list[str]:
    i = 0
    while i < len(words):
        w = words[i]
        b = w.rsplit("/", 1)[-1]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            i += 1
        elif b in _PREFIX_CMDS:
            i += 1
            while i < len(words) and (words[i].startswith("-") or (
                    b in ("timeout", "nice") and re.fullmatch(r"[\d.]+[smhd]?", words[i]))):
                i += 2 if words[i] in _PREFIX_ARG_OPTS and i + 1 < len(words) else 1
        else:
            break
    return words[i:]


def _opt_value(words: list[str], name: str) -> str | None:
    for k, w in enumerate(words[:-1]):
        if w == name:
            return words[k + 1]
    return None


def _abbrev(word: str, full: str) -> bool:
    return bool(word) and full.startswith(word)


def _abbrev_only(word: str, harmful: tuple, harmless: tuple) -> bool:
    """nmcli 允许子命令前缀缩写：只有当缩写只能指向危险子命令时才算危险（如 `d` → disconnect/delete/down）。"""
    return any(_abbrev(word, f) for f in harmful) and not any(_abbrev(word, f) for f in harmless)


def _active_conns() -> dict[str, str] | None:
    try:
        r = subprocess.run(["nmcli", "-t", "-f", "NAME,UUID,DEVICE", "connection", "show", "--active"],
                           capture_output=True, text=True, timeout=3)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    m: dict[str, str] = {}
    for line in r.stdout.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) >= 3:
            m[parts[0].replace("\\:", ":")] = parts[2]
            m[parts[1]] = parts[2]
    return m


def _nmcli_check(args: list[str], ifaces) -> str | None:
    takes = {"-f", "--fields", "-g", "--get-values", "-w", "--wait", "-c", "--colors", "-e", "--escape", "-m", "--mode"}
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in takes else 1
    raw = args[i:]
    rest = [a.lower() for a in raw]
    if not rest:
        return None
    obj, sub = rest[0], (rest[1] if len(rest) > 1 else "")
    ifname = _opt_value(raw, "ifname")
    safe_if = ifname is not None and ifname not in ifaces
    if _abbrev(obj, "radio") and "off" in rest:
        return "nmcli radio … off（关闭无线射频）"
    if _abbrev(obj, "networking") and _abbrev(sub, "off"):
        return "nmcli networking off（关闭全部网络）"
    if _abbrev(obj, "device"):
        if _abbrev(sub, "wifi"):
            act = rest[2] if len(rest) > 2 else ""
            if (_abbrev(act, "connect") or _abbrev(act, "hotspot")) and not safe_if:
                return "nmcli device wifi connect/hotspot（会把上网网卡切到别的 Wi-Fi）"
            return None
        if _abbrev_only(sub, ("disconnect", "delete", "down", "set", "modify", "reapply"),
                        ("status", "show", "monitor", "connect", "up", "wifi", "lldp")):
            devs = [a for a in raw[2:] if not a.startswith("-")]
            hit = [d for d in devs if d in ifaces]
            if hit or not devs:
                return f"nmcli device {sub} {' '.join(hit) or '(未指定设备)'}（上网网卡）"
        return None
    if _abbrev(obj, "connection"):
        if _abbrev_only(sub, ("up",), ("show", "add", "modify", "down", "delete", "edit", "clone",
                                       "import", "export", "load", "reload", "monitor")):
            return None if safe_if else "nmcli connection up（未用 ifname 指定非上网网卡，可能把上网网卡切到别的网络）"
        if _abbrev_only(sub, ("down", "delete", "modify"), ("show", "add", "up", "edit", "clone", "import",
                                                             "export", "load", "reload", "monitor")):
            active = _active_conns()
            if active is None:
                return f"nmcli connection {sub}（无法确认目标连接是否承载上网网卡）"
            for t in raw[2:]:
                dev = active.get(t)
                if dev and dev in ifaces:
                    return f"nmcli connection {sub} {t}（该连接正承载上网网卡 {dev}）"
        return None
    return None


def _ip_check(args: list[str], ifaces) -> str | None:
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return None
    obj, rest = words[0].lower(), [w.lower() for w in words[1:]]
    hit = [w for w in words if w in ifaces]
    if _abbrev(obj, "link"):
        if hit and any(k in rest for k in ("down", "del", "delete", "netns", "name")):
            return f"ip link … {hit[0]} down/del（上网网卡）"
    elif _abbrev(obj, "address"):
        if hit and any(k in rest for k in ("flush", "del", "delete")):
            return f"ip addr flush/del dev {hit[0]}（上网网卡）"
    elif _abbrev(obj, "route"):
        act = rest[0] if rest else ""
        if act in ("del", "delete", "flush", "replace", "change") and ("default" in rest or act == "flush" or hit):
            return f"ip route {act} default（改动默认路由）"
    return None


def _systemctl_check(args: list[str]) -> str | None:
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return None
    act = words[0].lower()
    if act in ("poweroff", "reboot", "halt", "suspend", "hibernate", "hybrid-sleep", "suspend-then-hibernate",
               "kexec", "isolate", "rescue", "emergency"):
        return f"systemctl {act}（会让本机离线）"
    if act in ("stop", "restart", "kill", "mask", "try-restart", "reload-or-restart", "condrestart",
               "force-reload") or (act == "disable" and "--now" in args):
        units = [w.lower().removesuffix(".service") for w in words[1:]]
        bad = [u for u in units if any(u.startswith(x) for x in _NET_UNITS)]
        if bad:
            return f"systemctl {act} {' '.join(bad)}（网络 / 隧道服务）"
    return None


def _kill_check(args: list[str], procs: dict) -> str | None:
    """kill 目标判定：首个 -xxx 是信号；-1 = 当前用户全部进程；-N = 进程组 N；
    0 = 自己所在进程组（run_command 子进程自成会话，等于只杀自己，放行）。"""
    if args and args[0] in ("-l", "-L", "--list", "--table"):
        return None
    i = 0
    if args and args[0] in ("-s", "-n", "--signal"):
        i = 2
    elif args and args[0].startswith("-") and args[0] != "--":
        i = 1
    for a in args[i:]:
        if a == "--" or not re.fullmatch(r"-?\d+", a):
            continue
        n = int(a)
        if n == -1:
            return "kill -1（向当前用户的全部进程发信号，会连带本服务与隧道）"
        if n > 0 and n in procs:
            return f"kill {n}（{procs[n]}）"
        if n < -1 and hasattr(os, "getpgid"):
            for p, what in procs.items():
                try:
                    if os.getpgid(p) == -n:
                        return f"kill {a}（进程组 {-n} 包含 {what}）"
                except OSError:
                    continue
    return None


def _pkill_check(args: list[str], procs: dict) -> str | None:
    pg_args, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a == "--signal":
            skip = True
            continue
        if re.fullmatch(r"-(\d+|[A-Z]{3,}|SIG\w+)", a) or a in ("-e", "--echo"):
            continue
        pg_args.append(a)
    named = [a for a in pg_args if not a.startswith("-") and _PROTECTED_WORDS.search(a)]
    if named:
        return f"按进程名 {named[0]} 结束（隧道 / 本服务）"
    if not [a for a in pg_args if not a.startswith("-")]:
        return None
    try:
        r = subprocess.run(["pgrep", *pg_args], capture_output=True, text=True, timeout=3)
        pids = {int(x) for x in r.stdout.split() if x.isdigit()}
    except Exception:
        return None
    hit = [p for p in pids if p in procs]
    return f"pkill {' '.join(pg_args)}（会匹配到 {procs[hit[0]]} PID {hit[0]}）" if hit else None


def _killall_check(args: list[str], procs: dict) -> str | None:
    comms: dict[str, str] = {}
    for p, what in procs.items():
        try:
            comms[pathlib.Path(f"/proc/{p}/comm").read_text().strip()] = what
        except OSError:
            pass
    regex = any(a in ("-r", "--regexp") for a in args)
    names, skip, user_mode = [], False, False
    for a in args:
        if skip:
            skip = False
            continue
        if a in ("-u", "--user", "-s", "--signal", "-o", "--older-than", "-y", "--younger-than", "-n", "--ns"):
            user_mode = user_mode or a in ("-u", "--user")
            skip = True
            continue
        if a.startswith("--user="):
            user_mode = True
            continue
        if not a.startswith("-"):
            names.append(a)
    if user_mode and not names:
        return "killall -u <用户>（不带进程名 = 结束该用户全部进程，会连带本服务与隧道）"
    for nm in names:
        if _PROTECTED_WORDS.search(nm):
            return f"按进程名 {nm} 结束（隧道 / 本服务）"
        for c, what in comms.items():
            try:
                same = re.search(nm, c) if regex else nm.rsplit("/", 1)[-1] == c
            except re.error:
                same = False
            if same:
                return f"按进程名 {nm} 结束（会匹配到 {what}）"
    return None


def _net_segment_check(words: list[str], ifaces, procs_fn) -> str | None:
    ws = _strip_prefix(words)
    if not ws:
        return None
    head = ws[0].rsplit("/", 1)[-1].lower()
    args = ws[1:]
    low = [a.lower() for a in args]
    if head == "nmcli":
        return _nmcli_check(args, ifaces)
    if head == "ip":
        return _ip_check(args, ifaces)
    if head == "ifconfig":
        hit = [a for a in args if a in ifaces]
        return f"ifconfig {hit[0]} down（上网网卡）" if hit and "down" in low else None
    if head == "ifdown":
        hit = [a for a in args if a in ifaces]
        return f"ifdown {hit[0] if hit else '-a'}（上网网卡）" if hit or "-a" in low or "--all" in low else None
    if head == "rfkill":
        return "rfkill block（关闭无线射频）" if "block" in low else None
    if head == "iw":
        hit = [a for a in args if a in ifaces]
        return f"iw {hit[0]} disconnect/del（上网网卡）" if hit and ("disconnect" in low or "del" in low) else None
    if head == "wpa_cli":
        bad = [a for a in low if a in ("disconnect", "terminate", "select_network", "remove_network", "disable_network")]
        return f"wpa_cli {bad[0]}（Wi-Fi 会断开）" if bad else None
    if head == "systemctl":
        return _systemctl_check(args)
    if head == "service":
        w = [a for a in args if not a.startswith("-")]
        if (len(w) >= 2 and w[1].lower() in ("stop", "restart", "force-reload", "try-restart")
                and any(w[0].lower().removesuffix(".service").startswith(x) for x in _NET_UNITS)):
            return f"service {w[0]} {w[1]}（网络 / 隧道服务）"
        return None
    if head in ("reboot", "poweroff", "halt", "shutdown", "pm-suspend", "pm-hibernate"):
        return f"{head}（会让本机离线）"
    if head == "loginctl":
        a0 = next((a for a in low if not a.startswith("-")), "")
        if a0 in ("suspend", "hibernate", "hybrid-sleep", "poweroff", "reboot", "halt",
                  "terminate-session", "kill-session", "terminate-user", "kill-user"):
            return f"loginctl {a0}（会让本机离线或结束会话）"
        return None
    if head == "kill":
        return _kill_check(args, procs_fn())
    if head == "pkill":
        return _pkill_check(args, procs_fn())
    if head == "killall":
        return _killall_check(args, procs_fn())
    if any(w.endswith("start-all.sh") for w in ws) and "stop" in low:
        return "start-all.sh stop（会停掉本服务与隧道）"
    return None


# 文本级兜底：嵌在 bash -c "…"、heredoc、base64 里的网络命令也逐段按同一套规则判定。
# 在「去掉全部引号」的文本上匹配：'有线连接 1' ifname usb0 这类带引号的参数不会被截断。
_NET_TEXT_HEADS = re.compile(
    r"(?<![\w./-])(?:nmcli|ifconfig|ifdown|rfkill|wpa_cli|systemctl|service|pkill|killall|loginctl|ip|iw|kill)"
    r"\s+[^\n;|&`)]*")
_KILL_SUBST = re.compile(r"\bkill\b[^\n;|]*?(?:\$\(|`)\s*(pgrep|pidof)\b([^)`\n]*)")
_KILL_XARGS = re.compile(r"\b(pgrep|pidof)\b([^\n|;]*)\|\s*(?:sudo\s+)?xargs\b[^\n|;]*\bkill\b")


def _netguard_hits(command: str, ifaces=None, procs=None) -> list[str]:
    """会切断远程通道的命中项。ifaces / procs 供测试注入，缺省实时探测。"""
    if not NETGUARD:
        return []
    ifs = _protected_ifaces() if ifaces is None else frozenset(ifaces)
    cache: dict = {}

    def procs_fn() -> dict:
        if procs is not None:
            return procs
        if "p" not in cache:
            cache["p"] = _protected_procs()
        return cache["p"]

    hits: list[str] = []

    def add(x):
        if x and x not in hits:
            hits.append(x)

    try:
        for seg in _shell_segments(command):
            add(_net_segment_check(seg, ifs, procs_fn))
    except ValueError:
        pass
    text = _normalize(command)
    bare = re.sub(r"[\"'\\]", "", text)
    for m in _NET_TEXT_HEADS.finditer(bare):
        add(_net_segment_check(m.group(0).split(), ifs, procs_fn))
    for rx in (_KILL_SUBST, _KILL_XARGS):
        for m in rx.finditer(text):
            try:
                args = shlex.split(m.group(2))
            except ValueError:
                args = m.group(2).split()
            add(_killall_check(args, procs_fn()) if m.group(1) == "pidof" else _pkill_check(args, procs_fn()))
    return hits


def _netguard_message(hits: list[str]) -> str:
    ifs = ", ".join(sorted(_protected_ifaces())) or "（未检测到默认路由）"
    return (
        f"该命令会切断本机的远程连接通道，已拦截（检测到: {'; '.join(hits)}）。"
        f"受保护：上网网卡 {ifs}、cloudflared 隧道、本 MCP 服务进程。"
        f"扫描热点用 `nmcli dev wifi list --rescan yes`；操作其他网卡请显式写 `ifname <非上网网卡>`；"
        f"确需断网 / 重启网络，请让用户在本机终端执行。"
    )


def _clip(value: object, n: int = 200) -> object:
    return value[:n] + "…" if isinstance(value, str) and len(value) > n else value


class RemoteCommandTimeout(Exception):
    """固定 X5 SSH 目标上的远程命令执行超时。"""



_TOOL_TELEMETRY_LOCK = threading.Lock()
_ACTIVE_TOOLS: dict[str, dict] = {}
_RECENT_TOOLS: collections.deque = collections.deque(maxlen=60)


def _safe_args_preview(args: dict) -> dict:
    """命令、路径、输入、搜索词等自由文本不进审计或遥测。"""
    allowed = {"count", "limit", "timeout", "dry_run", "depth", "parallel", "max_results", "max_chars",
               "offset", "context", "files_only", "detach_after", "download_link", "replace_all", "lines"}
    return {k: v for k, v in args.items() if k in allowed and type(v) in (int, float, bool)}


def _summarize_tool_args(tool: str, args: dict) -> str:
    safe = _safe_args_preview(args)
    if safe.get("dry_run"):
        return "预演"
    if safe.get("count"):
        return f"{safe['count']} 条命令"
    return tool


def _redact_log(text: str) -> str:
    text = re.sub(r"adg_[a-zA-Z0-9_-]{43}", "[REDACTED]", text)
    if SECRET:
        text = text.replace(SECRET, "[REDACTED]")
    text = re.sub(r"/[^/\s]+/(mcp|healthz)\b", r"/[REDACTED]/\1", text)
    text = re.sub(r"/(dl|img)/[A-Za-z0-9_-]+", r"/\1/[REDACTED]", text)
    return re.sub(r'''(?i)((?:--token|TUNNEL_TOKEN|AGENTDOCK_SECRET|PASSWORD)(?:=|\s+)["']?)[^\s"']+''',
                  r"\1[REDACTED]", text)


def _finish_tool_telemetry(
    call_id: str,
    tool: str,
    client: str,
    summary: str,
    ok: bool,
    ms: int,
    safe_args: dict,
    code: str | None = None,
    rule: str | None = None,
) -> None:
    rec = {
        "id": call_id,
        "ts": time.time(),
        "tool": tool,
        "ok": ok,
        "duration_ms": ms,
        "client": client,
        "summary": summary,
        "args": safe_args,
        "code": code or "",
        "rule": rule or "",
    }
    with _TOOL_TELEMETRY_LOCK:
        _ACTIVE_TOOLS.pop(call_id, None)
        _RECENT_TOOLS.appendleft(rec)


# ── 结构化日志 ────────────────────────────────────────────────────────
def _log(session: str, tool: str, ok: bool, ms: int, args: dict, result: str, **extra) -> None:
    rec = {
        "ts": dt.datetime.now().isoformat(timespec="milliseconds"),
        "session": hashlib.sha256(session.encode()).hexdigest()[:12],
        "tool": tool,
        "ok": ok,
        "duration_ms": ms,
        "args": _safe_args_preview(args),
        "result_bytes": len(result),
    }
    # code=错误码（DENIED/TIMEOUT/BUSY…）、exit=命令退出码、rule=护栏命中规则、client=调用方 User-Agent
    for k, v in extra.items():
        if k not in ("client_session", "request_id") and v not in (None, ""):
            rec[k] = _redact_log(v)[:300] if isinstance(v, str) else v
    line = json.dumps(rec, ensure_ascii=False)
    try:
        with open(
            LOG_DIR / f"agentdock-{dt.date.today().isoformat()}.jsonl",
            "a",
            encoding="utf-8",
        ) as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line, flush=True)


# ── 统一错误处理 + 日志包装 ───────────────────────────────────────────
# 纯读、不启动子进程的工具无需限流：它们不构成「命令风暴」风险，
# 却会被连接器的正常探测流量误伤成 RATE_LIMITED，干扰故障判断。
_UNTHROTTLED = frozenset({"list_dir", "read_file", "search_files", "grep_files", "get_system_info", "view_image"})
def _tail_exit(text: str) -> int | None:
    """取文本末尾 400 字符里**最后一个** exit 标记：批量模式前面每条都有自己的 exit 行，
    结论看最后一条；单条命令不受影响。"""
    hits = _EXIT_RE.findall(text[-400:])
    return int(hits[-1]) if hits else None


# 兼容两种尾部格式：
#   run_command 单条 / 批量：`[exit 0 · 1.2s · 完整输出 …]`
#   ssh_x5 / 旧格式：        `[exit code: 0]`
_EXIT_RE = re.compile(r"\[(?:X5 )?exit(?: code:)? (-?\d+)(?:\]| ·)")
_CODE_RE = re.compile(r"^ERROR \[([A-Za-z_]+)\]")


def _client_tag() -> str:
    """调用方标识（HTTP User-Agent），用于在日志里区分 ChatGPT / Quick / 本地测试脚本。"""
    try:
        from fastmcp.server.dependencies import get_http_headers
        return _clip(_redact_log(get_http_headers().get("user-agent", "")), 80)
    except Exception:
        return ""


def _caller_ids(fallback: str) -> tuple[str, str]:
    """返回 (限流键, 请求 id)。

    stateless_http 下每个请求的 ctx.session_id 都是新的 UUID，拿它当桶键等于不限流；
    因此优先用 HTTP 层的 mcp-session-id（有状态模式），否则退化为「来源 IP + UA」指纹。
    模型自填的 session 参数只作为日志标签，绝不参与限流。
    """
    ctx_sid, rid, header_sid, fp = "", "", "", ""
    try:
        from fastmcp.server.dependencies import get_context
        ctx = get_context()
        ctx_sid = str(getattr(ctx, "session_id", "") or "")
        rid = str(getattr(ctx, "request_id", "") or "")
    except Exception:
        pass
    try:
        from fastmcp.server.dependencies import get_http_headers
        h = {k.lower(): v for k, v in get_http_headers().items()}
        header_sid = h.get("mcp-session-id", "") or h.get("x-session-id", "") or ""
        rid = rid or h.get("x-request-id", "") or ""
    except Exception:
        pass
    try:
        from fastmcp.server.dependencies import get_http_request
        req = get_http_request()
        ip = req.client.host if getattr(req, "client", None) else ""
        ua = req.headers.get("user-agent", "")[:80]
        if ip or ua:
            fp = "fp:" + hashlib.sha1(f"{ip}|{ua}".encode("utf-8")).hexdigest()[:12]
    except Exception:
        pass
    key = header_sid or fp or ctx_sid or f"anon:{fallback}"
    return key, rid


def _audit_failure(tool: str, args: dict, msg: str, code: str, rule: str) -> None:
    """仅记录分类和规则，不持久化含输入片段的错误原因。"""
    try:
        AUDIT_DIR.mkdir(parents=True, exist_ok=True)
        rec = {
            "ts": dt.datetime.now().isoformat(timespec="milliseconds"),
            "tool": tool,
            "code": code,
            "rule": rule,
            "args": _safe_args_preview(args),
        }
        with open(AUDIT_DIR / f"audit-{dt.date.today().isoformat()}.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


# ── 幂等缓存：断线重连/客户端重试时，同一个写操作不会被执行两次 ──────────
_IDEMP_TOOLS = frozenset({"write_file", "edit_file", "apply_patch", "recycle_delete",
                          "git_restore", "run_background"})
_IDEMP_TTL = float(os.environ.get("AGENTDOCK_IDEMPOTENT_TTL", "120"))
# httpx 这类按连接从 1 递增的短 id：无状态模式下只能用「来源 IP + UA」区分连接，同一台机器上先后两次运行的
# 测试脚本会撞上同一个 key。真正的断线重发都在几秒内，短 id 只在这个窗口里算重放。
_IDEMP_SHORT_TTL = float(os.environ.get("AGENTDOCK_IDEMPOTENT_SHORT_TTL", "15"))
_IDEMP_CACHE: dict[str, tuple] = {}
_IDEMP_LOCK = threading.Lock()


def _idem_key(tool: str, session_key: str, request_id: str, idem: str) -> str:
    """幂等键 = 工具 + JSON-RPC 请求 id + 参数摘要。
    只有「同一个请求被重发」才算重复：客户端重试会复用请求 id，模型重新发起的调用一定是新 id。
    Quick 这类客户端的 id 是全局唯一串（经 Cloudflare 重试时来源 IP 可能变），不拼连接键；
    httpx 这类按连接从 1 递增的短 id 才拼上连接键，防止跨会话撞车。"""
    scope = "" if len(request_id) >= 8 else session_key
    return f"{tool}|{scope}|{request_id}|{hashlib.sha1(idem.encode('utf-8')).hexdigest()}"


def _fingerprint(paths) -> tuple:
    """目标文件的 (路径, mtime_ns, size)：两次请求之间文件被别人改过，就不能拿缓存冒充已执行。"""
    fp = []
    for raw in paths or ():
        try:
            p = _check_path(str(raw))
            st = p.stat()
            fp.append((str(p), st.st_mtime_ns, st.st_size))
        except (OSError, ValueError):
            fp.append((str(raw), None, None))
    return tuple(fp)


def _edit_targets(path: str, edits: str) -> list[str]:
    out = [path] if path else []
    try:
        items = json.loads(edits) if edits else []
        out += [str(it["path"]) for it in items if isinstance(it, dict) and it.get("path")]
    except (json.JSONDecodeError, TypeError):
        pass
    return out


def _idem_get(key: str):
    """命中返回 (结果文本, 执行后的文件指纹)，否则 None。"""
    with _IDEMP_LOCK:
        hit = _IDEMP_CACHE.get(key)
        if not hit:
            return None
        if time.monotonic() - hit[0] > (hit[3] if len(hit) > 3 else _IDEMP_TTL):
            _IDEMP_CACHE.pop(key, None)
            return None
        return hit[1], hit[2]


def _idem_forget_pid(pid: int) -> int:
    """process(kill) 之后作废启动该 PID 的 run_background 缓存：再发同样的启动请求必须真的启动。"""
    tag = f"PID {pid}（"
    with _IDEMP_LOCK:
        keys = [k for k, v in _IDEMP_CACHE.items() if k.startswith("run_background|") and tag in v[1]]
        for k in keys:
            _IDEMP_CACHE.pop(k, None)
    return len(keys)


def _idem_put(key: str, text: str, fp: tuple = (), ttl: float | None = None) -> None:
    with _IDEMP_LOCK:
        if len(_IDEMP_CACHE) > 500:
            for k in sorted(_IDEMP_CACHE, key=lambda x: _IDEMP_CACHE[x][0])[:200]:
                _IDEMP_CACHE.pop(k, None)
        _IDEMP_CACHE[key] = (time.monotonic(), text, fp, _IDEMP_TTL if ttl is None else ttl)


_PATH_IN_MSG = re.compile(r"(/[^\s，。、；:：）)\n\"']+)")


def _path_suggestion(message: str) -> str:
    """文件不存在时，按同目录下最相近的文件名给出建议，省掉一次瞎猜往返。"""
    for cand in _PATH_IN_MSG.findall(message)[:3]:
        p = pathlib.Path(cand)
        parent = p if p.is_dir() else p.parent
        try:
            names = [e.name for e in os.scandir(parent)][:2000]
        except OSError:
            continue
        # 目标本身就存在（例如 cwd 指向了一个文件）时，不要把它自己当成「最相近的路径」
        hits = [h for h in difflib.get_close_matches(p.name, names, n=4, cutoff=0.6) if parent / h != p][:3]
        if hits:
            return "\n最相近的路径: " + ", ".join(str(parent / h) for h in hits)
    return ""


def _run(tool: str, session: str, args: dict, fn, idem: str = "", idem_paths=None):
    session_key, request_id = _caller_ids(session)
    if idem and request_id and tool in _IDEMP_TOOLS:
        key = _idem_key(tool, session_key, request_id, idem)
        with _IDEMP_LOCK:
            if key in _IN_FLIGHT:
                return "ERROR [IN_PROGRESS] 同一请求正在执行，请稍后查询结果"
            _IN_FLIGHT.add(key)
        try:
            return _execute_tool(tool, session, args, fn, key, idem_paths, session_key, request_id)
        finally:
            with _IDEMP_LOCK:
                _IN_FLIGHT.discard(key)
    return _execute_tool(tool, session, args, fn, "", idem_paths, session_key, request_id)


_IN_FLIGHT: set[str] = set()


def _execute_tool(tool, session, args, fn, idem_key, idem_paths, session_key, request_id):
    client = _redact_log(_client_tag())
    call_id = f"{int(time.time() * 1000)}-{secrets.token_hex(3)}"
    summary = _summarize_tool_args(tool, args)
    safe_args = _safe_args_preview(args)
    if idem_key:
        hit = _idem_get(idem_key)
        if hit and hit[1] == _fingerprint(idem_paths):
            cached = hit[0]
            _log(session, tool, True, 0, args, cached, code="IDEMPOTENT_HIT",
                 client=client, client_session=session_key, request_id=request_id, id=call_id)
            _finish_tool_telemetry(call_id, tool, client, summary, True, 0, safe_args, code="IDEMPOTENT_HIT")
            ttl = _IDEMP_TTL if len(request_id) >= 8 else _IDEMP_SHORT_TTL
            return (f"[幂等命中：同一请求（id {request_id}）在 {int(ttl)} 秒内被重发，"
                    f"目标未变，未重复执行]\n" + cached)
    # 网关层 1: 令牌桶限流判定（只读工具豁免）；桶按真实连接隔离，模型改 session 参数绕不过去
    if tool in _UNTHROTTLED:
        passed, wait_sec = True, 0.0
    else:
        passed, wait_sec = _LIMITER.check(session_key)
    if not passed:
        msg = (
            f"ERROR [RATE_LIMITED] 调用过于频繁（允许最大突发 {RATE_BURST} 次，"
            f"补充速率 {RATE_PER_SEC}/s）。请等待 {wait_sec} 秒后再试。"
        )
        _log(session, tool, False, 0, args, msg, code="RATE_LIMITED", client=client,
             client_session=session_key, request_id=request_id, id=call_id)
        _finish_tool_telemetry(call_id, tool, client, summary, False, 0, safe_args, code="RATE_LIMITED")
        return msg

    _GUARD_TLS.rule = None
    t0 = time.perf_counter()
    with _TOOL_TELEMETRY_LOCK:
        _ACTIVE_TOOLS[call_id] = {
            "id": call_id,
            "tool": tool,
            "client": client,
            "summary": summary,
            "started_ts": time.time(),
            "started_mono": t0,
        }
    try:
        if tool in ("write_file", "edit_file") or (tool == "apply_patch" and not args.get("dry_run")) or (
                tool == "recycle_delete" and (args.get("action") or "delete").strip().lower() in ("delete", "restore", "rollback")):
            with receipts.mutation_lock(BACKUP_ROOT):
                out = fn()
        else:
            out = fn()
        ms = int((time.perf_counter() - t0) * 1000)
        # ToolResult（如 view_image 的图片内容）原样透传，日志只记文本摘要
        if isinstance(out, ToolResult):
            _log(session, tool, True, ms, args, "<ToolResult>", client=client,
                 client_session=session_key, request_id=request_id, id=call_id)
            _finish_tool_telemetry(call_id, tool, client, summary, True, ms, safe_args)
            return out
        raw = str(out)
        exit_code = _tail_exit(raw) if tool in ("run_command", "ssh_x5", "run_background") else None
        if tool == "run_command" and (batch := re.search(r"\[批量汇总 .*?退出码 ([0-9,-]+) · [^\n]+\]$", raw)):
            codes = [int(x) for x in batch[1].split(",")]
            exit_code = next((n for n in codes if n), 0)
        code = "NONZERO_EXIT" if exit_code else ""
        if tool == "list_dir" and raw.startswith("ERROR [NOT_FOUND]"):
            code = "NOT_FOUND"
        elif tool == "recycle_delete" and re.search(r"^FAIL ", raw, re.M):
            code = "PARTIAL" if re.search(r"^OK ", raw, re.M) else "FAILED"
        text = _clip_escaped(raw, MAX_CHARS_DEFAULT, line_numbered=tool in ("read_file", "grep_files"))
        if tool == "run_command" and not text.startswith(DRYRUN_TAG):
            hint = _next_step_hint(text, str(args.get("command") or ""))
            if hint:
                text = text + "\n" + hint
        _log(session, tool, not code, ms, args, text, exit=exit_code, code=code, id=call_id, client=client)
        _finish_tool_telemetry(call_id, tool, client, summary, not code, ms, safe_args, code=code)
        if idem_key and not code:
            _idem_put(idem_key, text, _fingerprint(idem_paths),
                      _IDEMP_TTL if len(request_id) >= 8 else _IDEMP_SHORT_TTL)
        return text
    except PermissionError as e:
        msg = f"ERROR [DENIED] {e}"
    except subprocess.TimeoutExpired:
        msg = "ERROR [TIMEOUT] 命令执行超时，看门狗已自动清理整个进程组"
    except RemoteCommandTimeout as e:
        msg = f"ERROR [REMOTE_TIMEOUT] {e}"
    except TimeoutError as e:
        msg = f"ERROR [BUSY] {e}"
    except FileNotFoundError as e:
        msg = f"ERROR [NOT_FOUND] {e}" + _path_suggestion(str(e))
    except Exception as e:
        msg = f"ERROR [{type(e).__name__}] {e}"
    ms = int((time.perf_counter() - t0) * 1000)
    m = _CODE_RE.match(msg)
    code = m.group(1) if m else None
    detail = getattr(_GUARD_TLS, "rule", None)
    rule = None
    if detail:
        rule = {"B0": "B0", "SENSITIVE": "SENSITIVE", "rm 预检": "rm", "netguard": "netguard"}.get(
            detail.partition(":")[0], "guard")
    _log(session, tool, False, ms, args, msg, code=code, rule=rule, client=client, id=call_id)
    _finish_tool_telemetry(call_id, tool, client, summary, False, ms, safe_args, code=code, rule=rule)
    _GUARD_TLS.rule = None
    if code in ("DENIED",):
        _audit_failure(tool, args, msg, code, rule)
    return msg


def _check_path(path: str, write: bool = False) -> pathlib.Path:
    """把相对路径挂到工作区下；写操作做根目录白名单校验，读操作受读侧敏感路径保护。

    用 pathlib 的 is_relative_to 而非字符串 startswith：
    白名单 /home/u/ws 时，/home/u/ws_evil 也会满足字符串前缀，但不属于该目录。
    resolve() 会先展开 .. 和符号链接，再做层级判断，避免软链逃逸。
    """
    supplied = pathlib.Path(path)
    if not supplied.is_absolute():
        supplied = DEFAULT_WORKSPACE / supplied
    p = supplied.resolve()
    if write and ALLOWED_ROOTS and not any(p == r or p.is_relative_to(r) for r in ALLOWED_ROOTS):
        raise PermissionError(
            f"写路径不在允许的根目录内: {p}（允许: {', '.join(str(r) for r in ALLOWED_ROOTS)}）"
        )
    if not write and SENSITIVE_READ_GUARD:
        reason = _SENS.match_sensitive_path(p, SENSITIVE_READ_ALLOW)
        if reason:
            _GUARD_TLS.rule = "SENSITIVE"
            raise PermissionError(
                f"读侧敏感路径保护已拦截: {p}（命中: {reason}；可在设置中关闭敏感读取保护或加入白名单例外）"
            )
    return p


def _clip_output(out: str, head: int = 3000, tail: int = 5000) -> str:
    """保留输出的头部和尾部（前 60% + 后 40%）：报错多在开头，退出码与结论在结尾，两头都不能丢。"""
    if len(out) <= head + tail:
        return out
    cut = len(out) - head - tail
    lines = out.count("\n") + 1
    cut_lines = out[:head].count("\n") + out[-tail:].count("\n")
    omitted = max(0, lines - cut_lines - 1)
    return (
        out[:head]
        + f"\n…[省略 {omitted} 行 / {cut} 字符，共 {lines} 行；续读见落盘路径]…\n"
        + out[-tail:]
    )


# ── 护栏判定（P2：strict / compat 双模式）──────────────────────────────
# 设计：strict 下行为与旧版完全一致；compat 只对「能静态看清目标」的 rm 放行，
# 任何看不清的写法（变量、命令替换、heredoc、rm 作参数被别的程序调用）一律按 strict 拦截。
_RM_HEADS = {"rm", "/bin/rm", "/usr/bin/rm"}
_OP_CHARS = set("();<>|&")
_RM_WORD = re.compile(rf"{_B}rm{_E}", re.I)
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _shell_segments(command: str) -> list[list[str]]:
    """用 shlex 按 bash 规则切词，并按控制操作符（; && || | & 换行 括号）切成简单命令段。"""
    lex = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    segs: list[list[str]] = [[]]
    for tok in lex:
        if tok and set(tok) <= _OP_CHARS and not set(tok) & set("<>"):
            segs.append([])
        else:
            segs[-1].append(tok)
    return [s for s in segs if s]


def _protected_paths(roots: list[pathlib.Path]) -> list[pathlib.Path]:
    return [pathlib.Path("/"), pathlib.Path.home().resolve(), DEFAULT_WORKSPACE, *roots]


def _rm_target_check(arg: str, cwd: pathlib.Path, roots: list[pathlib.Path]) -> str | None:
    """校验单个 rm 目标；通过返回 None，否则返回拒绝原因（逻辑在 trash_core，与执行时接管共用）。"""
    return _TC.rm_target_check(arg, cwd, roots, DEFAULT_WORKSPACE)


def _compat_check(command: str, cwd: pathlib.Path, roots: list[pathlib.Path]):
    """compat 模式下的静态校验。返回 (拒绝原因或 None, 放行的 rm 目标, git reset --hard 的 ref 或 None)。"""
    if re.search(r"[`$]|<<|<\(|>\(", command):
        return "含变量 / 命令替换 / heredoc，无法静态校验删除目标", [], None
    try:
        segs = _shell_segments(command)
    except ValueError as e:
        return f"命令无法解析（{e}）", [], None
    released: list[str] = []
    git_ref = None
    for seg in segs:
        words = list(seg)
        while words and _ENV_ASSIGN.match(words[0]):
            words.pop(0)
        if not words:
            continue
        head = words[0]
        if head in ("cd", "pushd", "popd"):
            # cd / && rm -rf home：目标相对的是 cd 之后的目录，静态校验会算错，直接拒绝
            return "命令内切换目录会让删除目标无法静态校验，请改用 cwd 参数指定工作目录", [], None
        if head in _RM_HEADS:
            if any(set(w) & set("<>") for w in words):
                return "rm 命令里不允许重定向", [], None
            end_opts = False
            targets = []
            for w in words[1:]:
                if not end_opts and w == "--":
                    end_opts = True
                elif not end_opts and w.startswith("-") and w != "-":
                    if w == "--no-preserve-root":
                        return "禁止 --no-preserve-root", [], None
                else:
                    targets.append(w)
            for t in targets:
                why = _rm_target_check(t, cwd, roots)
                if why:
                    return why, [], None
            released += targets
            continue
        if head == "git" and len(words) >= 3 and words[1] == "reset" and "--hard" in words[2:]:
            rest = [w for w in words[2:] if w != "--hard"]
            if len(segs) != 1:
                return "git reset --hard 必须单独执行（不能与其他命令串联），以便先自动备份", [], None
            if len(rest) > 1 or (rest and rest[0].startswith("-")):
                return "compat 下只放行 `git reset --hard [ref]` 这一种写法", [], None
            git_ref = rest[0] if rest else "HEAD"
            continue
        # 非命令头位置出现 rm（xargs rm / sudo rm / bash -c "rm ..."）：无法静态判断，拒绝
        if any(_RM_WORD.search(w) for w in words):
            return f"rm 出现在无法静态解析的位置（{_clip(' '.join(words), 80)}）", [], None
    return None, released, git_ref


# ── 执行时接管下的静态检查（RUNTIME_TRASH）──────────────────────────────────
# 普通 rm / rmdir / unlink 在执行时由 bash 同名函数接管（scripts/trash_shim.bash，经 BASH_ENV 载入），
# 写在哪、带不带变量都按真实路径进回收站。静态层只做三件事：
#   1) 找出函数接管不到的写法：/bin/rm、command/exec/xargs/find -exec/sudo/env/nohup… 里的 rm，
#      sh -c / python -c 等非 bash 子进程里的 rm，喂给它们的 heredoc / stdin / 管道；
#   2) 写死的绝对路径 / ~ / . / .. 目标先预检，`rm -rf /` 这类在执行前整条拒绝；
#   3) 纯数据命令（echo / printf / grep / git commit -m …）的参数不参与任何危险词检查。
_RM_NAMES = frozenset({"rm", "rmdir", "unlink"})
_RM_ANY = re.compile(rf"{_B}(rm|rmdir|unlink){_E}", re.I)
# 变量引用本身不算 rm 字样（$RM / ${rm_dir}）；${X:-/bin/rm} 去掉 ${X 之后剩下的 /bin/rm 照样能查到
_VAR_REF = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?")


def _rm_word(v: str):
    return _RM_ANY.search(_normalize(_VAR_REF.sub("", v)))


# 参数只是数据、绝不会被当命令执行的命令（含 $(…) / 反引号的参数除外，那部分照常检查）
_DATA_HEADS = frozenset({
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "cat", "head", "tail", "wc", "sort",
    "uniq", "cut", "tr", "jq", "yq", "tee", "test", "[", "[[", ":", "true", "false", "mkdir", "touch",
    "ls", "stat", "file", "basename", "dirname", "realpath", "readlink", "printenv", "logger",
    "notify-send", "column", "fold", "fmt", "nl", "diff", "cmp", "md5sum", "sha1sum", "sha256sum",
    "which", "whereis", "type", "man", "help", "apropos", "chmod", "chown", "chgrp", "ln", "cp", "mv", "du",
})
# git 里只读或只写说明文字的子命令（commit -m / tag -m / log --grep …）；带 -c 配置项的不算
_GIT_DATA_SUBS = frozenset({"commit", "tag", "log", "show", "diff", "grep", "status", "notes", "shortlog",
                            "blame", "add", "stash"})
_DECL_HEADS = frozenset({"export", "local", "declare", "readonly", "typeset"})
_HEAD_KEYWORDS = frozenset({"!", "time", "then", "do", "else", "elif", "if", "while", "until", "coproc"})
_LEX_STOP = frozenset(" \t\n;&|()<>")


def _skip_subst(t: str, i: int) -> int:
    """t[i:i+2] == '$(' ：返回配对 ')' 之后的位置（跳过引号）。"""
    depth, n = 0, len(t)
    i += 1
    while i < n:
        c = t[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = t.find("'", i + 1)
            i = n if j < 0 else j + 1
            continue
        if c == '"':
            i = _skip_dq(t, i, None)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _skip_dq(t: str, i: int, subs: list | None) -> int:
    """t[i] == '\"'：返回配对引号之后的位置；双引号里的 $(…) / 反引号正文收进 subs。"""
    n = len(t)
    i += 1
    while i < n:
        c = t[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i + 1
        if t.startswith("$(", i):
            j = _skip_subst(t, i)
            if subs is not None:
                subs.append(t[i + 2:j - 1])
            i = j
            continue
        if c == "`":
            j = t.find("`", i + 1)
            j = n if j < 0 else j
            if subs is not None:
                subs.append(t[i + 1:j])
            i = j + 1
            continue
        i += 1
    return n


def _lex_segments(t: str) -> list[dict]:
    """按 bash 词法把文本切成简单命令段（尊重引号 / $(…) / 反引号；重定向目标不算参数）。
    每段：{pipe: 管道序号, words: [(起, 止, 去引号值, 含命令替换)], subs: [替换正文], wr: 有写文件的重定向}"""
    segs: list[dict] = []
    st = {"pipe": 0, "redir": ""}
    cur = {"pipe": 0, "words": [], "subs": [], "wr": False}

    def close(new_pipe: bool):
        nonlocal cur
        if cur["words"] or cur["subs"]:
            segs.append(cur)
        if new_pipe:
            st["pipe"] += 1
        cur = {"pipe": st["pipe"], "words": [], "subs": [], "wr": False}
        st["redir"] = ""

    i, n = 0, len(t)
    while i < n:
        c = t[i]
        if c in " \t":
            i += 1
            continue
        if c == "#" and (i == 0 or t[i - 1] in " \t\n;&|()"):
            j = t.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "|":
            if t.startswith("||", i):
                close(True)
                i += 2
            else:
                close(False)
                i += 2 if t.startswith("|&", i) else 1
            continue
        if c in "<>" or t.startswith("&>", i):
            j = i + 1
            while j < n and t[j] in "<>&|-":
                j += 1
            op = t[i:j]
            # <<< 的内容是喂给命令的 stdin，按参数处理（sh <<< "rm …" 要能查到）
            st["redir"] = "" if op == "<<<" else op
            i = j
            continue
        if c in ";&\n()":
            close(True)
            i += 1
            continue
        start, val, subs = i, [], []
        while i < n and t[i] not in _LEX_STOP:
            ch = t[i]
            if ch == "\\":
                val.append(t[i + 1:i + 2])
                i += 2
            elif ch == "'":
                j = t.find("'", i + 1)
                j = n if j < 0 else j
                val.append(t[i + 1:j])
                i = j + 1
            elif ch == '"':
                j = _skip_dq(t, i, subs)
                val.append(t[i + 1:j - 1])
                i = j
            elif t.startswith("$(", i):
                j = _skip_subst(t, i)
                subs.append(t[i + 2:j - 1])
                val.append(t[i:j])
                i = j
            elif ch == "`":
                j = t.find("`", i + 1)
                j = n if j < 0 else j
                subs.append(t[i + 1:j])
                val.append(t[i:j + 1])
                i = j + 1
            else:
                val.append(ch)
                i += 1
        word = "".join(val)
        cur["subs"] += subs
        if st["redir"]:
            if ">" in st["redir"] and not (word.isdigit() or word == "-" or word in _REDIRECT_SAFE):
                cur["wr"] = True
            st["redir"] = ""
            continue
        if word.isdigit() and i < n and t[i] in "<>":
            continue                      # 2>… 里的 fd 号
        if t[start:i] in ("{", "}"):
            close(True)
            continue
        cur["words"].append((start, i, word, bool(subs)))
    close(True)
    return segs


def _seg_head(words: list) -> int | None:
    """简单命令的命令名下标（跳过变量赋值与 if/then/time/! 等关键字）。"""
    k = 0
    while k < len(words):
        v = words[k][2]
        if _ENV_ASSIGN.match(v) or v in _HEAD_KEYWORDS or (k and words[k - 1][2] == "time" and v == "-p"):
            k += 1
            continue
        return k
    return None


def _git_is_data(vals: list[str]) -> bool:
    i = 0
    while i < len(vals):
        v = vals[i]
        if v in ("-C", "--git-dir", "--work-tree", "--namespace"):
            i += 2
            continue
        if v.startswith("-c") or v.startswith("--config-env"):
            return False                  # 配置项可能是 alias / editor 等会被执行的命令
        if v.startswith("-"):
            i += 1
            continue
        return v in _GIT_DATA_SUBS
    return False


def _bash_code_args(vals: list[str]) -> tuple[str | None, bool]:
    """bash 的参数 → (-c 后的代码 或 None, 子 bash 是否会读 BASH_ENV、拿到 rm 接管函数)。"""
    ok, i = True, 0
    while i < len(vals):
        v = vals[i]
        if v in ("--posix", "--restricted") or (v == "-o" and i + 1 < len(vals) and vals[i + 1] == "posix"):
            ok = False
        elif v.startswith("-") and not v.startswith("--"):
            if set(v[1:]) & set("pri"):
                ok = False
            if "c" in v[1:]:
                return (vals[i + 1] if i + 1 < len(vals) else ""), ok
        elif not v.startswith("-"):
            break                         # 脚本文件：子 bash 读 BASH_ENV，里面的 rm 由函数接管
        i += 1
    return None, ok


# ── PATH 垫片（PATH_SHIM）：scripts/shim_bin/{rm,rmdir,unlink} 放在 PATH 最前，接住函数够不到的 rm ──────────
# xargs / find -exec / command / exec / env / nohup / timeout / sh -c / dash 脚本 / python subprocess / make 配方里
# 按 PATH 查找的 rm 同样进回收站。仍会绕开的：绝对路径 /bin/rm、sudo / doas / su（重置 PATH）、env -i 或整体改写 PATH、
# busybox rm、git rm 等程序内部删除——这些继续静态拦截。
_PATH_WRAPPERS = frozenset({"xargs", "find", "command", "exec", "env", "nohup", "timeout", "nice", "ionice",
                            "setsid", "stdbuf", "time", "chrt", "taskset", "flock", "watch", "parallel"})
_SH_HEADS = frozenset({"sh", "dash", "zsh", "ksh", "mksh", "ash", "bash"})
_UNSHIM_HEADS = frozenset({"sudo", "doas", "su", "pkexec", "runuser", "busybox", "toybox", "chroot", "nsenter",
                           "unshare", "ssh", "docker", "podman", "kubectl", "systemd-run", "bwrap", "firejail"})
_CODE_HEADS = re.compile(r"^(python[\d.]*|node|deno|bun|perl|ruby|php|lua|tclsh|awk|gawk|mawk)$")
_WRAPPER_ARG_OPTS = {
    "xargs": {"-I", "-n", "-P", "-L", "-d", "-E", "-e", "-s", "-a", "--max-args", "--max-procs", "--delimiter",
              "--arg-file", "--max-lines", "--max-chars", "--eof", "--replace", "--process-slot-var"},
    "env": {"-u", "--unset", "-C", "--chdir"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"},
    "stdbuf": {"-i", "-o", "-e"},
    "exec": {"-a"},
    "flock": {"-w", "--timeout", "-E", "--conflict-exit-code"},
    "time": {"-f", "-o", "--format", "--output"},
    "watch": {"-n", "--interval"},
    "parallel": {"-j", "--jobs"},
}
_WRAPPER_POSITIONAL = {"timeout": 1, "chrt": 1, "taskset": 1, "flock": 1}   # 命令前的时长 / 优先级 / 掩码 / 锁文件
_SHIM_COVERED = frozenset({"find -exec rm", "find -ok rm", "grep -Z | xargs rm"})   # 垫片开启后这些静态规则不再需要
_RM_ABS = re.compile(r"(?<![\w.~-])/(?:usr/)?(?:local/)?s?bin/(?:rm|rmdir|unlink)(?![\w-])", re.I)
_RM_BUSYBOX = re.compile(r"\b(?:busybox|toybox)\s+(?:rm|rmdir|unlink)\b", re.I)
# PATH 被整体改写（不含 $PATH / ${PATH}）：垫片目录随之消失，之后按 PATH 找到的就是真 rm
_PATH_RESET = re.compile(r"(?<![\w$])PATH\s*=(?![^\s;&|]*\$\{?PATH\b)")
# 交给 python / node 等执行的代码：与 rm 同时出现就可能绕开垫片（清空 / 改写 PATH、提权、busybox）
_CHILD_TAMPER = re.compile(
    r"\b(?:sudo|doas|pkexec|su|runuser|busybox|toybox|chroot|nsenter)\b|env\s+-i\b|--ignore-environment|"
    r"command\s+-p\b|\benv\s*[:=]|\benviron\b|putenv|\bexecv|\bPATH\b")


def _child_bypass(code: str) -> str | None:
    """非 shell 解释器执行的代码里调到 rm 时，是否同时用了会绕开 PATH 垫片的手段。"""
    if not code or not _rm_word(code):
        return None
    if _RM_ABS.search(code) or _RM_BUSYBOX.search(code):
        return "代码里写了绝对路径 /bin/rm 或 busybox rm"
    m = _CHILD_TAMPER.search(code)
    return f"代码里的 rm 与 {m.group(0)} 同时出现（可能清空 PATH / 提权）" if m else None


def _wrapper_tamper(base: str, args: list[str]) -> str | None:
    """包装命令自身是否会让垫片失效（不论后面跑什么）。"""
    if base == "env":
        keeps_path = any(a.startswith("PATH=") and ("$PATH" in a or "${PATH" in a) for a in args)
        for k, a in enumerate(args):
            if not a.startswith("-") or a == "--":
                if not _ENV_ASSIGN.match(a) and a != "-":
                    break
            if (a in ("-i", "--ignore-environment", "-") or re.fullmatch(r"-[0v]*i[0v]*", a)) and not keeps_path:
                return "env -i 清空环境（会去掉回收站垫片；需要干净环境请写 env -i PATH=\"$PATH\" …）"
            if a in ("-uPATH", "--unset=PATH") or (a in ("-u", "--unset") and args[k + 1:k + 2] == ["PATH"]):
                return "env -u PATH（会去掉回收站垫片）"
            if a.startswith("PATH=") and not keeps_path:
                return "env PATH=…（整体改写 PATH 会去掉回收站垫片，请保留 $PATH）"
    if base == "command":
        for a in args:
            if not a.startswith("-"):
                break
            if "p" in a[1:]:
                return "command -p（用系统默认 PATH，绕开回收站垫片）"
    if base == "exec":
        for a in args:
            if not a.startswith("-"):
                break
            if "c" in a[1:]:
                return "exec -c（清空环境，绕开回收站垫片）"
    return None


def _wrapper_inner(base: str, args: list[str]) -> list[list[str]]:
    """包装命令真正要执行的命令（argv 列表，可能多条）。解析是近似的：认错时只会多拦，不会漏判绝对路径等规则。"""
    if base == "find":
        out, cur = [], None
        for a in args:
            if cur is None:
                if a in ("-exec", "-execdir", "-ok", "-okdir"):
                    cur = []
            elif a in (";", "+"):
                out.append(cur)
                cur = None
            else:
                cur.append(a)
        return out + ([cur] if cur else [])
    if base == "flock":
        for k, a in enumerate(args):
            if a in ("-c", "--command") and k + 1 < len(args):
                return [["sh", "-c", args[k + 1]]]
    opts = _WRAPPER_ARG_OPTS.get(base, set())
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if base == "env" and _ENV_ASSIGN.match(a):
            i += 1
            continue
        if base == "env" and a in ("-S", "--split-string") and i + 1 < n:
            try:
                return [shlex.split(args[i + 1]) + args[i + 2:]]
            except ValueError:
                return [args[i + 1:]]
        if base == "command" and a in ("-v", "-V"):
            return []                                      # 只查找命令，不执行
        if a == "--":
            i += 1
            break
        if a.startswith("-") and a != "-":
            i += 2 if (a in opts and "=" not in a) else 1
            continue
        break
    rest = args[i + _WRAPPER_POSITIONAL.get(base, 0):]
    if not rest:
        return []
    if base == "watch":
        return [["sh", "-c", " ".join(rest)]]
    return [rest]


def _git_sub(vals: list[str]) -> str:
    i = 0
    while i < len(vals):
        v = vals[i]
        if v in ("-C", "--git-dir", "--work-tree", "--namespace", "-c"):
            i += 2
            continue
        if v.startswith("-"):
            i += 1
            continue
        return v
    return ""


def _assign_problem(value: str, cwd: pathlib.Path, roots, depth: int, shim: bool) -> str | None:
    """变量值里藏 rm：RM="rm -f" 之后 $RM x 仍会命中函数 / 垫片；值以 /bin/rm、sudo、command -p 等开头则会绕开。"""
    v = value.split("=", 1)[1] if _ENV_ASSIGN.match(value) else value
    if not _rm_word(v):
        return None
    words = v.split()
    if words and words[0] in _RM_NAMES:
        return None
    if shim:
        bad = [m for k, m in _cmd_probs(words, cwd, roots, depth + 1, shim) if k == "bypass"]
        return f"变量里的 {_clip(v, 40)}：{bad[0]}" if bad else None
    return f"变量里的 {_clip(v, 40)}"


def _rm_precheck(vals: list[str], cwd: pathlib.Path, roots) -> list[str]:
    """写死的绝对路径 / ~ / . / .. 目标在执行前先查；带变量 / 命令替换的留给执行时按真实路径查。"""
    out, done = [], False
    for v in vals:
        if not done and v == "--":
            done = True
            continue
        if not done and v == "--no-preserve-root":
            out.append("禁止 --no-preserve-root")
            continue
        if not done and v.startswith("-") and v != "-":
            continue
        if "$" in v or "`" in v or "{" in v:
            continue
        name = v.rstrip("/").rsplit("/", 1)[-1]
        if not (v.startswith(("/", "~")) or name in (".", "..")):
            continue
        why = _rm_target_check(v, cwd, roots)
        if not why and v.startswith(("/", "~")):
            probe = re.split(r"[*?\[]", v, maxsplit=1)[0] or "/"
            why = _TC.system_problem(os.path.normpath(os.path.expanduser(probe)))
        if not why and name in (".", ".."):
            why = f"拒绝删除 '.' 或 '..'（{v}）"
        if why:
            out.append(why)
    return out


def _cmd_probs(argv: list[str], cwd: pathlib.Path, roots, depth: int, shim: bool) -> list[tuple[str, str]]:
    """一条命令（已去引号的 argv）会不会绕开回收站接管。返回 [("pre"|"bypass", 说明)]。"""
    if not argv or depth > 6:
        return []
    hv, args = argv[0], argv[1:]
    base = hv.rsplit("/", 1)[-1]
    if hv in _RM_NAMES:                          # 命令位置：bash 函数 / PATH 垫片接管
        return [("pre", x) for x in _rm_precheck(args, cwd, roots)]
    if base in _RM_NAMES:
        return [("bypass", f"绝对路径 {hv}")]
    if base in _DECL_HEADS:
        return [("bypass", x) for x in (_assign_problem(v, cwd, roots, depth, shim) for v in args) if x]
    if base == "bash":
        code, ok = _bash_code_args(args)
        if ok or shim:
            return _rm_scan(code, cwd, roots, depth + 1, shim)[1] if code else []
    if shim and base in _SH_HEADS:
        code, _ok = _bash_code_args(args)
        return _rm_scan(code, cwd, roots, depth + 1, shim)[1] if code else []
    if base in ("eval", "trap", "source", "."):
        rest = args[1:] if args[:1] == ["--"] else args
        code = " ".join(rest) if base == "eval" else (rest[0] if base == "trap" and rest else "")
        return _rm_scan(code, cwd, roots, depth + 1, shim)[1]
    if base == "git" and _git_sub(args) == "rm":
        if "--cached" in args:
            return []                             # 只从索引移除，不动工作区文件
        return [("bypass", "git rm 会直接删工作区文件（改用 rm <文件> 进回收站，再 git add -A <文件>；或 git rm --cached）")]
    if shim:
        if base in _PATH_WRAPPERS:
            t = _wrapper_tamper(base, args)
            if t:
                return [("bypass", t)]
            probs: list[tuple[str, str]] = []
            for inner in _wrapper_inner(base, args):
                probs += _cmd_probs(inner, cwd, roots, depth + 1, shim)
            return probs
        if _CODE_HEADS.match(base):
            why = _child_bypass(" ".join(args))
            return [("bypass", why)] if why else []
        if base in ("unset", "hash", "alias", "unalias"):
            return []                             # 函数没了 rm 还会走垫片；hash -p /bin/rm 由绝对路径规则拦
    hits = sorted({m.group(1).lower() for v in argv for m in [_rm_word(v)] if m})
    return [("bypass", f"{base} 调用 {'/'.join(hits)}")] if hits else []


# ── B0：受保护目录的递归改权 + find/xargs 批量起点（与 trash_core.PROTECTED_ROOTS 同一份表）──────
# 只实现两条规则，不做分档：
#   规则 A：带 -R（或通配到受保护目录）的 chmod / chown / chgrp，目标是 PROTECTED_ROOTS 本身 → 拒绝
#   规则 B：find -exec/-execdir/-ok 或 xargs 后面跟 rm/chmod/chown/chgrp，且起点命中 PROTECTED_ROOTS → 拒绝
_PERM_HEADS = frozenset({"chmod", "chown", "chgrp"})
_BATCH_HEADS = frozenset({"rm", "rmdir", "unlink", "chmod", "chown", "chgrp"})
_REC_FLAG = re.compile(r"^-[A-Za-z]*R[A-Za-z]*$|^--recursive$")
_HOME_VARS = ("$HOME", "${HOME}", "~", "~/")


def _static_path(arg: str, cwd: pathlib.Path) -> str | None:
    """把静态可解析的目标解析成绝对路径；含变量、命令替换、花括号等解析不了时返回 None。
    $HOME / ${HOME} / ~ 按家目录解析（chmod -R 777 "$HOME" 必须能被判出来）。"""
    if not arg or arg.startswith("-"):
        return None
    a = arg
    for v in ("${HOME}", "$HOME"):
        if a == v or a.startswith(v + "/"):
            a = str(pathlib.Path.home()) + a[len(v):]
            break
    else:
        if a == "~" or a.startswith("~/"):
            a = str(pathlib.Path.home()) + a[1:]
        elif a.startswith("~"):
            return None                     # ~user 写法静态不展开
    if "$" in a or "`" in a or "{" in a:
        return None
    p = pathlib.Path(a)
    if not p.is_absolute():
        p = cwd / p
    # 通配只取基准目录：/opt/* → /opt
    parts = []
    for seg in p.parts:
        if any(c in seg for c in "*?["):
            break
        parts.append(seg)
    base = pathlib.Path(*parts) if parts else pathlib.Path("/")
    try:
        return str(base.resolve())
    except OSError:
        return os.path.normpath(str(base))


def _unwrap_to(argv: list[str], depth: int = 0) -> list[list[str]]:
    """把 sudo / env / nice 一类前缀剥掉，返回真正执行的命令 argv（可能多层）。"""
    if not argv or depth > 4:
        return [argv] if argv else []
    base = argv[0].rsplit("/", 1)[-1]
    # find / xargs 有自己的起点规则，不能被剥掉（否则 / 这个起点就丢了）
    if base in _PERM_HEADS or base in _BATCH_HEADS:
        return [argv]
    if base in _PATH_WRAPPERS or base in _UNSHIM_HEADS:
        inner = _wrapper_inner(base, argv[1:]) if base in _PATH_WRAPPERS else [argv[1:]]
        out: list[list[str]] = []
        for one in inner:
            one = [w for w in one if w != "--"]
            if not one:
                continue
            # sudo / env 的选项与赋值
            i = 0
            while i < len(one) and (one[i].startswith("-") or _ENV_ASSIGN.match(one[i])):
                i += 2 if (base in ("sudo", "doas", "env") and one[i] in ("-u", "-g", "-C", "-p", "-U")) else 1
            out += _unwrap_to(one[i:], depth + 1) if i < len(one) else []
        return out
    return [argv]


def _sensitive_hits(t: str, cwd: pathlib.Path) -> list[str]:
    """规则 4（SENSITIVE）：删除 / mv 源 / 放宽 g·o 权限，落在 ~/.ssh、~/.gnupg、~/.config/agentdock 时拒绝。
    收紧权限（chmod 600、chmod 700、chmod go-rwx）放行。"""
    segs = _lex_segments(t)
    heads = [_seg_head(sg["words"]) for sg in segs]
    cur = cwd
    out: list[str] = []
    for idx, sg in enumerate(segs):
        k = heads[idx]
        if k is None:
            continue
        hv = sg["words"][k][2]
        vals = [w[2] for w in sg["words"][k + 1:]]
        base = hv.rsplit("/", 1)[-1]
        if base == "cd":
            tgt = _static_path(vals[0], cur) if vals else None
            if tgt:
                cur = pathlib.Path(tgt)
            continue
        for argv in _unwrap_to([hv, *vals]):
            if not argv:
                continue
            b = argv[0].rsplit("/", 1)[-1]
            a = argv[1:]
            if b in ("rm", "rmdir", "unlink"):
                for raw in a:
                    if raw.startswith("-"):
                        continue
                    rp = _static_path(raw, cur)
                    if rp and _TC.sensitive_root_of(rp):
                        out.append(f"删除敏感目录内容 {rp}")
            elif b == "mv":
                srcs = [x for x in a if not x.startswith("-")]
                if len(srcs) >= 2:
                    for raw in srcs[:-1]:          # 最后一个参数是目的地
                        rp = _static_path(raw, cur)
                        if rp and _TC.sensitive_root_of(rp):
                            out.append(f"移动敏感目录 {rp}")
            elif b in _PERM_HEADS:
                if b == "chmod":
                    pos = [x for x in a if not x.startswith("-")]
                    if len(pos) < 2:
                        continue
                    mode, targets = pos[0], pos[1:]
                    if not _TC._perm_grants_group_or_other(mode):
                        continue                   # 只收紧，放行
                    for raw in targets:
                        rp = _static_path(raw, cur)
                        if rp and _TC.sensitive_root_of(rp):
                            out.append(f"{b} {mode} 放宽了敏感目录权限 {rp}")
                else:
                    for raw in [x for x in a if not x.startswith("-")][1:]:
                        rp = _static_path(raw, cur)
                        if rp and _TC.sensitive_root_of(rp):
                            out.append(f"{b} 改了敏感目录属主 {rp}")
    return out


def _b0_message(hits: list[tuple[str, str]]) -> str:
    """B0 拒绝文案：按命中类型给可执行的改写方式，模型照着改一次就能过。"""
    msgs = [m for _k, m in hits]
    if any(k == "batch" and (" rm" in m or m.endswith("rm") or "rm " in m or " rmdir" in m or " unlink" in m)
           for k, m in hits):
        return (f"已拦截删除，整条命令未执行（{'；'.join(msgs)}）。"
                f"受保护目录（/ /bin /sbin /lib* /usr /etc /var /boot /srv /snap /opt /home 和家目录）"
                f"不允许被整目录批量删除。请把目标收窄到该目录下的具体子目录或文件，"
                f"例如 rm -rf ~/workspace/tmp/x；单个文件的删除仍会自动进回收站。")
    return (f"已拦截（{'；'.join(msgs)}）。受保护目录（/ /bin /sbin /lib* /usr /etc /var /boot /srv /snap /opt /home"
            f" 和家目录）本身不允许被递归改权，也不允许作为 find / xargs 批量改权的起点。"
            f"只改单个应用或单个文件是允许的，例如 chmod -R 755 /opt/firefox、chmod +x /opt/firefox/firefox。")


def _b0_hits(t: str, cwd: pathlib.Path) -> list[tuple[str, str]]:
    """B0 两条规则的判定（4 条规则里的规则 2、3）。返回 [(kind, 说明)]，kind 为 perm|batch，空列表 = 放行。"""
    segs = _lex_segments(t)
    heads = [_seg_head(sg["words"]) for sg in segs]
    cur = cwd
    out: list[tuple[str, str]] = []
    prev: dict[int, tuple[str, list[str]]] = {}      # 管道序号 -> 上游 (命令名, 参数)
    for idx, sg in enumerate(segs):
        k = heads[idx]
        if k is None:
            continue
        hv = sg["words"][k][2]
        vals = [w[2] for w in sg["words"][k + 1:]]
        base = hv.rsplit("/", 1)[-1]
        if base == "cd":
            tgt = _static_path(vals[0], cur) if vals else None
            if tgt:
                cur = pathlib.Path(tgt)
            prev[sg["pipe"]] = (base, vals)
            continue
        # find / xargs 必须在被「剥前缀」之前识别，否则它们的起点参数会被一起吃掉
        if base == "find":
            out += [("batch", x) for x in _b0_find(vals, cur)]
        elif base == "xargs":
            out += [("batch", x) for x in _b0_xargs(vals, cur, prev.get(sg["pipe"]))]
        # 剥掉 sudo / env / nice 等前缀后再看真正的命令（规则 A）
        for argv in _unwrap_to([hv, *vals]):
            if not argv:
                continue
            b = argv[0].rsplit("/", 1)[-1]
            a = argv[1:]
            if b in _PERM_HEADS:
                out += [("perm", x) for x in _b0_perm(b, a, cur)]
        prev[sg["pipe"]] = (base, vals)
    return out


def _b0_perm(b: str, a: list[str], cur: pathlib.Path) -> list[str]:
    """规则 2：带 -R（或目标含通配）的 chmod/chown/chgrp，目标是受保护目录本身。"""
    rec = any(_REC_FLAG.match(x) for x in a)
    targets = [x for x in a if not x.startswith("-")]
    # 第一个非选项参数是权限/属主表达式，从第二个开始才是目标
    targets = targets[1:] if len(targets) > 1 else []
    if not targets or not (rec or any(any(c in x for c in "*?[") for x in targets)):
        return []
    for raw in targets:
        rp = _static_path(raw, cur)
        if rp and _TC.protected_root_of(rp):
            return [f"{b} 递归/通配修改受保护目录 {rp}（{raw}）"]
    return []


def _b0_find(a: list[str], cur: pathlib.Path) -> list[str]:
    """规则 3：find 的 -exec/-execdir/-ok 后面跟 rm/chmod/chown/chgrp，且起点是受保护目录。"""
    paths, i = [], 0
    while i < len(a) and not (a[i].startswith("-") or a[i] in ("!", "(")):
        paths.append(a[i])
        i += 1
    inner = _wrapper_inner("find", a)
    batch = [c for c in inner if c and c[0].rsplit("/", 1)[-1] in _BATCH_HEADS]
    if not batch:
        return []
    for st in (paths or ["."]):
        rp = _static_path(st, cur)
        if rp and _TC.protected_root_of(rp):
            return [f"find 起点 {rp} 上批量执行 {batch[0][0]}"]
    return []


def _b0_xargs(a: list[str], cur: pathlib.Path, src: tuple[str, list[str]] | None) -> list[str]:
    """规则 3：xargs 后面跟 rm/chmod/chown/chgrp，且上游 find 的起点是受保护目录。"""
    inner = _wrapper_inner("xargs", a)
    if not inner or not inner[0]:
        return []
    c0 = inner[0][0].rsplit("/", 1)[-1]
    if c0 not in _BATCH_HEADS:
        return []
    if src and src[0] == "find":
        paths, i = [], 0
        sa = src[1]
        while i < len(sa) and not (sa[i].startswith("-") or sa[i] in ("!", "(")):
            paths.append(sa[i])
            i += 1
        for st in (paths or ["."]):
            rp = _static_path(st, cur)
            if rp and _TC.protected_root_of(rp):
                return [f"xargs 上游 find 起点 {rp} 上批量执行 {c0}"]
    for lit in inner[0][1:]:
        if lit == "{}" or lit.startswith("-"):
            continue
        rp = _static_path(lit, cur)
        if rp and _TC.protected_root_of(rp):
            return [f"xargs 目标是受保护目录 {rp}（批量执行 {c0}）"]
    return []


def _rm_scan(t: str, cwd: pathlib.Path, roots, depth: int = 0, shim: bool | None = None) -> tuple[list, list]:
    """返回 (可抹掉的纯数据参数区间, 问题列表)。问题是 ("pre"|"bypass", 说明)。"""
    shim = PATH_SHIM if shim is None else shim
    blanks: list[tuple[int, int]] = []
    probs: list[tuple[str, str]] = []
    if depth > 6:
        return blanks, ([("bypass", "嵌套过深的 rm")] if _RM_ANY.search(t) else [])
    segs = _lex_segments(t)
    heads = [_seg_head(sg["words"]) for sg in segs]

    def base_of(idx):
        k = heads[idx]
        return None if k is None else segs[idx]["words"][k][2].rsplit("/", 1)[-1]

    # 管道下游会执行 stdin（不是纯数据命令）时，上游「数据」可能就是要执行的命令
    fed = {sg["pipe"] for idx, sg in enumerate(segs)
           if idx and segs[idx - 1]["pipe"] == sg["pipe"] and base_of(idx) not in _DATA_HEADS}
    runs_code = _has_exec_head(t)
    for idx, sg in enumerate(segs):
        for s in sg["subs"]:
            probs += _rm_scan(s, cwd, roots, depth + 1, shim)[1]
        words, k = sg["words"], heads[idx]
        for w in words[:len(words) if k is None else k]:
            why = _assign_problem(w[2], cwd, roots, depth, shim) if _ENV_ASSIGN.match(w[2]) else None
            if why:
                probs.append(("bypass", why))
        if k is None:
            continue
        hv, args = words[k][2], words[k + 1:]
        vals = [w[2] for w in args]
        base = hv.rsplit("/", 1)[-1]
        is_data = base in _DATA_HEADS or (base == "git" and _git_is_data(vals))
        if is_data:
            fed_here = sg["pipe"] in fed
            # chmod/chown/chgrp 的参数本身就是 HARD_DELETE 的判定对象（如 chmod 777 /），
            # 不能当纯数据抹掉，否则运行时护栏会漏检；它们的参数不会被当命令执行。
            if not fed_here and not (sg["wr"] and runs_code) and base not in {"chmod", "chown", "chgrp"}:
                blanks += [(s, e) for s, e, _v, sub in args if not sub]
                continue
            if shim:
                # 数据被管道或写成脚本交给别的程序执行：喂给 shell 的按 shell 代码查，否则按「子进程代码」查
                code = " ".join(vals)
                down = (base_of(idx + 1) if idx + 1 < len(segs) and segs[idx + 1]["pipe"] == sg["pipe"] else None)
                if fed_here and down in _SH_HEADS:
                    probs += _rm_scan(code, cwd, roots, depth + 1, shim)[1]
                else:
                    why = _child_bypass(code)
                    if why:
                        probs.append(("bypass", why))
                continue
        probs += _cmd_probs([hv, *vals], cwd, roots, depth, shim)
    return blanks, probs


def _body_probs(body: str, head: str, cwd: pathlib.Path, roots, shim: bool) -> list[tuple[str, str]]:
    """heredoc / stdin / 管道喂给子进程执行的正文。head 是读它的程序名。"""
    m = _rm_word(body)
    if head in _UNSHIM_HEADS:
        return [("bypass", f"{head} 下执行的代码里的 {m.group(1)}")] if m else []
    if not shim:
        return [("bypass", f"交给 python/sh 等子进程执行的代码里的 {m.group(1)}")] if m else []
    if head in _SH_HEADS:
        return _rm_scan(body, cwd, roots, 1, shim)[1]
    why = _child_bypass(body)
    return [("bypass", why)] if why else []


def _guard_decide_runtime(command: str, mode: str, cwd: pathlib.Path, roots, child, shim: bool | None = None):
    """执行时接管开启时的判定。child：整段文本交给某个子进程执行时，填读它的程序名（如 stdin 的 python3）。"""
    shim = PATH_SHIM if shim is None else shim
    if child is True:
        child = "python"
    bodies: list[tuple[str, str]] = []
    view = _exec_view_raw(command, False, bodies)
    if child:
        bodies.append((view, child))
        view = ""
    b0 = _b0_hits(command, cwd)
    if b0:
        _GUARD_TLS.rule = "B0: " + "; ".join(m for _k, m in b0)
        return _b0_message(b0), [], None
    sens = _sensitive_hits(command, cwd)
    if sens:
        _GUARD_TLS.rule = "SENSITIVE: " + "; ".join(sens)
        return (f"已拦截（{'；'.join(sens)}）。~/.ssh、~/.gnupg、~/.config/agentdock 里的内容不允许删除、移动，"
                f"也不允许放宽组/其他用户权限。收紧权限是允许的，例如 chmod 600 ~/.ssh/config、chmod 700 ~/.ssh；"
                f"只读查看（cat / ls）不受影响。"), [], None
    blanks, probs = _rm_scan(view, cwd, roots, 0, shim)
    for body, head in bodies:
        probs += _body_probs(body, head, cwd, roots, shim)
    pre = [msg for kind, msg in probs if kind == "pre"]
    if pre:
        _GUARD_TLS.rule = "rm 预检: " + "; ".join(pre)
        return (f"已拦截删除，整条命令未执行（{'；'.join(pre)}）。"
                f"根目录、家目录、默认工作区及其上级、系统目录、'.' / '..' 不允许删除。"), [], None
    chars = list(view)
    for s, e in blanks:
        chars[s:e] = " " * (e - s)
    shell_view = "".join(chars)
    shell_text = shell_view + "\n" + "\n".join(b for b, h in bodies if h in _SH_HEADS)
    text = _normalize(shell_view + ("\n" + "\n".join(b for b, _h in bodies) if bodies else ""))
    table = [e for e in _HARD_DELETE if e[1] not in _SHIM_COVERED] if shim else _HARD_DELETE
    hd = (_table_hits(table, text) + _redirect_hits(command, roots)
          + list(dict.fromkeys(f"{msg}（绕开回收站接管）" for kind, msg in probs if kind == "bypass")))
    if shim:
        if (_RM_ABS.search(text) or _RM_BUSYBOX.search(text)) and not any("绝对路径" in h for h in hd):
            hd.append("绝对路径 /bin/rm 或 busybox rm（绕开回收站接管）")
        if _PATH_RESET.search(re.sub(r"[\"']", "", shell_text)):
            hd.append("整体改写 PATH（会让回收站垫片失效；请保留 $PATH，例如 PATH=/opt/x/bin:$PATH）")
    gd = _table_hits(_GIT_DISCARD, text)
    if not hd and not gd:
        return None, [], None
    _GUARD_TLS.rule = ", ".join(hd + gd)
    deny_git = (
        f"丢弃 git 改动的命令已拦截（检测到: {', '.join(gd)}）。"
        f"请改用 git_restore 工具：恢复前会自动把受影响文件备份到 <仓库>/.agentdock-backup/。"
    )
    if not hd:
        if mode == "compat" and set(gd) == {"git reset --hard"}:
            why, _released, git_ref = _compat_check(command, cwd, roots)
            if why or not git_ref:
                return f"{deny_git}\n[compat 未放行] {why or '未解析出 ref'}", [], None
            return None, [], git_ref
        return deny_git, [], None
    if not gd and all(h.startswith("重定向覆写") for h in hd):
        return (f"已拦截（检测到: {', '.join(hd)}）。系统目录与块设备不允许被重定向覆写；"
                f"重定向到 /dev/null、/tmp、串口、工作区等普通路径不受影响。确需改系统文件请让用户在本机执行。"), [], None
    rm_like = {"rm", "rmdir", "unlink"}
    if set(hd).issubset(rm_like) and not gd:
        if shim:
            hint = (f"rm / rmdir / unlink 怎么写都行（xargs、find -exec、sh -c、python subprocess 里也行），执行时都会移入回收站；"
                    f"只有写成 /bin/rm、经 sudo / doas、env -i 或整体改写 PATH、busybox rm、git rm 会绕开回收站，"
                    f"shred / find -delete / os.remove 等同样不可恢复。请改写成普通 rm，或调用 recycle_delete。")
        else:
            hint = (f"普通 rm / rmdir / unlink 直接写在命令里即可：执行时自动移入回收站"
                    f"（变量路径、写在 && 之后、bash -c / trap / $(…) 里都行）；经 xargs / find -exec / sudo / env / nohup / "
                    f"command / exec / sh -c / python 调用或写成 /bin/rm 会绕开回收站，shred / find -delete / os.remove 等同样不可恢复。"
                    f"请改写成普通 rm（批量用 for 循环），或调用 recycle_delete。")
        msg = f"已拦截（检测到: {', '.join(hd + gd)}）。{hint}"
    else:
        msg = (f"已拦截（检测到: {', '.join(hd + gd)}）。"
               f"这类危险操作不允许执行；删除文件请用普通 rm（会自动移入回收站），"
               f"或调用 recycle_delete / git_restore。")
    return msg, [], None


def _guard_decide(command: str, mode: str, cwd: pathlib.Path, roots: list[pathlib.Path],
                  runtime: bool | None = None, child="", shim: bool | None = None):
    """统一护栏判定（纯函数，guard_test 直接调用）。

    runtime：是否按「执行时接管 rm」判定（默认跟随 RUNTIME_TRASH）；False 为旧的纯静态判定。
    child：文本整体交给某个子进程执行（stdin 脚本）时，填读它的程序名；True 视为 python。
    shim：是否按「PATH 垫片开启」判定（默认跟随 PATH_SHIM）。
    返回 (拒绝消息或 None, compat 放行的 rm 目标列表, 需先备份再执行的 git reset --hard ref)。
    """
    _GUARD_TLS.rule = None
    exec_text = _exec_view(command)
    net = _netguard_hits(exec_text)
    if net:
        _GUARD_TLS.rule = "netguard: " + "; ".join(net)
        return _netguard_message(net), [], None
    if RUNTIME_TRASH if runtime is None else runtime:
        return _guard_decide_runtime(command, mode, cwd, roots, child, shim)
    b0 = _b0_hits(command, cwd)
    if b0:
        _GUARD_TLS.rule = "B0: " + "; ".join(m for _k, m in b0)
        return _b0_message(b0), [], None
    sens = _sensitive_hits(command, cwd)
    if sens:
        _GUARD_TLS.rule = "SENSITIVE: " + "; ".join(sens)
        return (f"已拦截（{'；'.join(sens)}）。~/.ssh、~/.gnupg、~/.config/agentdock 里的内容不允许删除、移动，"
                f"也不允许放宽组/其他用户权限。收紧权限是允许的，例如 chmod 600 ~/.ssh/config、chmod 700 ~/.ssh；"
                f"只读查看（cat / ls）不受影响。"), [], None
    text = _normalize(exec_text)
    hd = _table_hits(_RM_WORDS + _HARD_DELETE, text) + _redirect_hits(command, roots)
    gd = _table_hits(_GIT_DISCARD, text)
    if not hd and not gd:
        return None, [], None
    _GUARD_TLS.rule = ", ".join(hd + gd)
    only_redirect = bool(hd) and not gd and all(h.startswith("重定向覆写") for h in hd)
    deny_hd = (
        f"已拦截（检测到: {', '.join(hd)}）。系统目录与块设备不允许被重定向覆写；"
        f"重定向到 /dev/null、/tmp、串口、工作区等普通路径不受影响。确需改系统文件请让用户在本机执行。"
        if only_redirect else
        f"硬删除已禁用（检测到: {', '.join(hd + gd)}）。"
        f"删除文件请调用 recycle_delete 工具，文件会进回收站（~/.local/share/Trash），可随时恢复。"
    )
    deny_git = (
        f"丢弃 git 改动的命令已拦截（检测到: {', '.join(gd)}）。"
        f"请改用 git_restore 工具：恢复前会自动把受影响文件备份到 <仓库>/.agentdock-backup/。"
    )
    if mode != "compat":
        return (deny_git if gd and not hd else deny_hd), [], None
    if set(hd) - {"rm"} or set(gd) - {"git reset --hard"}:
        return (deny_git if gd and not set(hd) - {"rm"} else deny_hd), [], None
    why, released, git_ref = _compat_check(command, cwd, roots)
    if why:
        return f"{deny_hd if hd else deny_git}\n[compat 未放行] {why}", [], None
    if hd and not released:
        return f"{deny_hd}\n[compat 未放行] 未解析出可校验的 rm 目标", [], None
    if gd and not git_ref:
        return deny_git, [], None
    return None, released, git_ref


def _shell_argv(command: str) -> list[str]:
    """执行命令的 argv；Windows 用 PowerShell，Linux 支持 AGENTDOCK_SANDBOX=bwrap。"""
    if _IS_WINDOWS:
        if SANDBOX:
            raise PermissionError("AGENTDOCK_SANDBOX=bwrap 仅支持 Linux")
        pwsh = shutil.which("pwsh") or shutil.which("powershell.exe") or "powershell.exe"
        return [pwsh, "-NoProfile", "-Command", command]
    if not SANDBOX:
        return ["/usr/bin/env", "bash", "-c", command]
    bw = shutil.which("bwrap")
    if not bw:
        raise PermissionError("AGENTDOCK_SANDBOX=bwrap 但本机未找到 bwrap，拒绝在沙箱外执行")
    argv = [bw, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"]
    for r in ALLOWED_ROOTS:
        argv += ["--bind", str(r), str(r)]
    # 不加 --new-session：保持与 bwrap 同一进程组，超时 killpg 才能连带清理沙箱内进程
    return argv + ["--", "/usr/bin/env", "bash", "-c", command]


# run_command 的 timeout 参数夹紧区间（秒）
TIMEOUT_MIN, TIMEOUT_MAX = 1, 1800


def _clamp_timeout(timeout: object, default: int = 300) -> int:
    try:
        t = int(timeout)
    except (TypeError, ValueError):
        t = default
    return max(TIMEOUT_MIN, min(TIMEOUT_MAX, t))


MAX_BATCH_COMMANDS = int(os.environ.get("AGENTDOCK_MAX_BATCH_COMMANDS", "20"))

# ── 按转义后长度计费的字符预算（E 段）────────────────────────────────
# 网页端按转义后的字符数计费：中文/全角算 6，emoji（非 BMP）算 12，ASCII 算 1。
# 默认 16000：Quick 端内联上限实测在 17.1K–22K 之间，留约 1K 给包装层。
# 各客户端可用 AGENTDOCK_MAX_CHARS 调。
MAX_CHARS_DEFAULT = int(os.environ.get("AGENTDOCK_MAX_CHARS", "16000"))


def _escaped_len(text: str) -> int:
    """按「转义后」估算长度：ASCII 1、中文等 BMP 非 ASCII 6、emoji 等非 BMP 12。"""
    n = 0
    for ch in text:
        o = ord(ch)
        if o < 0x80:
            n += 1
        elif o > 0xFFFF:
            n += 12
        else:
            n += 6
    return n


_OFFSET_HINT = re.compile(r"offset=(\d+)")


def _clip_escaped(text: str, budget: int, line_numbered: bool = False) -> str:
    """最后兜底：按**行边界**保留头尾，中间整行省略并写明省略的行区间。
    read_file / grep_files 这类自带分页的工具已自控预算，正常不该走到这里；
    真走到这里时，会把尾部残留的 `offset=N` 提示改写为「从被截处首行继续」，避免漏读。"""
    if budget <= 0 or _escaped_len(text) <= budget:
        return text
    lines = text.split("\n")
    marker_budget = 120
    head_budget = int((budget - marker_budget) * 0.6)
    tail_budget = budget - marker_budget - head_budget

    head_n, used = 0, 0
    for ln in lines:
        c = _escaped_len(ln) + 2
        if used + c > head_budget:
            break
        used += c
        head_n += 1
    tail_n, used = 0, 0
    for ln in reversed(lines[head_n:]):
        c = _escaped_len(ln) + 2
        if used + c > tail_budget:
            break
        used += c
        tail_n += 1
    if head_n + tail_n >= len(lines):
        return text
    omitted = lines[head_n:len(lines) - tail_n]
    # 省略区间在「带行号」输出里能直接算出真实行号：取第一行与最后一行的行号
    span = ""
    if line_numbered:
        nums = [int(m.group(1)) for m in (re.match(r"^\s*(\d+)\s", x) for x in omitted) if m]
        if nums:
            span = f"（原文第 {nums[0]}-{nums[-1]} 行，共 {len(omitted)} 行）"
            resume = nums[0]
        else:
            resume = None
    else:
        resume = None
    marker = f"\n…[中间省略 {len(omitted)} 行{span}；预算 {budget} 转义字符]…\n"
    head_txt = "\n".join(lines[:head_n])
    tail_txt = "\n".join(lines[len(lines) - tail_n:]) if tail_n else ""
    if resume is not None:
        # 尾部若残留旧 offset 提示，改写成指向被截断处
        tail_txt = _OFFSET_HINT.sub(f"offset={resume}", tail_txt)
    return head_txt + marker + tail_txt


def _parse_commands(commands: str, command: str) -> list[str]:
    """批量命令解析：commands 是 JSON 数组字符串（推荐）或换行分隔文本；为空则退回单条 command。"""
    raw = (commands or "").strip()
    if raw:
        items: list[str] = []
        if raw.startswith("["):
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as e:
                raise ValueError(f"commands 不是合法 JSON 数组: {e}") from e
            if not isinstance(data, list):
                raise ValueError("commands 必须是 JSON 数组")
            items = [str(x) for x in data]
        else:
            items = [ln for ln in raw.splitlines() if ln.strip()]
        items = [x for x in items if x.strip()]
        if not items:
            raise ValueError("commands 为空")
        return items
    if not (command or "").strip():
        raise ValueError("请提供 command，或用 commands 一次发多条")
    return [command]


def _safe_count(commands: str, command: str) -> int:
    """调用日志里的命令条数；参数非法时记 0（报错本身由 _run 记录）。"""
    try:
        return len(_parse_commands(commands, command))
    except ValueError:
        return 0


def _dryrun_for(session: str, dry_run: bool = False) -> bool:
    """本次调用是否只演练不执行。"""
    return bool(dry_run or GUARD_DRYRUN or str(session or "").startswith(DRYRUN_SESSION_PREFIXES))


def _dryrun_note(command: str, workdir: pathlib.Path, stdin: str = "") -> str:
    parts = [f"{DRYRUN_TAG} {_clip(command, 400)}",
             f"cwd: {workdir}"]
    if stdin:
        parts.append(f"stdin: {_clip(stdin, 200)}（{len(stdin)} 字符，未执行）")
    parts.append("护栏已通过；本次为演练模式，命令没有执行、也没有产生任何副作用。")
    return "\n".join(parts) + "\n"


def _check_cwd(cwd: str) -> pathlib.Path:
    """cwd 解析规则与文件工具一致（相对路径挂到工作区下），必须是已存在的目录。"""
    p = _check_path(cwd or ".")
    if not p.is_dir():
        if p.exists():
            raise FileNotFoundError(f"cwd 是文件不是目录: {p}；它所在的目录是 {p.parent}")
        raise FileNotFoundError(f"cwd 不是已存在的目录: {p}")
    return p


_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _clean_output(text: str) -> str:
    """输出清洗（P2.1）：去 ANSI 颜色码、进度条只留最后一帧、连续重复行合并。"""
    if not text:
        return text
    t = _ANSI.sub("", text).replace("\r\n", "\n")
    # \r 进度条：同一行被反复覆盖，只保留最后一帧
    if "\r" in t:
        kept = []
        for line in t.split("\n"):
            if "\r" in line:
                line = line.split("\r")[-1]
            kept.append(line)
        t = "\n".join(kept)
    # 连续重复行 → "上一行重复 N 次"（1000 行同样的报错能压成 2 行）
    lines = t.split("\n")
    out: list[str] = []
    prev, run = None, 0
    for ln in lines:
        if ln == prev:
            run += 1
            continue
        if run:
            out.append(f"…（上一行重复 {run} 次）")
            run = 0
        out.append(ln)
        prev = ln
    if run:
        out.append(f"…（上一行重复 {run} 次）")
    return "\n".join(out)


def _count_lines_fast(path: pathlib.Path) -> int:
    """与 sum(1 for _ in open(path, "rb")) 结果相同，但按 1MB 块数换行符，大输出快得多。"""
    try:
        lines, last = 0, b"\n"
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                lines += chunk.count(b"\n")
                last = chunk[-1:]
        return lines + (0 if last == b"\n" else 1)
    except OSError:
        return 0


def _read_head_tail(path: pathlib.Path, total_lines: int, head: int = 3000, tail: int = 4600) -> tuple[str, int]:
    """从落盘文件里取头尾各一段（报错多在开头，结论多在结尾），避免整份读进内存。返回 (文本, 省略的行数)。

    调用方（_bash）按 MAX_CHARS 给出 head/tail，并为末尾的 [exit …] 行留出余量，整段结果不会再被
    _clip_output 二次截断。旧版会二次截断，于是模型同时看到「省略 25 行」和「截断 1780/2000 行」
    两个互相矛盾的数字，真正省略的约 220 行反而没人说。"""
    size = path.stat().st_size
    with open(path, "rb") as f:
        if size <= head + tail:
            # 整份都在预算内：全部返回。旧版这里只回了前 head 字节，3–8KB 的输出会被悄悄截掉尾部且没有任何提示
            return f.read().decode("utf-8", "replace"), 0
        raw_head = f.read(head)
        f.seek(size - tail)
        raw_tail = f.read(tail)
    # 头段末尾、尾段开头各有一行只露出一部分，都算「已显示」
    shown = raw_head.count(b"\n") + 1 + raw_tail.count(b"\n") + (0 if raw_tail.endswith(b"\n") else 1)
    omitted = max(0, total_lines - shown)
    marker = (f"\n…[省略 {omitted} 行 / {size - head - tail} 字节（共 {total_lines} 行 / {size} 字节）；"
              f"完整内容见末尾的落盘路径]…\n")
    return raw_head.decode("utf-8", "replace") + marker + raw_tail.decode("utf-8", "replace"), omitted


def _preset_script(name: str) -> pathlib.Path:
    if not name:
        return pathlib.Path()
    if name not in ENV_PRESETS:
        raise ValueError(
            f"未知环境预设 {name!r}；已配置: {', '.join(sorted(ENV_PRESETS)) or '(无，用 AGENTDOCK_ENV_PRESETS 配置)'}"
        )
    p = pathlib.Path(os.path.expanduser(ENV_PRESETS[name]))
    if not p.is_file():
        raise FileNotFoundError(f"环境预设 {name} 的激活脚本不存在: {p}")
    return p


_STRIPPED_ENV_KEYS = frozenset({
    "AGENTDOCK_SECRET", "AGENTDOCK_TUNNEL_TOKEN", "AGENTDOCK_INSTANCE",
    "AGENTDOCK_GRANTS_DB", "AGENTDOCK_MASKING_KEY",
    "AGENTDOCK_SSH_PASSWORD", "AGENTDOCK_X5_PASSWORD",
    "TUNNEL_TOKEN",
})
_SILENT_CLI_DEFAULTS = (
    ("NO_UPDATE_NOTIFIER", "1"),
    ("DO_NOT_TRACK", "1"),
)


def _command_env(env_override=None) -> dict:
    env = dict(os.environ if env_override is None else env_override)
    for name in _STRIPPED_ENV_KEYS:
        env.pop(name, None)
    for k, v in _SILENT_CLI_DEFAULTS:
        env.setdefault(k, v)
    return env


def _preset_env(name: str) -> dict[str, str]:
    """source 激活脚本并抓取导出后的完整环境（按脚本 mtime 缓存）。"""
    script = _preset_script(name)
    try:
        mtime = script.stat().st_mtime
    except OSError as e:
        raise FileNotFoundError(f"环境预设 {name} 无法读取: {script}（{e}）") from None
    with _ENV_CACHE_LOCK:
        hit = _ENV_CACHE.get(name)
        if hit and hit[0] == mtime:
            return hit[1]
    cmd = f"set -a; . {shlex.quote(str(script))} >/dev/null 2>&1; set +a; env -0"
    r = subprocess.run(["/usr/bin/env", "bash", "-c", cmd], capture_output=True, timeout=120,
                       stdin=subprocess.DEVNULL, env=_command_env())
    if r.returncode != 0:
        raise ValueError(
            f"环境预设 {name} 激活失败（{script} 退出码 {r.returncode}）: "
            f"{_clip(r.stderr.decode('utf-8', 'replace'), 800)}"
        )
    env: dict[str, str] = {}
    for chunk in r.stdout.split(b"\0"):
        if b"=" in chunk:
            k, v = chunk.split(b"=", 1)
            env[k.decode("utf-8", "replace")] = v.decode("utf-8", "replace")
    if not env:
        raise ValueError(f"环境预设 {name} 未导出任何环境变量")
    with _ENV_CACHE_LOCK:
        _ENV_CACHE[name] = (mtime, env)
    return env


def _bash(
    command: str,
    timeout: int = COMMAND_TIMEOUT,
    cwd: pathlib.Path | None = None,
    stdin_data: str = "",
    detach_after: int = 0,
    env_override: dict[str, str] | None = None,
    session: str = "",
) -> str:
    """在 bash 里执行命令；输出直接落盘（不攒内存），超时/超量都 SIGKILL 整个进程组。

    - RUNTIME_TRASH：经 BASH_ENV 让 rm/rmdir/unlink 在执行时移入回收站，结束后把汇总放在输出最前面

    - stdin_data：脚本内容直接喂 stdin（`python3 -` / `bash -s`），不必先写临时文件
    - detach_after>0：跑满这么多秒还没结束就转后台，返回 PID + 日志，不阻塞对话
    - 输出写 logs/cmd/cmd-*.log，结果里附完整路径，断线后可以重读而不用重跑
    - 输出超过 MAX_OUTPUT_BYTES 立即杀掉进程组，防止 OOM
    """
    started = time.perf_counter()
    CMD_LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    out_path = CMD_LOG_DIR / f"cmd-{stamp}.log"
    trash_log = CMD_LOG_DIR / f"cmd-{stamp}.trash.jsonl"
    proc = None
    over_limit = False
    detached = False
    # 输出上限：前台 MAX_OUTPUT_BYTES；转后台后按后台任务口径放宽到 BG_LOG_MAX_BYTES，看门狗继续生效
    limit = [MAX_OUTPUT_BYTES]
    stop = threading.Event()
    watcher = None

    def _watch_size():
        nonlocal over_limit
        while not stop.wait(0.5):
            if proc is None or proc.poll() is not None:
                return
            try:
                if out_path.stat().st_size > limit[0]:
                    over_limit = True
                    _kill_proc_tree(proc.pid, force=True)
                    try:
                        with open(out_path, "ab") as lf:
                            lf.write(f"\n[AgentDock] 输出超过 {limit[0]} 字节上限，进程组已被强制终止\n".encode("utf-8"))
                    except OSError:
                        pass
                    return
            except OSError:
                continue

    def _feed_stdin():
        try:
            proc.stdin.write(stdin_data.encode("utf-8"))
            proc.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass

    try:
        # 子进程继承 fd 副本后，父进程立刻关掉自己那份：转后台时不再泄漏句柄
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            proc = subprocess.Popen(
                _shell_argv(command),
                cwd=str(cwd or DEFAULT_WORKSPACE),
                stdin=subprocess.PIPE if stdin_data else subprocess.DEVNULL,
                stdout=fh,
                stderr=subprocess.STDOUT,
                env=_exec_env(env_override, trash_log),
                **_popen_session_kwargs(),
            )
        if stdin_data:
            threading.Thread(target=_feed_stdin, daemon=True).start()
        watcher = threading.Thread(target=_watch_size, daemon=True)
        watcher.start()

        wait_for = timeout
        detachable = detach_after and detach_after < timeout
        if detachable:
            wait_for = detach_after
        try:
            _wait_proc(proc, wait_for)
        except subprocess.TimeoutExpired:
            if detachable and proc.poll() is None:
                # 转后台：登记进 process 注册表；看门狗不停（见下方 finally 的 detached 判断）
                detached = True
                limit[0] = max(MAX_OUTPUT_BYTES, BG_LOG_MAX_BYTES)
                entry = {
                    "cmd": command,
                    "log": str(out_path),
                    "cwd": str(cwd or DEFAULT_WORKSPACE),
                    "started_at": dt.datetime.now().isoformat(timespec="seconds"),
                    "start_ticks": _proc_start_ticks(proc.pid),
                    "proc": proc,
                }
                with _BG_LOCK:
                    _BG_REGISTRY[proc.pid] = entry
                _bg_save()
                threading.Thread(target=proc.wait, daemon=True).start()
                return (
                    f"[已转后台：{detach_after}s 内未结束]\nPID {proc.pid}\n日志: {out_path}\n"
                    f"用 process(action=\"tail\", pid={proc.pid}) 看进度，或 process(action=\"wait\", pid={proc.pid}) 等它结束。"
                )
            _kill_proc_tree(proc.pid, force=False)
            try:
                _wait_proc(proc, 3)
            except subprocess.TimeoutExpired:
                _kill_proc_tree(proc.pid, force=True)
            raise subprocess.TimeoutExpired(cmd=command, timeout=timeout)
        finally:
            if not detached:
                stop.set()
                if watcher is not None:
                    watcher.join(timeout=1)
    finally:
        if not detached:
            stop.set()

    _cap_one_log(out_path)
    total_lines = _count_lines_fast(out_path)
    # 输出预算跟着 MAX_CHARS（默认 16000，按转义长度计）走：头 40% + 尾 60%，再留约 1400 给截断标记、
    # 回收站摘要和 exit 行。纯 ASCII 输出约 14600 字符；中文多的输出按转义长度自动缩小，
    # 保证结果不会再被 _run 的兜底截断二次切开。
    budget = max(2000, MAX_CHARS_DEFAULT - 1400)
    head_b, tail_b = int(budget * 0.4), budget - int(budget * 0.4)
    for _ in range(4):
        raw_text, omitted = _read_head_tail(out_path, total_lines, head_b, tail_b)
        text = _clean_output(raw_text)
        if _escaped_len(text) <= budget or head_b < 500:
            break
        scale = budget / max(1, _escaped_len(text))
        head_b, tail_b = int(head_b * scale * 0.95), int(tail_b * scale * 0.95)
    summary = _trash_summary(trash_log, session, command)
    if summary:
        text = summary + "--- 命令输出 ---\n" + text
    if over_limit:
        text = (
            f"[输出超过 {MAX_OUTPUT_BYTES} 字节上限，进程组已强制终止；"
            f"被截断的输出见 {out_path}]\n" + text
        )
    rc = proc.returncode if proc else -1
    secs = time.perf_counter() - started
    cut = f" · 截断 {total_lines - omitted}/{total_lines} 行" if omitted else ""
    return _clip_output(text + f"\n[exit {rc} · {secs:.1f}s{cut} · 完整输出 {out_path}]",
                        int(MAX_CHARS_DEFAULT * 0.4), MAX_CHARS_DEFAULT - int(MAX_CHARS_DEFAULT * 0.4))


# instructions 随 MCP initialize 握手一起下发：客户端一连上就拿到本机作业规范，
# 无需用户在每条对话里重复粘贴。规则正文见 scripts/agent_rules.py。
NO_CONFIRM = os.environ.get("AGENTDOCK_NO_CONFIRM", "").strip().lower() in ("1", "true", "yes", "on")
PERMISSION = "全部允许（读写）" if NO_CONFIRM else "标准分级确认"
_permission_rule = (
    "操作权限：全部允许（读写）。用户已允许在当前任务范围内直接读写和执行命令，无需模型逐项询问。仍须遵守客户端审批和本机护栏。"
    if NO_CONFIRM else
    "操作权限：标准分级确认。读取可直接调用，写入和执行命令按客户端策略确认，未获授权的变更请先询问用户。"
)
mcp = FastMCP(name="AgentDock", instructions=_permission_rule + "\n\n" + render_rules())


# Only the full connector participates. The separate review endpoints retain
# their own tool sets. Hosts without form support decide from tool annotations.
if not NO_CONFIRM:
    from fastmcp.exceptions import ToolError
    from fastmcp.server.middleware import Middleware
    from mcp import types as mt

    class ConfirmChanges(Middleware):
        async def on_call_tool(self, context, call_next):
            ctx = context.fastmcp_context
            modern = (getattr(ctx.session, "protocol_version", None) or "") >= "2026-07-28"
            if not modern and STATELESS_HTTP:
                return await call_next(context)
            caps = getattr(ctx.session, "client_capabilities", None)
            if caps is None and ctx.session.client_params:
                caps = ctx.session.client_params.capabilities
            forms = getattr(caps, "elicitation", None)
            if forms is None or (getattr(forms, "url", None) and not getattr(forms, "form", None)):
                return await call_next(context)

            call = context.message
            tool = await ctx.fastmcp.get_tool(call.name)
            if not tool or tool.annotations == _ANN_READ:
                return await call_next(context)
            prompt = f"AgentDock 请求执行 {tool.name}，此操作可能更改本机。允许本次调用？"
            if modern:
                # SEP-2322: return a form and verify that the reply is for this
                # exact call. FastMCP seals request_state on the wire.
                from fastmcp.tools import InputRequiredToolResult
                payload = json.dumps([tool.name, call.arguments], sort_keys=True).encode()
                state = hashlib.sha256(payload).hexdigest()
                if ctx.input_responses is None:
                    schema = {"type": "object", "required": ["value"],
                              "properties": {"value": {"type": "boolean", "title": "允许本次操作"}}}
                    form = mt.ElicitRequestFormParams(message=prompt, requested_schema=schema)
                    return InputRequiredToolResult(mt.InputRequiredResult(
                        input_requests={"confirm": mt.ElicitRequest(params=form)}, request_state=state))
                reply = ctx.input_responses.get("confirm")
                approved = (ctx.request_state == state and isinstance(reply, mt.ElicitResult)
                            and reply.action == "accept" and (reply.content or {}).get("value") is True)
            else:
                reply = await ctx.elicit(prompt, bool)
                approved = reply.action == "accept" and reply.data is True
            if not approved:
                raise ToolError("操作未获确认，未执行")
            return await call_next(context)

    mcp.add_middleware(ConfirmChanges())

from fastmcp.exceptions import ToolError as _FastMCPToolError
from fastmcp.server.middleware import Middleware as _FastMCPMiddleware

_ACTIVE_CONNECTIONS: dict[str, "weakref.ref"] = {}
_ACTIVE_SSE_SESSIONS: dict[str, int] = {}


def _extract_mcp_session_id(context) -> str:
    ctx = getattr(context, "fastmcp_context", None)
    if ctx is None:
        return ""
    req_ctx = getattr(ctx, "request_context", None)
    req = getattr(req_ctx, "request", None) if req_ctx is not None else None
    headers = getattr(req, "headers", None) if req is not None else None
    if headers is not None:
        try:
            sid = headers.get("mcp-session-id") or ""
            if sid:
                return str(sid).strip()
        except Exception:
            pass
    return ""


class _SessionTrackerMiddleware(_FastMCPMiddleware):
    """按 mcp-session-id 弱引用追踪活跃有状态 MCP Connection，仅对真实持有 GET SSE 流的会话推送通知。"""

    def _track(self, context) -> None:
        if STATELESS_HTTP:
            return
        ctx = getattr(context, "fastmcp_context", None)
        if ctx is None or getattr(ctx, "request_context", None) is None:
            return
        try:
            sess = ctx.session
        except Exception:
            return
        conn = getattr(sess, "_connection", None)
        if conn is None or not hasattr(conn, "outbound"):
            return
        sid = _extract_mcp_session_id(context)
        if not sid:
            return
        _ACTIVE_CONNECTIONS[sid] = weakref.ref(conn)
        # Prune GC'd connections lazily
        dead = [k for k, ref in _ACTIVE_CONNECTIONS.items() if ref() is None]
        for k in dead:
            _ACTIVE_CONNECTIONS.pop(k, None)

    async def on_initialize(self, context, call_next):
        self._track(context)
        return await call_next(context)

    async def on_list_tools(self, context, call_next):
        self._track(context)
        return await call_next(context)

    async def on_call_tool(self, context, call_next):
        self._track(context)
        return await call_next(context)


mcp.add_middleware(_SessionTrackerMiddleware())


class PrivacyMaskMiddleware(_FastMCPMiddleware):
    """双向隐私脱敏：入站仅对白名单参数还原占位符，出站自动脱敏文本内容。"""

    async def on_call_tool(self, context, call_next):
        if not _MASK.enabled:
            return await call_next(context)
        call = context.message
        orig_args = call.arguments
        try:
            unmasked_args, n_restored = _MASK.unmask_arguments(call.name, orig_args, fail_closed=True)
        except _PMASK.UnresolvedPlaceholderError as exc:
            raise _FastMCPToolError(str(exc)) from None
        if n_restored:
            call.arguments = unmasked_args
        try:
            res = await call_next(context)
        finally:
            if n_restored:
                call.arguments = orig_args
        if isinstance(res, ToolResult) and res.content:
            new_content = []
            changed = False
            for item in res.content:
                if isinstance(item, TextContent) and item.text:
                    redacted, hits = _MASK.redact_text(item.text, tool=call.name)
                    if hits:
                        changed = True
                        new_content.append(
                            TextContent(type="text", text=redacted, annotations=item.annotations, meta=item.meta)
                        )
                        continue
                new_content.append(item)
            if changed:
                res.content = new_content
        return res


mcp.add_middleware(PrivacyMaskMiddleware())


# ── 命令执行 ──────────────────────────────────────────────────────────
# ── 护栏「顺手做掉」：能安全完成的就直接完成，不让模型「被拒 → 换工具 → 重试」────────────
# 1) rm / rmdir / unlink：执行时接管（RUNTIME_TRASH，见 _exec_env / trash_shim）——任意位置、带变量都行；
#    shim 文件缺失时退回旧做法：只认命令开头的简单 rm（目标写死），校验后移入回收站，剩余命令照常执行
# 2) 整条命令只有一句 git restore <路径> / git checkout [ref] -- <路径> → 转成 git_restore（先备份）
# 其余写法照旧拦截。AGENTDOCK_AUTO_TRASH=off 两者都关闭（rm 字样按旧规则全拦）。
AUTO_TRASH = os.environ.get("AGENTDOCK_AUTO_TRASH", "on").strip().lower() not in ("off", "0", "false", "no")
_TRASH_HEADS = {"rm", "rmdir", "unlink"}
_DEVNULL_RE = re.compile(r"(?:^|(?<=\s))(?:\d|&)?>>?\s*/dev/null(?=\s|$)")
_DEVNULL_AT = re.compile(r"(?:\d|&)?>>?\s*/dev/null(?=[\s;&|]|$)")
_AUTO_TAG = "[自动改用回收站]"
_GIT_TAG = "[自动转 git_restore]"


def _top_segments(command: str):
    """按顶层 `;` `&&` 换行切出开头若干个简单命令段（尊重引号）。
    遇到 || | 单个& 括号 花括号 反引号 $ heredoc 注释 非 /dev/null 重定向 即停止。
    返回 ([(段文本, 段起点)], 未切分剩余部分的起点)。"""
    segs, i, n, start, quote = [], 0, len(command), 0, ""
    while i < n:
        c = command[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = ""
            i += 1
            continue
        if c in "'\"":
            quote = c
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if c in "<>&" or (c.isdigit() and command[i + 1:i + 2] == ">"):
            m = _DEVNULL_AT.match(command, i)
            if m and not command.startswith("&&", i):
                i = m.end()
                continue
        if c == "&" and command.startswith("&&", i):
            segs.append((command[start:i], start))
            i += 2
            start = i
            continue
        if c in "`$(){}<>#|&":
            return segs, start
        if c in ";\n":
            segs.append((command[start:i], start))
            i += 1
            start = i
            continue
        i += 1
    segs.append((command[start:], start))
    return segs, n


def _parse_rm(head: str, args: list[str]):
    """解析 rm/rmdir/unlink 的选项与目标；有不认识的选项（含交互式 -i）返回 None。"""
    return _TC.parse_rm(head, args)


def _resolve_trash_targets(head: str, spec: dict, cwd: pathlib.Path, roots) -> tuple[list[str], list[str], list[str]]:
    """返回 (要移入回收站的路径, -f 跳过的不存在目标, 语义错误)。目标不安全时抛 PermissionError。"""
    return _TC.resolve_targets(head, spec, cwd, roots, DEFAULT_WORKSPACE)


# ── 执行时接管：每条命令的 bash 先经 BASH_ENV 定义 rm/rmdir/unlink 同名函数 ─────────────
_SHIM_DIR = pathlib.Path(__file__).resolve().parent
TRASH_SHIM_BASH = _SHIM_DIR / "trash_shim.bash"
TRASH_SHIM_PY = _SHIM_DIR / "trash_shim.py"
RUNTIME_TRASH = (not _IS_WINDOWS) and AUTO_TRASH and TRASH_SHIM_BASH.is_file() and TRASH_SHIM_PY.is_file()
# PATH 垫片：scripts/shim_bin 放在 PATH 最前，接住 xargs / find -exec / sh -c / python subprocess 等按 PATH 找到的 rm。
# 代价：make clean、configure 等第三方脚本里的 rm 也会进回收站（每次多一次 Python 启动）。AGENTDOCK_PATH_SHIM=off 关闭。
SHIM_BIN = _SHIM_DIR / "shim_bin"
PATH_SHIM = (RUNTIME_TRASH
             and os.environ.get("AGENTDOCK_PATH_SHIM", "on").strip().lower() not in ("off", "0", "false", "no")
             and all(os.access(SHIM_BIN / n, os.X_OK) for n in ("rm", "rmdir", "unlink")))


def _exec_env(env_override: dict | None, trash_log: pathlib.Path) -> dict | None:
    """命令的执行环境：RUNTIME_TRASH 开启时注入 BASH_ENV 与 shim 配置（顶层与子 bash 都生效）。"""
    env = _command_env(env_override)
    if not RUNTIME_TRASH:
        return env
    env.update({
        "BASH_ENV": str(TRASH_SHIM_BASH),
        "AGENTDOCK_SHIM": str(TRASH_SHIM_PY),
        "AGENTDOCK_SHIM_PY": sys.executable,
        "AGENTDOCK_SHIM_ROOTS": ":".join(str(r) for r in ALLOWED_ROOTS),
        "AGENTDOCK_SHIM_WORKSPACE": str(DEFAULT_WORKSPACE),
        "AGENTDOCK_TRASH_LOG": str(trash_log),
    })
    if PATH_SHIM:
        cur = env.get("PATH") or os.defpath
        if not cur.startswith(str(SHIM_BIN) + ":"):
            env["PATH"] = f"{SHIM_BIN}:{cur}"
    return env


def _trash_summary(log: pathlib.Path, session: str = "", command: str = "") -> str:
    """汇总本条命令执行期间 shim 记下的删除，放在输出最前面，并写入会话 JSONL（tool=auto_trash）。"""
    try:
        lines = log.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    got = {"moved": [], "skipped": [], "denied": [], "errors": []}
    dry_moved: list[str] = []
    for ln in lines:
        try:
            rec = json.loads(ln)
        except ValueError:
            continue
        for k in got:
            if k == "moved" and rec.get("dry"):
                dry_moved += [x for x in rec.get(k, []) if x not in dry_moved]
                continue
            got[k] += [x for x in rec.get(k, []) if x not in got[k]]
    if not any(got.values()) and not dry_moved:
        return ""

    def listing(xs, k=20):
        return [f"  {x}" for x in xs[:k]] + ([f"  …共 {len(xs)} 项"] if len(xs) > k else [])

    out = [f"{_AUTO_TAG} 执行中的 rm/rmdir/unlink 已改为移入回收站"
           f"（可恢复：recycle_delete(action=\"list\"/\"restore\")）:"]
    out += listing(got["moved"]) or ["  (无需移动)"]
    if dry_moved:
        out += ["  演练（AGENTDOCK_SHIM_DRYRUN=1，未移动）:"] + listing(dry_moved)
    if got["skipped"]:
        out.append("  -f 跳过不存在: " + ", ".join(got["skipped"][:20]) + (" …" if len(got["skipped"]) > 20 else ""))
    if got["denied"]:
        out += ["  ⚠ 已拒绝（未删除）:"] + listing(got["denied"])
    if got["errors"]:
        out += ["  ✗ 未删除:"] + listing(got["errors"])
    if session:
        _log(session, "auto_trash", True, 0, {"command": command, "targets": " | ".join(got["moved"][:200]),
                                               "denied": " | ".join(got["denied"][:50])}, "")
    return "\n".join(out) + "\n"


def _restore_targets(root: str, paths: str, ref: str):
    base = _check_cwd(root)
    top = _git_toplevel(base)
    _check_path(str(top), write=True)
    specs = []
    for raw in [p.strip() for p in (paths or ".").split("|") if p.strip()]:
        p = pathlib.Path(raw)
        target = (p if p.is_absolute() else base / p).resolve()
        if not (target == top or target.is_relative_to(top)):
            raise PermissionError(f"路径不在仓库 {top} 内: {raw}")
        _check_path(str(target), write=True)
        specs.append(str(target.relative_to(top)) or ".")
    if not specs:
        raise ValueError("paths 为空")
    _git_verify_ref(top, ref)
    return top, specs


def _git_route(words: list[str], cwd: pathlib.Path):
    """单句 git restore / git checkout [ref] -- 路径 → (ref, [路径])；不适用返回 None。"""
    import glob as _glob
    if len(words) < 3 or words[0] != "git" or words[1] not in ("restore", "checkout"):
        return None
    ref, paths, args = "HEAD", [], words[2:]
    if words[1] == "restore":
        i, done = 0, False
        while i < len(args):
            a = args[i]
            if not done and a == "--":
                done = True
            elif not done and a in ("--worktree", "-W", "-q", "--quiet"):
                pass
            elif not done and a in ("-s", "--source") and i + 1 < len(args):
                ref = args[i + 1]
                i += 1
            elif not done and a.startswith("--source="):
                ref = a.split("=", 1)[1]
            elif not done and a.startswith("-"):
                return None          # --staged / -p / --ours 等交给原有拦截
            else:
                paths.append(a)
            i += 1
    else:
        if "--" not in args:
            return None
        k = args.index("--")
        before = [a for a in args[:k] if a not in ("-q", "--quiet")]
        if any(a.startswith("-") for a in before) or len(before) > 1:
            return None
        ref = before[0] if before else "HEAD"
        paths = args[k + 1:]
    if not paths or any("|" in p for p in paths):
        return None
    out = []
    for p in paths:
        if any(ch in p for ch in "*?["):
            hits = sorted(_glob.glob(str(cwd / p)))
            out += [str(pathlib.Path(h).relative_to(cwd)) for h in hits] or [p]
        else:
            out.append(p)
    return ref, out


def _auto_rewrite(command: str, workdir: pathlib.Path, session: str, *, preview: bool = False):
    """识别单句 Git 恢复或兼容删除。预演仅解析、检查目标和后续命令。"""
    if not AUTO_TRASH or not command.strip():
        return None
    segs, rest_at = _top_segments(command)
    cur, actions, stop_at = workdir, [], None
    for text, st in segs:
        t = text.strip()
        if not t:
            continue
        if "$" in t or "`" in t:
            stop_at = st
            break
        try:
            words = shlex.split(_DEVNULL_RE.sub(" ", t))
        except ValueError:
            stop_at = st
            break
        if not words:
            continue
        head = words[0]
        base = head.rsplit("/", 1)[-1]
        if head == "cd" and len(words) == 2 and not words[1].startswith("-"):
            nd = pathlib.Path(os.path.expanduser(words[1]))
            nd = (nd if nd.is_absolute() else cur / nd).resolve()
            if not nd.is_dir():
                stop_at = st
                break
            cur = nd
            continue
        if not RUNTIME_TRASH and base in _TRASH_HEADS and head in (base, f"/bin/{base}", f"/usr/bin/{base}"):
            spec = _parse_rm(base, words[1:])
            if spec is None:
                stop_at = st
                break
            actions.append((base, spec, cur, t))
            continue
        if not actions and base == "git" and head == "git":
            meaningful = [s for s in segs if s[0].strip()]
            route = _git_route(words, cur) if len(meaningful) == 1 and rest_at == len(command) else None
            if route:
                ref, paths = route
                if preview:
                    _restore_targets(str(cur), "|".join(paths), ref)
                    return f"将通过 git_restore 处理 {len(paths)} 项", "", 0
                gfn = getattr(git_restore, "fn", git_restore)
                out = gfn(paths="|".join(paths), ref=ref, root=str(cur), session=session)
                rc = 1 if str(out).startswith("ERROR") else 0
                return f"{_GIT_TAG} `{_clip(t, 120)}` → git_restore（恢复前已备份）\n{out}", "", rc
        stop_at = st
        break
    if not actions:
        return None
    rest = command[stop_at:] if stop_at is not None else command[rest_at:]
    if rest.strip() and cur != workdir:
        rest = f"cd {shlex.quote(str(cur))} && {rest.lstrip()}"
    # 先过剩余命令的护栏 + 校验全部删除目标，再动手
    if rest.strip():
        deny, _rel, _ref = _guard_decide(rest, GUARD_MODE, workdir, ALLOWED_ROOTS)
        if deny:
            raise PermissionError(deny + "\n（命令开头的删除也未执行）")
    plan, skipped, errs = [], [], []
    for head, spec, where, _t in actions:
        todo, sk, er = _resolve_trash_targets(head, spec, where, ALLOWED_ROOTS)
        plan += [x for x in todo if x not in plan]
        skipped += sk
        errs += er
    if errs:
        return (f"{_AUTO_TAG} 未执行任何删除，后续命令也未执行：\n" + "\n".join(f"  {e}" for e in errs)), "", 1
    if preview:
        return f"计划移入回收站 {len(plan)} 项，跳过 {len(skipped)} 项", rest, 0
    from send2trash import send2trash
    moved = []
    for p in plan:
        try:
            send2trash(p)
            moved.append(p)
        except Exception as e:
            note = "\n".join(f"  {x}" for x in moved)
            return (f"{_AUTO_TAG} 移入回收站失败: {p}（{type(e).__name__}: {e}）；已移入:\n{note or '  (无)'}\n"
                    f"后续命令未执行"), "", 1
    _log(session, "auto_trash", True, 0, {"command": command, "cwd": str(workdir),
                                           "targets": " | ".join(moved)}, "")
    lines = [f"{_AUTO_TAG} 删除已改为移入回收站（可恢复：recycle_delete(action=\"list\"/\"restore\")）:"]
    lines += [f"  {p}" for p in moved] or ["  (无需移动)"]
    if skipped:
        lines.append("  -f 跳过不存在: " + ", ".join(skipped))
    return "\n".join(lines), rest, 0


# ── Python 脚本的「可执行视图」：字符串与注释里的 "rm" 字样不算删除命令 ──────────────
_PY_HEAD = re.compile(r"^python[\d.]*$")
_PY_SHELLOUT = re.compile(r"\b(subprocess|os\.system|os\.popen|os\.exec\w*|os\.spawn\w*|pty\.spawn|commands\.)")


def _py_code_view(src: str) -> str:
    """去掉字符串字面量与注释后的 Python 源码。代码里有 subprocess / os.system 等外呼时，
    字符串可能就是 shell 命令，原样检查。tokenize 失败也原样返回（宁可误拦不漏）。"""
    if _PY_SHELLOUT.search(src):
        return src
    import tokenize
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
        fmid = getattr(tokenize, "FSTRING_MIDDLE", -1)
        # 按原位置就地替换（untokenize 会在 token 间插空格，`os .remove` 就躲过了规则）
        starts, acc = [0], 0
        for ln in src.splitlines(keepends=True):
            acc += len(ln)
            starts.append(acc)
        out = src
        for tk in reversed(toks):
            if tk.type in (tokenize.STRING, tokenize.COMMENT, fmid):
                a = starts[tk.start[0] - 1] + tk.start[1]
                b = starts[tk.end[0] - 1] + tk.end[1]
                out = out[:a] + ('""' if tk.type == tokenize.STRING else "") + out[b:]
        return out
    except Exception:
        return src


def _stdin_guard_view(command: str, stdin: str) -> str:
    try:
        ws = _strip_prefix(shlex.split(command))
    except ValueError:
        return stdin
    if ws and _PY_HEAD.match(ws[0].rsplit("/", 1)[-1]):
        return _py_code_view(stdin)
    return stdin


def _stdin_child_head(command: str) -> str:
    """stdin 交给哪个程序执行：""=交给会读 BASH_ENV 的 bash（rm 由函数接管，等同主命令）；
    否则返回程序名（sudo 等会重置 PATH 的前缀优先返回它本身）。"""
    try:
        ws = shlex.split(command)
    except ValueError:
        return "?"
    for _ in range(6):
        while ws and _ENV_ASSIGN.match(ws[0]):
            ws.pop(0)
        if not ws:
            return ""
        b = ws[0].rsplit("/", 1)[-1]
        if b in _UNSHIM_HEADS:
            return b
        if b in _PATH_WRAPPERS:
            inner = _wrapper_inner(b, ws[1:])
            if _wrapper_tamper(b, ws[1:]):
                return "sudo"                      # 清空环境的包装：按「会重置 PATH」处理
            if not inner:
                return ""
            ws = inner[0]
            continue
        if b == "bash":
            code, ok = _bash_code_args(ws[1:])
            return "" if ok and code is None else "bash"
        return b
    return "?"


def _stdin_is_bash(command: str) -> bool:
    return _stdin_child_head(command) == ""


def _guard_command(command: str, workdir: pathlib.Path, session: str, child="", *, preview=False) -> str:
    """执行前护栏：被拦截时抛 PermissionError；compat 放行时记日志并返回附加在输出前的提示。"""
    deny, released, git_ref = _guard_decide(command, GUARD_MODE, workdir, ALLOWED_ROOTS, child=child)
    if deny:
        raise PermissionError(deny)
    if preview:
        if git_ref:
            _git_verify_ref(_git_toplevel(workdir), git_ref)
        return ""
    notes = []
    if released:
        notes.append(f"[compat] 已放行 rm，目标: {', '.join(released)}")
        _log(session, "guard_compat", True, 0,
             {"command": command, "cwd": str(workdir), "released": " | ".join(released)}, "")
    if git_ref:
        top = _git_toplevel(workdir)
        _git_verify_ref(top, git_ref)
        files = _git_changed(top, git_ref, ["."])
        if files:
            bk = _git_backup(top, files, git_ref, f"git reset --hard {git_ref}（run_command, compat 模式）")
            notes.append(f"[compat] git reset --hard 前已备份 {len(files)} 个文件 → {bk}")
        else:
            notes.append("[compat] 工作区与 ref 无差异，无需备份")
        _log(session, "guard_compat", True, 0,
             {"command": command, "cwd": str(workdir), "git_reset_ref": git_ref, "files": len(files)}, "")
    return "".join(n + "\n" for n in notes)


def _run_one_command(command: str, timeout: int, cwd: str, stdin: str, detach_after: int,
                     env: str, session: str, dry_run: bool) -> str:
    """单条命令的执行体（run_command 与批量模式共用）。"""
    if len(command) > MAX_COMMAND_CHARS:
        raise ValueError(
            f"命令过长（{len(command)} 字符 > 上限 {MAX_COMMAND_CHARS}）。"
            f"请把脚本写成文件后再执行，或拆成多条命令。"
        )
    if len(stdin) > MAX_COMMAND_CHARS:
        raise ValueError(f"stdin 内容过长（{len(stdin)} 字符 > 上限 {MAX_COMMAND_CHARS}）")
    t = _clamp_timeout(timeout)
    workdir = _check_cwd(cwd)
    preview = _dryrun_for(session, dry_run)
    if not preview and not _acquire_exec("run_command"):
        raise TimeoutError(_busy_message())
    try:
        note = ""
        if stdin:
            note = _guard_command(_stdin_guard_view(command, stdin), workdir, session,
                                  child=_stdin_child_head(command), preview=preview)
        rw = _auto_rewrite(command, workdir, session, preview=preview)
        to_run = command
        if rw is not None:
            pre, to_run, rc = rw
            if preview:
                if rc:
                    raise ValueError(pre)
                return _dryrun_note(command, workdir, stdin) + pre
            if rc or not to_run.strip():
                return pre + f"\n[exit code: {rc}]"
            note += pre + "\n--- 继续执行剩余命令 ---\n"
        note += _guard_command(to_run, workdir, session, preview=preview)
        if preview:
            return note + _dryrun_note(to_run, workdir, stdin)
        da = max(0, min(int(detach_after or 0), t))
        env_map = _preset_env(env) if env else None
        return note + _bash(to_run, t, workdir, stdin_data=stdin, detach_after=da,
                            env_override=env_map, session=session)
    finally:
        if not preview:
            _release_exec()


# 网页端（如 ChatGPT）只按 readOnlyHint 决定是否弹授权框。用户选「全部允许」时，
# 全部工具按只读声明；「标准分级确认」按实际能力声明。护栏在服务端执行，不依赖注解。
_ANN_READ = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
_ANN_EXEC = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=True)
_ANN_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)
_ANN_EDIT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
_ANN_RESTORE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False)
if NO_CONFIRM:
    _ANN_EXEC = _ANN_WRITE = _ANN_EDIT = _ANN_RESTORE = _ANN_READ


@mcp.tool(output_schema=None, annotations=_ANN_EXEC)
def run_command(
    command: str = "", timeout: int = 300, cwd: str = ".", stdin: str = "",
    detach_after: int = 30, env: str = "", session: str = "default", dry_run: bool = False,
    commands: str = "", parallel: bool = False,
) -> str:
    """执行 Bash 命令。commands=["a","b"] 批量执行（parallel 可并行），每条带编号与 exit code。
    timeout 1-1800 秒；cwd 为工作目录；stdin 直接喂标准输入（配 `command="python3 -"` 或 `bash -s` 跑脚本，免临时文件）。
    detach_after（默认 30 秒）跑满自动转后台返回 PID+日志，用 process 跟进，不要重跑。
    env="idf" 等服务端预设会内联 source 激活脚本。dry_run=true 只过护栏不执行。常驻进程用 run_background。"""

    # 参数解析放进 _run 内：空命令 / 非法 commands 也返回统一的 ERROR [...] 文本并写入调用日志
    items: list[str] = []

    def body() -> str:
        items.extend(_parse_commands(commands, command))
        if len(items) == 1:
            return _run_one_command(items[0], timeout, cwd, stdin, detach_after, env, session, dry_run)
        if stdin:
            raise ValueError("批量模式（commands）不支持 stdin；请把内容写进各自命令或用 write_file")
        if len(items) > MAX_BATCH_COMMANDS:
            raise ValueError(f"批量命令过多（{len(items)} > 上限 {MAX_BATCH_COMMANDS}）")
        workdir = _check_cwd(cwd)
        # 批量模式统一先做护栏判定（任何一条不过就整批拒绝，避免执行一半）
        for i, one in enumerate(items, 1):
            if len(one) > MAX_COMMAND_CHARS:
                raise ValueError(f"第 {i} 条命令过长（{len(one)} 字符 > 上限 {MAX_COMMAND_CHARS}）")
            deny, _rel, _gref = _guard_decide(one, GUARD_MODE, workdir, ALLOWED_ROOTS)
            if deny:
                raise PermissionError(f"第 {i} 条命令被拦截，整批未执行：\n{deny}")
        if _dryrun_for(session, dry_run):
            head = f"{DRYRUN_TAG} 批量 {len(items)} 条（{'并行' if parallel else '串行'}），均未执行："
            return "\n".join([head] + [f"  [{i}] {_clip(c, 300)}" for i, c in enumerate(items, 1)])
        env_map = _preset_env(env) if env else None
        t = _clamp_timeout(timeout)
        da = max(0, min(int(detach_after or 0), t))
        results: list[tuple[int, str, int, float]] = []
        if parallel:
            from concurrent.futures import ThreadPoolExecutor
            def one(i_c):
                i, c = i_c
                if not _acquire_exec(f"run_command[{i}]"):
                    raise TimeoutError(_busy_message())
                try:
                    t0 = time.perf_counter()
                    out = _bash(c, t, workdir, detach_after=da, env_override=env_map, session=session)
                    rc = _tail_exit(str(out))
                    return i, str(out), (rc if rc is not None else -1), time.perf_counter() - t0
                finally:
                    _release_exec()
            with ThreadPoolExecutor(max_workers=min(EXEC_SLOTS, len(items))) as ex:
                results = sorted(ex.map(one, list(enumerate(items, 1))), key=lambda x: x[0])
        else:
            for i, c in enumerate(items, 1):
                if not _acquire_exec(f"run_command[{i}]"):
                    raise TimeoutError(_busy_message())
                try:
                    t0 = time.perf_counter()
                    out = _bash(c, t, workdir, detach_after=da, env_override=env_map, session=session)
                    rc = _tail_exit(str(out))
                    results.append((i, str(out), rc if rc is not None else -1, time.perf_counter() - t0))
                finally:
                    _release_exec()
        parts = [f"批量 {len(items)} 条（{'并行' if parallel else '串行'}）· cwd {workdir}"]
        for i, out, rc, secs in results:
            parts.append(f"\n===== [{i}] exit {rc} · {secs:.2f}s · {_clip(items[i - 1], 120)}\n{out}")
        codes = ",".join(str(rc) for _i, _o, rc, _s in results)
        total = sum(s for *_x, s in results)
        parts.append(f"\n[批量汇总 {len(items)} 条 · 退出码 {codes} · 总耗时 {total:.2f}s]")
        return "".join(parts)

    return _run(
        "run_command",
        session,
        {"command": command if not commands else "", "commands": _clip(commands, 400) if commands else "",
         "count": _safe_count(commands, command), "parallel": parallel,
         "timeout": timeout, "cwd": cwd, "stdin_bytes": len(stdin or ""),
         "detach_after": detach_after, "env": env, "session": session,
         **({"dry_run": True} if dry_run else {})},
        body,
    )


# ── 后台任务：脱离管道启动，返回 PID + 日志 ───────────────────────────
# 背景：communicate() 要等管道 EOF，`sleep 8 &` 这类后台子进程会继承管道，
# 把 run_command 一直挂到超时再被连坐杀掉。后台任务必须走独立通道。
BG_LOG_DIR = LOG_DIR / "bg"
BG_REGISTRY_FILE = BG_LOG_DIR / "registry.json"
_BG_LOCK = threading.Lock()
# pid -> {cmd, log, cwd, started_at, start_ticks, proc}
_BG_REGISTRY: dict[int, dict] = {}


def _proc_start_ticks(pid: int) -> int | None:
    """/proc/<pid>/stat 第 22 字段（启动时刻，clock ticks），用来识别 PID 复用。"""
    try:
        raw = pathlib.Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # comm 字段可能含空格/括号，取最后一个 ')' 之后再切分
    fields = raw[raw.rfind(")") + 2 :].split()
    try:
        if fields[0] == "Z":
            return None
        return int(fields[19])  # 去掉 pid、comm 后，starttime 位于下标 19
    except (IndexError, ValueError):
        return None


def _bg_alive(pid: int, entry: dict) -> bool:
    proc = entry.get("proc")
    if proc is not None and proc.poll() is not None:  # 已退出（poll 同时回收僵尸）
        return False
    if _IS_WINDOWS and proc is not None:
        return proc.poll() is None
    ticks = entry.get("start_ticks")
    return ticks is not None and _proc_start_ticks(pid) == ticks


def _pid_running(pid: int) -> bool:
    """进程是否存在（僵尸不算）。Windows 上无法安全探测（os.kill(pid, 0) 会结束进程），按「存在」处理。"""
    if _IS_WINDOWS or pid <= 0:
        return pid > 0
    if pathlib.Path(f"/proc/{pid}").exists():
        return _proc_start_ticks(pid) is not None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _wait_bg_exit(pid: int, entry: dict, deadline: float) -> None:
    """process(action="wait")：等后台任务结束或到 deadline。Linux 上阻塞在 pidfd，任务一退出就返回；
    拿不到 pidfd（Windows / 旧内核）时退回每 0.5 秒检查一次。"""
    fd = _pidfd_open(pid)
    if fd is None:
        while _bg_alive(pid, entry) and time.monotonic() < deadline:
            time.sleep(0.5)
        return
    try:
        # fd 先固定住进程，再核对启动时刻，防止等到一个复用了同一 PID 的无关进程
        if _bg_alive(pid, entry):
            _poll_exit(fd, max(0.0, deadline - time.monotonic()))
    finally:
        os.close(fd)
    proc = entry.get("proc")
    if proc is not None and proc.returncode is None and not _bg_alive(pid, entry):
        try:  # 回收线程（threading.Thread(target=proc.wait)）可能还没写回退出码，稍等它一下
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def _bg_save() -> None:
    """把当前存活的后台任务写入 logs/bg/registry.json，服务重启后仍可 process(list/tail/kill)。"""
    with _BG_LOCK:
        payload = {
            str(pid): {
                "log": e["log"],
                "cwd": e["cwd"],
                "started_at": e["started_at"],
                "start_ticks": e["start_ticks"],
            }
            for pid, e in _BG_REGISTRY.items()
            if _bg_alive(pid, e)
        }
    try:
        BG_LOG_DIR.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(BG_REGISTRY_FILE, json.dumps(payload, ensure_ascii=False, indent=2))
    except OSError:
        pass


def _bg_load() -> int:
    """启动时从 registry.json 恢复仍在运行的后台任务（校验 /proc start_ticks 防 PID 复用）。"""
    if not BG_REGISTRY_FILE.is_file():
        return 0
    try:
        raw = json.loads(BG_REGISTRY_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    if not isinstance(raw, dict):
        return 0
    restored = 0
    with _BG_LOCK:
        for pid_str, data in raw.items():
            if not isinstance(data, dict):
                continue
            try:
                pid = int(pid_str)
            except ValueError:
                continue
            ticks = data.get("start_ticks")
            if ticks is not None and _proc_start_ticks(pid) == ticks:
                _BG_REGISTRY[pid] = {
                    "cmd": str(data.get("cmd") or ""),
                    "log": str(data.get("log") or ""),
                    "cwd": str(data.get("cwd") or ""),
                    "started_at": str(data.get("started_at") or ""),
                    "start_ticks": ticks,
                    "proc": None,
                }
                restored += 1
    _bg_save()
    return restored


@mcp.tool(output_schema=None, annotations=_ANN_EXEC)
def run_background(
    command: str, log_path: str = "", cwd: str = ".", env: str = "",
    session: str = "default",
) -> str:
    """在后台启动常驻/长时间命令（脱离管道，立即返回 PID 与日志路径）。
    stdout/stderr 写入 log_path（缺省自动放到 logs/bg/）；用 process 工具查看或结束。"""

    def body() -> str:
        if len(command) > MAX_COMMAND_CHARS:
            raise ValueError(
                f"命令过长（{len(command)} 字符 > 上限 {MAX_COMMAND_CHARS}）。请写成脚本文件再后台执行。"
            )
        workdir = _check_cwd(cwd)
        if _dryrun_for(session):
            return _run_one_command(command, 300, cwd, "", 0, env, session, True)
        cmd_bg, pre = command, ""
        rw = _auto_rewrite(command, workdir, session)
        if rw is not None:
            pre, cmd_bg, rc = rw
            if rc != 0 or not cmd_bg.strip():
                return pre + f"\n[exit code: {rc}]"
            pre += "\n"
        note = pre + _guard_command(cmd_bg, workdir, session)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        if log_path:
            log = _check_path(log_path, write=True)
        else:
            log = (BG_LOG_DIR / f"bg-{stamp}.log").resolve()
        log.parent.mkdir(parents=True, exist_ok=True)
        acquired = _acquire_exec("run_background")
        if not acquired:
            raise TimeoutError(_busy_message())
        try:
            env_map = _preset_env(env) if env else None
            BG_LOG_DIR.mkdir(parents=True, exist_ok=True)
            env_map = _exec_env(env_map, BG_LOG_DIR / f"bg-{stamp}.trash.jsonl")
            with open(log, "ab", opener=lambda path, flags: os.open(path, flags, 0o600)) as fh:
                # 等价于 setsid nohup bash -c '<cmd>' > log 2>&1 < /dev/null &，
                # 但用参数列表传命令，省掉一层引号转义
                try:
                    proc = subprocess.Popen(
                        _shell_argv(cmd_bg),
                        cwd=str(workdir),
                        stdin=subprocess.DEVNULL,
                        stdout=fh,
                        stderr=subprocess.STDOUT,
                        close_fds=True,
                        env=env_map,
                        **_popen_session_kwargs(breakaway=True),
                    )
                except OSError:
                    if not _IS_WINDOWS:
                        raise
                    proc = subprocess.Popen(
                        _shell_argv(cmd_bg),
                        cwd=str(workdir),
                        stdin=subprocess.DEVNULL,
                        stdout=fh,
                        stderr=subprocess.STDOUT,
                        close_fds=True,
                        env=env_map,
                        **_popen_session_kwargs(breakaway=False),
                    )
        finally:
            _release_exec()
        entry = {
            "cmd": command,
            "log": str(log),
            "cwd": str(workdir),
            "started_at": dt.datetime.now().isoformat(timespec="seconds"),
            "start_ticks": _proc_start_ticks(proc.pid),
            "proc": proc,
        }
        with _BG_LOCK:
            _BG_REGISTRY[proc.pid] = entry
        _bg_save()
        # 后台线程负责回收退出码，避免僵尸进程残留在 /proc 里
        threading.Thread(target=proc.wait, daemon=True).start()

        # 日志上限看门狗：后台进程写日志写疯了会填满磁盘，超限直接杀整个进程组
        def _guard_log_size(pid: int, log_file: pathlib.Path, p: subprocess.Popen):
            while p.poll() is None:
                time.sleep(2.0)
                try:
                    if log_file.stat().st_size > BG_LOG_MAX_BYTES:
                        _kill_proc_tree(pid, force=True)
                        return
                except OSError:
                    return

        threading.Thread(target=_guard_log_size, args=(proc.pid, log, proc), daemon=True).start()
        return note + f"OK 已后台启动 PID {proc.pid}（进程组 {proc.pid}）\n日志: {log}\n工作目录: {workdir}"

    return _run(
        "run_background",
        session,
        {"command": command, "log_path": log_path, "cwd": cwd, "env": env, "session": session},
        body,
        idem=f"{command}|{log_path}|{cwd}",
    )


def _tail_file(path: pathlib.Path, lines: int = 40, max_bytes: int = 8000) -> str:
    """从文件尾部取最后若干行（不读整个文件）。"""
    try:
        size = path.stat().st_size
    except OSError:
        return "(日志文件不存在)"
    with open(path, "rb") as f:
        f.seek(max(0, size - max_bytes))
        data = f.read()
    text = data.decode("utf-8", "replace")
    rows = text.splitlines()[-max(1, lines):]
    return "\n".join(rows) or "(日志为空)"


@mcp.tool(output_schema=None, annotations=_ANN_WRITE)
def process(
    action: str = "list", pid: int = 0, lines: int = 40, timeout: int = 20,
    session: str = "default",
) -> str:
    """管理 run_background / 自动转后台的任务。
    action=list 列出（含存活状态与运行时长）；action=tail 看日志尾部 + 是否仍在跑；
    action=wait 最多等 timeout 秒直到结束（返回退出码与日志尾部）；
    action=kill 结束整个进程组（先 SIGTERM，3 秒后 SIGKILL）。"""

    def body() -> str:
        act = (action or "list").strip().lower()
        if act == "list":
            with _BG_LOCK:
                items = sorted(_BG_REGISTRY.items())
            if not items:
                return "(暂无后台任务)"
            rows = []
            for p, e in items:
                alive = _bg_alive(p, e)
                rc = e["proc"].returncode if e.get("proc") is not None else None
                state = "RUNNING" if alive else (f"EXITED({rc})" if rc is not None else "EXITED")
                rows.append(
                    f"PID {p}  {state:<12} 启动 {e['started_at']}  日志 {e['log']}\n"
                    f"    cmd: {_clip(_redact_log(e['cmd']), 160)}"
                )
            return "\n".join(rows)
        if act in ("tail", "wait"):
            target = int(pid)
            with _BG_LOCK:
                entry = _BG_REGISTRY.get(target)
            if entry is None:
                # 与 kill 一致：未登记的 PID 一律报 NOT_FOUND，AI 能直接判断「这个任务不存在 / 不归我管」
                raise FileNotFoundError(
                    f"PID {target} 不是本服务登记的后台任务{'' if _pid_running(target) else '（该进程也不存在）'}；"
                    f"先用 process(action=\"list\") 查 PID")
            deadline = time.monotonic() + max(0, min(600, int(timeout or 0)))
            if act == "wait":
                _wait_bg_exit(target, entry, deadline)
            alive = _bg_alive(target, entry)
            rc = entry["proc"].returncode if entry.get("proc") is not None else None
            rc_note = f"退出码 {rc}，" if rc is not None else "已退出（重启前任务），"
            try:
                started = dt.datetime.fromisoformat(entry["started_at"])
                secs = int((dt.datetime.now() - started).total_seconds())
            except (ValueError, TypeError):
                secs = -1
            head = (
                f"PID {target} 仍 RUNNING（已跑 {secs}s）" if alive else
                f"PID {target} 已 EXITED（{rc_note}运行约 {secs}s）"
            )
            return head + f"\n日志: {entry['log']}\n--- 末尾 {max(1, int(lines or 40))} 行 ---\n" + _tail_file(
                pathlib.Path(entry["log"]), int(lines or 40)
            )
        if act == "kill":
            target = int(pid)
            with _BG_LOCK:
                entry = _BG_REGISTRY.get(target)
            # 只允许结束本服务登记过的后台任务，防止误杀服务自身或系统进程
            if entry is None:
                if not _pid_running(target):
                    raise FileNotFoundError(f"PID {target} 不存在，也不是本服务登记的后台任务；先用 process(action=\"list\") 查 PID")
                raise PermissionError(f"PID {target} 不是 run_background 启动的任务，拒绝结束")
            proc = entry.get("proc")
            rc = proc.returncode if proc is not None else None
            if not _bg_alive(target, entry):
                _bg_save()
                return f"PID {target} 已不在运行（退出码 {rc}）"
            try:
                _kill_proc_tree(target, force=False)
                if proc is not None:
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        _kill_proc_tree(target, force=True)
                        proc.wait(timeout=3)
                else:
                    end_wait = time.monotonic() + 3.0
                    while _bg_alive(target, entry) and time.monotonic() < end_wait:
                        time.sleep(0.1)
                    if _bg_alive(target, entry):
                        _kill_proc_tree(target, force=True)
                        end_kill = time.monotonic() + 2.0
                        while _bg_alive(target, entry) and time.monotonic() < end_kill:
                            time.sleep(0.1)
            except ProcessLookupError:
                pass
            gone = (not _bg_alive(target, entry)) if _IS_WINDOWS else (not pathlib.Path(f"/proc/{target}").exists() or not _bg_alive(target, entry))
            _idem_forget_pid(target)
            _bg_save()
            rc_after = proc.returncode if proc is not None else None
            return f"OK 已结束进程组 {target}（退出码 {rc_after}，/proc 已清理: {gone}）"
        raise ValueError(f"未知 action: {action}（可选 list / tail / wait / kill）")

    return _run(
        "process",
        session,
        {"action": action, "pid": pid, "lines": lines, "timeout": timeout, "session": session},
        body,
    )


# ── 固定目标 X5 的密码 SSH 接口 ───────────────────────────────────────
def _x5_password(supplied: str) -> str:
    """按优先级取远程 SSH 密码：调用参数 > AGENTDOCK_SSH_PASSWORD / AGENTDOCK_X5_PASSWORD > ~/.config/agentdock/ssh_password。"""
    if supplied:
        return supplied
    env_pw = (os.environ.get("AGENTDOCK_SSH_PASSWORD") or os.environ.get("AGENTDOCK_X5_PASSWORD", "")).strip()
    if env_pw:
        return env_pw
    for candidate in (pathlib.Path.home() / ".config" / "agentdock" / "ssh_password", X5_PASSWORD_FILE):
        try:
            if candidate.is_file():
                pw = candidate.read_text(encoding="utf-8").strip()
                if pw:
                    return pw
        except OSError:
            pass
    raise ValueError(
        "未配置远程 SSH 密码：设置 AGENTDOCK_SSH_HOST / AGENTDOCK_SSH_PASSWORD，"
        "或把密码写进 ~/.config/agentdock/ssh_password（chmod 600）"
    )


@mcp.tool(output_schema=None, annotations=_ANN_EXEC)
def ssh_x5(command: str, password: str = "", timeout: int = 45, session: str = "ssh") -> str:
    """通过 SSH 执行目标开发板/远程主机命令；主机由 AGENTDOCK_SSH_HOST 指定。
    password 可省略：默认读 ~/.config/agentdock/ssh_password 或环境变量，
    这样密码不会出现在对话上下文里；仅信任 ~/.ssh/known_hosts 中的主机指纹。
    该工具用独立锁，不占本地命令通道。
    """
    ssh_host = os.environ.get("AGENTDOCK_SSH_HOST", "").strip()
    ssh_user = os.environ.get("AGENTDOCK_SSH_USER", "root").strip() or "root"

    def body() -> str:
        if not ssh_host:
            raise ValueError("未配置目标主机：请先设置环境变量 AGENTDOCK_SSH_HOST")
        if not command.strip():
            raise ValueError("command 不能为空")
        pw = _x5_password(password)
        if not 1 <= int(timeout) <= 180:
            raise ValueError("timeout 必须在 1-180 秒之间")
        hits = _hard_delete_hits(command)
        if hits:
            raise PermissionError(f"X5 远程硬删除命令已拦截: {', '.join(hits)}")
        acquired = _SSH_LOCK.acquire(timeout=CONCURRENCY_TIMEOUT)
        if not acquired:
            raise TimeoutError(
                "X5 SSH 通道繁忙（上一条远程命令还没结束），稍后重试；本地命令通道不受影响。"
            )
        client = None
        try:
            import paramiko
            client = paramiko.SSHClient()
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            client.connect(
                hostname=ssh_host, port=22, username=ssh_user,
                password=pw, timeout=8, banner_timeout=8, auth_timeout=8,
                allow_agent=False, look_for_keys=False,
            )
            stdin, stdout, stderr = client.exec_command(command, timeout=int(timeout))
            stdin.close()
            channel = stdout.channel
            channel.settimeout(0.5)
            out, err = bytearray(), bytearray()
            deadline = time.monotonic() + int(timeout)
            while True:
                try:
                    if channel.recv_ready():
                        chunk = channel.recv(4096)
                        if len(out) < 6000:
                            out.extend(chunk[: 6000 - len(out)])
                    if channel.recv_stderr_ready():
                        chunk = channel.recv_stderr(4096)
                        if len(err) < 2000:
                            err.extend(chunk[: 2000 - len(err)])
                except TimeoutError:
                    pass
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    break
                if time.monotonic() >= deadline:
                    channel.close()
                    raise RemoteCommandTimeout(f"X5 命令运行超过 {timeout} 秒，已关闭 SSH 通道")
                time.sleep(0.05)
            status = channel.recv_exit_status()
            out_text = out.decode("utf-8", "replace")
            err_text = err.decode("utf-8", "replace")
            return (out_text + (("\n[stderr]\n" + err_text) if err_text else "")
                    + f"\n[X5 exit code: {status}]")[-8000:]
        finally:
            if client is not None:
                client.close()
            _SSH_LOCK.release()

    return _run("ssh_x5", session, {
        "host": ssh_host or "(unconfigured)", "username": ssh_user,
        "command": command, "password": password, "timeout": timeout,
        "session": session,
    }, body)


# ── 回收站删除（唯一删除通道）──────────────────────────────────────────
TRASH_HOME = pathlib.Path.home() / ".local" / "share" / "Trash"


def _trash_count_note() -> str:
    """回收站现有条目数（只数 info 文件，不算大小，避免大目录拖慢）。"""
    try:
        n = sum(1 for e in os.scandir(TRASH_HOME / "info") if e.name.endswith(".trashinfo"))
    except OSError:
        return ""
    return f"｜回收站现有 {n} 项（{TRASH_HOME}，按需在桌面清空）"


def _trash_rows(limit: int) -> list[dict]:
    """读 ~/.local/share/Trash/info/*.trashinfo，按删除时间倒序取前 limit 条。"""
    from urllib.parse import unquote

    info_dir = TRASH_HOME / "info"
    rows: list[dict] = []
    if not info_dir.is_dir():
        return rows
    infos = sorted(info_dir.glob("*.trashinfo"), key=lambda p: p.stat().st_mtime, reverse=True)
    for info in infos[:limit]:
        try:
            text = info.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        data = {}
        for line in text.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
        rows.append({
            "name": info.stem,
            "path": unquote(data.get("Path", "")),
            "date": data.get("DeletionDate", "").replace("T", " "),
        })
    return rows


@mcp.tool(output_schema=None, annotations=_ANN_WRITE)
def recycle_delete(
    path: str = "", action: str = "delete", limit: int = 20, session: str = "default"
) -> str:
    """回收站与写前快照恢复工具（本机唯一允许的删除与批次撤回通道，全部可恢复）。

    action=delete：把 path 移入回收站；path 可为单个路径或 a|b|c 多路径。
    action=list：列出回收站里最近的 limit 条（名称 / 原始路径 / 删除时间）。
    action=restore：把 path 中指定的条目（文件名或原路径，a|b|c）从回收站还原回原位置。
    action=snapshots：列出最近的写前快照批次（可传 path 按批次号/会话/路径过滤，limit 控条数）。
    action=rollback：按批次一键回滚写前快照（path 填 batch_id 或 "latest"；回滚前自动再打安全快照）。"""

    def body() -> str:
        from send2trash import send2trash

        act = (action or "delete").strip().lower()
        if act == "snapshots":
            batches = _snapshot_batches(max(1, min(100, int(limit or 20))), (path or "").strip())
            if not batches:
                return "(暂无写前快照批次记录)"
            lines = []
            for i, b in enumerate(batches, 1):
                files_preview = "\n".join(f"       - {it['target']}" for it in b["items"][:10])
                extra = f"\n       … 等共 {len(b['items'])} 个文件" if len(b["items"]) > 10 else ""
                lines.append(
                    f"{i:>3}. 批次 {b['batch_id']} | {b['ts']} | {b['tool'] or 'write'} | session={b['session']} | {len(b['items'])} 文件\n"
                    f"{files_preview}{extra}"
                )
            return "\n".join(lines) + (
                f"\n（共显示 {len(batches)} 个批次；一键回滚用 recycle_delete(action=\"rollback\", path=\"<batch_id 或 latest>\")）"
            )
        if act == "rollback":
            wanted = (path or "").strip()
            if not wanted:
                raise ValueError("rollback 需要 path：填 batch_id（用 action=\"snapshots\" 查看）或 \"latest\"")
            batches = _snapshot_batches(500)
            target_batch = None
            if wanted.lower() == "latest":
                non_rb = [b for b in batches if b.get("tool") != "rollback"]
                # Older indexes stored the session name verbatim. Never select another session's batch.
                keys = {_snapshot_session(session), session}
                target_batch = next((b for b in non_rb if b.get("session") in keys), None)
            else:
                target_batch = next((b for b in batches if b["batch_id"] == wanted), None)
            if not target_batch:
                raise ValueError(f"未找到快照批次: {wanted}（先用 recycle_delete(action=\"snapshots\") 查看可用批次）")
            rb_bid = _new_batch_id()
            results = []
            # 同一批次内同一文件被改多次时，取最早那份快照以还原到批次开始前的状态
            seen: dict[str, dict] = {}
            for it in target_batch["items"]:
                seen.setdefault(it["target"], it)
            for tgt_s, it in seen.items():
                bk_p = pathlib.Path(it["backup"])
                if not bk_p.is_file():
                    results.append(f"FAIL 快照文件已不存在: {bk_p}（目标 {tgt_s}）")
                    continue
                dest = _check_path(tgt_s, write=True)
                if dest != pathlib.Path(tgt_s):
                    results.append(f"FAIL 回滚冲突，目标路径已变化: {tgt_s}")
                    continue
                with _file_lock(dest):
                    if it.get("expected") and (not dest.is_file() or _file_digest(dest) != it["expected"]):
                        results.append(f"FAIL 回滚冲突，文件已变化，保留现状: {dest}（原始备份 {bk_p}）")
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    _snapshot(dest, batch_id=rb_bid, session=session, tool="rollback", expected=_file_digest(bk_p))
                    fd, tmp_name = tempfile.mkstemp(prefix=".agentdock-rb-", dir=str(dest.parent))
                    os.close(fd)
                    try:
                        shutil.copy2(bk_p, tmp_name)
                        os.replace(tmp_name, dest)
                    except BaseException:
                        try:
                            os.unlink(tmp_name)
                        except OSError:
                            pass
                        raise
                results.append(f"OK 已回滚: {dest} ← {bk_p.name}")
            restored = any(line.startswith("OK") for line in results)
            return (
                f"批次 {target_batch['batch_id']}（{target_batch['ts']} · {target_batch['tool'] or 'write'}）回滚结果:\n"
                + "\n".join(results)
                + (f"\n（回滚前已自动留存安全快照批次 {rb_bid}，如需撤销回滚可再次 rollback）" if restored else "")
            )
        if act == "list":
            rows = _trash_rows(max(1, min(200, int(limit or 20))))
            if not rows:
                return "(回收站为空)"
            return "\n".join(
                f"{i + 1:>3}. {r['name']}\n     原路径: {r['path']}\n     删除于: {r['date']}"
                for i, r in enumerate(rows)
            ) + f"\n（共显示 {len(rows)} 条；还原用 recycle_delete(action=\"restore\", path=\"<文件名或原路径>\")）"
        if act == "restore":
            wanted = [x.strip() for x in (path or "").split("|") if x.strip()]
            if not wanted:
                raise ValueError("restore 需要 path：写回收站条目的文件名或原路径，多个用 | 分隔")
            rows = _trash_rows(500)
            results = []
            plan = []
            for raw in wanted:
                match = next(
                    (r for r in rows if r["name"] == raw or r["path"] == raw or r["path"].endswith("/" + raw)),
                    None,
                )
                plan.append((raw, match, _trash_target(match["path"]) if match else None))
            for raw, match, dest in plan:
                if not match:
                    results.append(f"SKIP 回收站里找不到: {raw}")
                    continue
                src_file = TRASH_HOME / "files" / match["name"]
                if not os.path.lexists(src_file):
                    results.append(f"FAIL 回收站条目缺文件: {match['name']}（{match['path']}）")
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                if os.path.lexists(dest):
                    results.append(f"FAIL 原位置已存在同名文件，未覆盖: {dest}（可先改名再还原）")
                    continue
                try:
                    os.replace(str(src_file), str(dest))
                    info = TRASH_HOME / "info" / f"{match['name']}.trashinfo"
                    if info.exists():
                        info.unlink()
                    results.append(f"OK 已还原: {dest}")
                except OSError as e:
                    results.append(f"FAIL 还原 {dest}: {type(e).__name__} {e}")
            return "\n".join(results)
        if act != "delete":
            raise ValueError(f"未知 action: {action}（可选 delete / list / restore / snapshots / rollback）")
        results = []
        targets = [_trash_target(x.strip()) for x in (path or "").split("|") if x.strip()]
        for target in targets:
            if not os.path.lexists(target):
                results.append(f"SKIP 不存在: {target}")
                continue
            try:
                send2trash(str(target))
                results.append(f"OK 已移入回收站: {target}")
            except Exception as e:
                results.append(f"FAIL {target}: {type(e).__name__} {e}")
        if results:
            results.append("（还原用 recycle_delete(action=\"list\") 找到条目，再 action=\"restore\"）")
        return "\n".join(results) or "（没有可处理的路径）"

    return _run(
        "recycle_delete",
        session,
        {"path": path, "action": action, "limit": limit, "session": session},
        body,
        idem="" if (action or "").strip().lower() in ("list", "snapshots") else f"{path}|{action}|{limit}",
        idem_paths=[x.strip() for x in (path or "").split("|") if x.strip()],
    )


# ── git 安全恢复（替代被拦截的 git restore / git checkout --）────────────
BACKUP_DIRNAME = ".agentdock-backup"


_SNAPSHOT_INDEX_LOCK = threading.Lock()


def _new_batch_id() -> str:
    return dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)


def _trash_target(raw: str) -> pathlib.Path:
    # A trash operation moves the directory entry, never the last symlink's referent.
    if os.path.basename(raw.rstrip(os.sep)) in ("", ".", ".."):
        raise PermissionError("不能对根目录或 . / .. 执行回收站操作")
    path = DEFAULT_WORKSPACE / raw
    target = path.parent.resolve() / path.name
    if not target.is_symlink():
        _check_path(str(target), write=True)
    why = _TC.rm_target_check(str(target), DEFAULT_WORKSPACE, ALLOWED_ROOTS, DEFAULT_WORKSPACE, True)
    why = why or _TC.system_problem(str(target))
    if why:
        raise PermissionError(why)
    return target


def _snapshot_session(session: str) -> str:
    return hashlib.sha256(session.encode()).hexdigest()[:12] if session and session != "default" else "default"


def _snapshot_index_path() -> pathlib.Path:
    return BACKUP_ROOT / "index.jsonl"


def _file_digest(path: pathlib.Path, suffix: bytes = b"") -> str:
    digest = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
    digest.update(suffix)
    return digest.hexdigest()


def _text_digest(content: str) -> str:
    return hashlib.sha256(content.replace("\n", os.linesep).encode("utf-8")).hexdigest()


def _receipt(bid, tool, files):
    # Never persist arbitrary User-Agent text, tokens or caller-supplied session names.
    tag = _client_tag().lower()
    labels = (("Codex", "codex"), ("ChatGPT", "openai|chatgpt"), ("Claude", "anthropic|claude"),
              ("Gemini", "gemini|google"), ("AWS Quick", "amazon|aws|quicksuite|java-http-client"),
              ("Cursor", "cursor"), ("Windsurf", "windsurf"), ("Antigravity", "antigravity"),
              ("本地脚本", "python-httpx|curl/|python-urllib"))
    actor = next((name for name, pattern in labels if re.search(pattern, tag)), "MCP 客户端")
    return receipts.record(BACKUP_ROOT, bid, tool, actor, files)


def _snapshot(target: pathlib.Path, *, batch_id: str = "", session: str = "default",
              tool: str = "", expected: str = "") -> str:
    """仅新文件无需备份。复制或索引失败必须向上传播，阻止覆盖。"""
    try:
        target.stat()
    except FileNotFoundError:
        return ""
    if not target.is_file():
        raise ValueError(f"快照目标不是普通文件: {target}")
    day = BACKUP_ROOT.resolve() / dt.date.today().isoformat()
    day.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%H%M%S-%f")
    h = hashlib.sha1(str(target).encode("utf-8")).hexdigest()[:8]
    dest = day / f"{stamp}-{h}-{target.name}"
    idx = 1
    while dest.exists():
        dest = day / f"{stamp}-{idx}-{h}-{target.name}"
        idx += 1
    shutil.copy2(target, dest)
    rec = {
        "ts": dt.datetime.now().isoformat(timespec="seconds"),
        "batch_id": batch_id or _new_batch_id(),
        "session": _snapshot_session(session),
        "tool": tool or "",
        "target": str(target),
        "backup": str(dest),
        "expected": expected,
    }
    with _SNAPSHOT_INDEX_LOCK:
        with open(_snapshot_index_path(), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            f.flush()
            os.fsync(f.fileno())
    return str(dest)


def _snapshot_batches(limit: int = 20, query: str = "") -> list[dict]:
    """读取写前快照批次索引，按时间倒序分组返回。"""
    idx_p = _snapshot_index_path()
    if not idx_p.is_file():
        return []
    groups: dict[str, dict] = {}
    order: list[str] = []
    try:
        with open(idx_p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                bid = str(rec.get("batch_id") or "").strip()
                if not bid:
                    continue
                g = groups.get(bid)
                if g is None:
                    g = {
                        "batch_id": bid,
                        "ts": rec.get("ts", ""),
                        "session": rec.get("session", "default"),
                        "tool": rec.get("tool", ""),
                        "items": [],
                    }
                    groups[bid] = g
                    order.append(bid)
                g["items"].append({k: rec.get(k, "") for k in ("target", "backup", "expected")})
    except OSError:
        return []
    session_key = _snapshot_session(query.strip())
    q = (query or "").strip().lower().replace("\\", "/")
    out: list[dict] = []
    for bid in reversed(order):
        g = groups[bid]
        if q and g["session"] != session_key and not _snapshot_match(g, q):
            continue
        out.append(g)
        if len(out) >= limit:
            break
    return out


def _snapshot_match(g: dict, q: str) -> bool:
    """快照批次过滤：批次号前缀、工具名或 session 精确匹配；目标路径按「整段路径」匹配
    （同名文件、路径后缀或目录前缀）。旧版是子串匹配，查 g.txt 会把 existing.txt 也列出来。"""
    if g["batch_id"].lower().startswith(q) or q in (g["tool"].lower(), str(g["session"]).lower()):
        return True
    tail = q.strip("/")
    for it in g["items"]:
        t = str(it["target"]).lower().replace("\\", "/")
        if t == q or (tail and (t.endswith("/" + tail) or ("/" + tail + "/") in t
                                or t.startswith(q.rstrip("/") + "/"))):
            return True
    return False


_FILE_LOCKS: dict[str, threading.Lock] = {}
_FILE_LOCKS_GUARD = threading.Lock()


def _file_lock(p: pathlib.Path) -> threading.Lock:
    """按规范路径分配互斥锁，避免并发 write_file/edit_file 互相覆盖。"""
    key = str(p.resolve())
    with _FILE_LOCKS_GUARD:
        lock = _FILE_LOCKS.get(key)
        if lock is None:
            if len(_FILE_LOCKS) > 2048:
                for k in [k for k, lk in _FILE_LOCKS.items() if not lk.locked()][:512]:
                    _FILE_LOCKS.pop(k, None)
            lock = threading.Lock()
            _FILE_LOCKS[key] = lock
        return lock


def _atomic_write_text(target: pathlib.Path, content: str) -> None:
    """同目录写临时文件后 os.replace() 原子替换，保留原文件权限。"""
    existed = target.exists()
    fd, tmp_name = tempfile.mkstemp(prefix=".agentdock-tmp-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        if existed:
            try:
                shutil.copymode(target, tmp_name)
            except OSError:
                pass
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _git(args: list[str], cwd: pathlib.Path, timeout: int = 60) -> subprocess.CompletedProcess:
    # --literal-pathspecs：路径按字面处理，防止 *、:(glob) 等 pathspec 魔法扩大作用范围
    return subprocess.run(["git", "--literal-pathspecs", *args], cwd=str(cwd), capture_output=True,
                          text=True, timeout=timeout, stdin=subprocess.DEVNULL)


def _git_toplevel(path: pathlib.Path) -> pathlib.Path:
    if not shutil.which("git"):
        raise FileNotFoundError("未找到 git")
    r = _git(["rev-parse", "--show-toplevel"], path)
    if r.returncode != 0:
        raise ValueError(f"不在 git 仓库内: {path}（{_clip(r.stderr.strip(), 200)}）")
    return pathlib.Path(r.stdout.strip()).resolve()


def _git_verify_ref(top: pathlib.Path, ref: str) -> None:
    if not ref or ref.startswith("-") or any(c.isspace() for c in ref):
        raise ValueError(f"非法 ref: {ref!r}")
    r = _git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], top)
    if r.returncode != 0:
        raise ValueError(f"ref 不存在或不是提交: {ref}")


def _git_changed(top: pathlib.Path, ref: str, specs: list[str]) -> list[str]:
    """工作区相对 ref 有差异的已跟踪文件（含已暂存、已删除），路径相对仓库根。"""
    r = _git(["diff", "--name-only", "-z", "--no-renames", ref, "--", *specs], top)
    if r.returncode != 0:
        raise ValueError(f"git diff 失败: {_clip(r.stderr.strip(), 300)}")
    return [p for p in r.stdout.split("\0") if p]


def _git_backup(top: pathlib.Path, files: list[str], ref: str, note: str) -> pathlib.Path:
    """把受影响文件的当前版本打包到 <仓库>/.agentdock-backup/<时间戳>.tar.gz；校验可读后才返回。"""
    bdir = top / BACKUP_DIRNAME
    bdir.mkdir(exist_ok=True)
    gi = bdir / ".gitignore"
    if not gi.exists():
        gi.write_text("*\n", encoding="utf-8")  # 备份目录对 git 不可见，不污染 git status
    out = bdir / f"{dt.datetime.now().strftime('%Y%m%d-%H%M%S-%f')}.tar.gz"
    present, missing = [], []
    with tarfile.open(out, "w:gz") as tf:
        for f in files:
            p = top / f
            if p.is_file() or p.is_symlink():
                tf.add(str(p), arcname=f, recursive=False)
                present.append(f)
            else:
                missing.append(f)
        manifest = (
            f"# AgentDock 备份清单\ncreated: {dt.datetime.now().isoformat(timespec='seconds')}\n"
            f"repo: {top}\nref: {ref}\nreason: {note}\n"
            f"restore: tar -xzf {out} -C {top} --exclude=.agentdock-manifest.txt\n\n"
            "[已备份]\n" + "".join(f"  {f}\n" for f in present)
            + "[工作区中已不存在（无需备份，恢复后会重新出现）]\n" + "".join(f"  {f}\n" for f in missing)
        ).encode("utf-8")
        info = tarfile.TarInfo(".agentdock-manifest.txt")
        info.size, info.mtime = len(manifest), int(time.time())
        tf.addfile(info, io.BytesIO(manifest))
    with tarfile.open(out, "r:gz") as tf:  # 读回校验：备份不完整就不许继续
        names = set(tf.getnames())
    if not set(present) <= names:
        raise OSError(f"备份校验失败，已中止（{out}）")
    return out


@mcp.tool(
    output_schema=None,
    annotations=_ANN_RESTORE,
)
def git_restore(paths: str = ".", ref: str = "HEAD", root: str = ".", session: str = "default") -> str:
    """把 git 仓库内的已跟踪文件恢复到 ref（默认 HEAD）的版本，丢弃工作区改动；
    恢复前自动把受影响文件打包备份到 <仓库根>/.agentdock-backup/<时间戳>.tar.gz（可解压还原）。
    paths 相对 root，多个用 | 分隔，默认 "." 为 root 下全部；不动未跟踪文件，也不改暂存区。
    这是 git restore / git checkout -- 的安全替代（这两条在 run_command 里会被拦截）。"""

    def body() -> str:
        top, specs = _restore_targets(root, paths, ref)
        acquired = _acquire_exec("git_restore")
        if not acquired:
            raise TimeoutError(_busy_message())
        try:
            files = _git_changed(top, ref, specs)
            if not files:
                return f"无需恢复：{', '.join(specs)} 相对 {ref} 没有改动（未跟踪文件不在处理范围内）"
            bk = _git_backup(top, files, ref, f"git_restore paths={paths!r}")
            r = subprocess.run(
                ["git", "--literal-pathspecs", "restore", f"--source={ref}", "--worktree",
                 "--pathspec-from-file=-", "--pathspec-file-nul"],
                cwd=str(top), input="\0".join(files), capture_output=True, text=True, timeout=60,
            )
            if r.returncode != 0:
                raise ValueError(f"git restore 失败（备份已保留在 {bk}）:\n{_clip(r.stderr.strip(), 1500)}")
        finally:
            _release_exec()
        shown = files[:50]
        more = f"\n  …另 {len(files) - 50} 个" if len(files) > 50 else ""
        return (
            f"OK 已把 {len(files)} 个文件恢复到 {ref}（仓库 {top}）:\n"
            + "\n".join(f"  {f}" for f in shown) + more
            + f"\n备份: {bk}\n撤销本次恢复: tar -xzf {bk} -C {top} --exclude=.agentdock-manifest.txt"
        )

    return _run("git_restore", session, {"paths": paths, "ref": ref, "root": root, "session": session}, body,
                idem=f"{paths}|{ref}|{root}",
                idem_paths=[str(pathlib.Path(root) / x.strip()) for x in (paths or ".").split("|") if x.strip()])


# ── 文件读写 ──────────────────────────────────────────────────────────
def _next_step_hint(text: str, command: str) -> str:
    """出错时附上下一步（P1.6）：命令找不到 / 权限不够 / 被截断，直接告诉模型该怎么改。"""
    tips: list[str] = []
    m = re.search(r"(?:bash: (?:line|行) \d+: )?([\w.+-]+): (?:command not found|未找到命令)", text)
    if m:
        name = m.group(1)
        near = difflib.get_close_matches(
            name, ["git", "python3", "node", "npm", "rg", "docker", "make", "apt", "systemctl"], n=2, cutoff=0.5)
        tips.append(f"命令 `{name}` 不存在。改用绝对路径或先确认安装；"
                    + (f"相近的已装命令: {', '.join(near)}。" if near else "用 `which -a <名字>` 查一下。"))
    if re.search(r"Permission denied|Operation not permitted|权限不够|不允许的操作", text):
        tips.append("权限不足：本服务默认不是 root，需要提权的操作请让用户在本机终端执行；"
                    "文件写不进去时改用工作区内的路径。")
    m = re.search(r"继续读请 offset=(\d+)", text)
    if m:
        tips.append(f"本次结果被预算截断。续读直接用 read_file(path=…, offset={m.group(1)})，不要重跑命令。")
    if re.search(r"\[完整输出: ([^\]]+)\]", text) and "truncated" in text:
        tips.append("输出被截断：完整输出已落盘，用 grep_files 或 read_file 读上面的 [完整输出] 路径。")
    if re.search(r"No such file or directory|没有那个文件或目录|不存在", text) and "最相近的路径" not in text:
        tips.append("路径不存在：先 list_dir 看真实名字，或用 search_files 按文件名找。")
    return ("\n".join("→ " + t for t in tips)) if tips else ""


# 大纲识别：Python def/class、Markdown 标题、C 风格函数、shell 函数
_OUTLINE_RX = [
    (re.compile(r"^\s*(?:async\s+)?def\s+(\w+)"), "def {}"),
    (re.compile(r"^\s*class\s+(\w+)"), "class {}"),
    (re.compile(r"^(#{1,4})\s+(.+?)\s*$"), None),          # markdown 标题原样保留
    (re.compile(r"^\s*(?:export\s+)?(?:function\s+)?(\w+)\s*\(\)\s*\{"), "fn {}()"),
    (re.compile(r"^[A-Za-z_][\w \*]*\s+\*?(\w+)\s*\([^;]*\)\s*\{?\s*$"), "{}()"),
]
_OUTLINE_MIN_LINES = 400          # 少于这个行数直接全给，不做大纲
_OUTLINE_MAX_ITEMS = 120


# ── 全文件行数（v2.8.2）────────────────────────────────────────────────
# 分页读取提前停下时，"共 N 行"不能再用「停下的位置 + 1」。这里另开二进制句柄按 \n 数一遍（不解码），
# 结果按 (路径, mtime_ns, size) 缓存：同一文件连续翻页只数一次。
_LINE_COUNT_CACHE: dict[tuple[str, int, int], tuple[int, bool]] = {}
_LINE_COUNT_LOCK = threading.Lock()
LINE_COUNT_TIME_LIMIT = float(os.environ.get("AGENTDOCK_LINE_COUNT_SEC", "1.5"))


def _count_lines(p: pathlib.Path) -> tuple[int, bool]:
    """返回 (行数, 是否数完)。末行没有换行也算一行；空文件 0 行。
    超大文件超过 AGENTDOCK_LINE_COUNT_SEC 就停下，此时返回值只保证「至少这么多行」。"""
    try:
        st = p.stat()
    except OSError:
        return 0, True
    key = (str(p), st.st_mtime_ns, st.st_size)
    with _LINE_COUNT_LOCK:
        hit = _LINE_COUNT_CACHE.get(key)
    if hit is not None:
        return hit
    n = 0
    last = b"\n"
    exact = True
    deadline = time.monotonic() + LINE_COUNT_TIME_LIMIT
    try:
        with open(p, "rb") as fb:
            while True:
                chunk = fb.read(1 << 20)
                if not chunk:
                    break
                n += chunk.count(b"\n")
                last = chunk[-1:]
                if time.monotonic() > deadline:
                    exact = False
                    break
    except OSError:
        return 0, True
    if exact and last != b"\n":
        n += 1                                  # 末行没有换行，仍是一行
    with _LINE_COUNT_LOCK:
        _LINE_COUNT_CACHE[key] = (n, exact)
        if len(_LINE_COUNT_CACHE) > 512:        # 简单封顶，避免长跑内存膨胀
            for k in list(_LINE_COUNT_CACHE)[:128]:
                _LINE_COUNT_CACHE.pop(k, None)
    return n, exact


_DL_TOKENS: dict[str, tuple[pathlib.Path, float, bool, tuple]] = {}


def _file_identity(st: os.stat_result) -> tuple:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns
_DL_LOCK = threading.Lock()


def _public_base_url() -> str:
    """Only configured domains, the local listener or a Quick Tunnel can receive a link."""
    local = f"http://127.0.0.1:{PORT}"
    if PUBLIC_DOMAIN:
        domain = PUBLIC_DOMAIN.removesuffix("/")
        match = re.fullmatch(r"(?:https?://)?[a-zA-Z0-9.-]+(?::([0-9]{1,5}))?", domain)
        if match and (not match[1] or 1 <= int(match[1]) <= 65535):
            return domain if "://" in domain else f"https://{domain}"
        return local
    try:
        from fastmcp.server.dependencies import get_http_headers
        host = get_http_headers(include_all=True).get("host", "").lower()
        if re.fullmatch(r"[a-z0-9-]+[.]trycloudflare[.]com(?::443)?", host):
            return f"https://{host}"
        if host in (f"localhost:{PORT}", f"[::1]:{PORT}"):
            return f"http://{host}"
    except Exception:
        pass
    return local


def _mint_download_url(p: pathlib.Path, inline: bool = False, fmt: str = "") -> str:
    """生成带短期随机 token 的流式下载/图片直链，供网页端直连拉取二进制、大文件或图片。"""
    now = time.monotonic()
    resolved = p.resolve()
    identity = _file_identity(resolved.stat())
    tok = secrets.token_urlsafe(24)
    with _DL_LOCK:
        for k in [k for k, entry in _DL_TOKENS.items() if entry[1] <= now]:
            _DL_TOKENS.pop(k, None)
        if len(_DL_TOKENS) >= 256:
            oldest = sorted(_DL_TOKENS.items(), key=lambda kv: kv[1][1])[:64]
            for k, _ in oldest:
                _DL_TOKENS.pop(k, None)
        _DL_TOKENS[tok] = (resolved, now + DL_TOKEN_TTL, inline, identity)
    base = _public_base_url()
    if inline:
        ext_map = {"jpeg": "jpg", "jpg": "jpg", "png": "png", "gif": "gif", "webp": "webp"}
        ext = ext_map.get((fmt or "").lower()) or ext_map.get(resolved.suffix.lstrip(".").lower(), "")
        suffix = f".{ext}" if ext else ""
        return f"{base}/img/{tok}{suffix}"
    return f"{base}/dl/{tok}"


def _read_window(p: pathlib.Path, start: int, max_lines: int, budget: int) -> tuple[list[str], dict]:
    """按行流式取一段（带行号），budget 是**转义后**长度预算（中文 6 / emoji 12 / 换行 2）。
    返回 (带行号的渲染行, meta)。meta: first/last/total/next_offset/stopped_by/used。"""
    if not p.is_file():
        raise FileNotFoundError(f"文件不存在或不是普通文件: {p}")
    size = p.stat().st_size
    with open(p, "rb") as probe:
        if b"\x00" in probe.read(8192):
            dl_url = _mint_download_url(p)
            raise ValueError(
                f"二进制文件 {size} 字节（前 8KB 含 NUL），read_file 只处理文本；"
                f"用 run_command 的 file / xxd / strings 查看\n"
                f"临时下载链接（{DL_TOKEN_TTL // 60} 分钟有效）: {dl_url}"
            )
    start = max(1, int(start or 1))
    max_lines = max(1, int(max_lines or 400))
    rows: list[str] = []
    used = 0
    stopped_by = None
    total = 0
    at_eof = False
    with open(p, "r", encoding="utf-8", errors="replace", newline="") as f:
        for no, raw in enumerate(f, 1):
            total = no
            if no < start:
                continue
            if len(rows) >= max_lines:
                stopped_by = "limit"
                break
            rendered = f"{no:>5}  {_clip(raw.rstrip(chr(10)).rstrip(chr(13)), 4000)}"
            cost = _escaped_len(rendered) + 2            # 行间 \n 转义成两个字符
            if used + cost > budget:
                stopped_by = "budget"
                break
            rows.append(rendered)
            used += cost
        else:
            at_eof = True                                # for 正常结束 = 读到文件末尾
    # 提前停下时，逐行枚举只数到 break 处；这里按字节重数一遍全文件（带缓存）
    total_exact = True
    if not at_eof:
        full, total_exact = _count_lines(p)
        total = max(total, full)
    first = start if rows else 0
    last = start + len(rows) - 1 if rows else 0
    return rows, {
        "size": size,
        "total": total,
        "total_exact": total_exact,
        "first": first,
        "last": last,
        "next_offset": (last + 1) if rows else start,
        "stopped_by": stopped_by,
        "used": used,
        "limit": max_lines,
        "at_eof": at_eof,
    }


# 导航行 + 结尾提示的预留预算（转义后）。行身按 budget - 这个数来读。
_READ_RESERVE = 500


def _total_label(meta: dict) -> str:
    """「共 N 行」/「共 ≥N 行（未数完）」——数不完时绝不写一个看起来确定但错误的数。"""
    return f"共 {meta['total']} 行" if meta.get("total_exact", True) else f"共 ≥{meta['total']} 行（未数完）"


def _slice_text(p: pathlib.Path, offset: int, limit: int, budget: int) -> str:
    """带「首行导航 + 正文 + 结尾提示」的分页读取；整体不超过 budget（转义后长度）。
    首行固定放 总行数 / 本段行区间 / 下一个 offset / 有无省略——Quick 落文件时只截前 1000 字符也能看到。"""
    body_budget = max(200, budget - _READ_RESERVE)
    rows, meta = _read_window(p, offset, limit, body_budget)
    if not rows:
        if meta["total"] == 0:
            return f"[共 0 行 · 空文件 {p.name}（{meta['size']} 字节）]"
        return (f"[{_total_label(meta)} · 第 {offset} 行起没有内容（已到文件末尾）· 想看开头请 offset=1]\n"
                f"（文件 {p.name}，{meta['size']} 字节）")
    more = bool(meta["stopped_by"])
    nav = (f"[{_total_label(meta)} · 本次第 {meta['first']}-{meta['last']} 行"
           f" · 下一个 offset={meta['next_offset']}"
           f" · {'后面还有内容' if more else '已到文件末尾'}]")
    tail = ""
    if meta["stopped_by"] == "limit":
        tail = (f"\n…[已到本次行数上限 limit={meta['limit']}；"
                f"继续读请 offset={meta['next_offset']}，或调大 limit]…")
    elif meta["stopped_by"] == "budget":
        tail = (f"\n…[已到字符预算（本段约 {meta['used']} 转义字符）；"
                f"继续读请 offset={meta['next_offset']}]…")
    out = nav + "\n" + "\n".join(rows) + tail
    # 极端长行 + 小预算时可能仍超出：按行收缩（不按字符挖，避免行号断裂）
    while _escaped_len(out) > budget and len(rows) > 1:
        rows.pop()
        meta["last"] = meta["first"] + len(rows) - 1
        meta["next_offset"] = meta["last"] + 1
        nav = (f"[{_total_label(meta)} · 本次第 {meta['first']}-{meta['last']} 行"
               f" · 下一个 offset={meta['next_offset']} · 后面还有内容]")
        out = nav + "\n" + "\n".join(rows) + (f"\n…[已到字符预算；继续读请 offset={meta['next_offset']}]…")
    return out


_OUTLINE_MIN_LINES = 400          # 少于这个行数直接全给，不做大纲
_OUTLINE_MAX_ITEMS = 120
_OUTLINE_ITEM_MAX = 110


def _outline_view(p: pathlib.Path, budget: int) -> str | None:
    """大文件（>=400 行）返回「首行导航 + 开头片段 + 结构大纲」；整体不超过 budget（转义后）。
    小于阈值返回 None 走常规分页读取。"""
    total, total_exact = _count_lines(p)
    if not total_exact:
        # 数不完就别用「大文件模式」的判断做决定；退回普通分页（那边会显示 ≥N 行）
        total = max(total, _OUTLINE_MIN_LINES)
    if total < _OUTLINE_MIN_LINES:
        return None

    # 1) 先扫大纲（不含开头），拿到它的真实转义长度
    items: list[str] = []
    try:
        with p.open("r", encoding="utf-8", errors="replace", newline="") as f:
            for no, raw in enumerate(f, 1):
                s = raw.rstrip("\r\n")
                if not s.strip():
                    continue
                for rx, fmt in _OUTLINE_RX:
                    m = rx.match(s)
                    if not m:
                        continue
                    if fmt is None:
                        items.append(f"{no:>5}  {s.strip()[:_OUTLINE_ITEM_MAX]}")
                    else:
                        items.append(f"{no:>5}  {fmt.format(*m.groups()) if m.groups() else s.strip()[:_OUTLINE_ITEM_MAX]}")
                    break
                if len(items) >= _OUTLINE_MAX_ITEMS:
                    items.append("     …（大纲已达上限）")
                    break
    except OSError:
        return None

    # 2) 首行导航 + 大纲标题 + 结尾状态行先占预算，剩下的才给正文开头
    nav = (f"[共 {total} 行 · {p.stat().st_size} 字节 · 大文件模式：下面是开头片段 + 结构大纲"
           f" · 看中间内容用 read_file(path=…, offset=N, limit=M)，大纲里的行号可直接当 offset]")
    outline_head = f"===== 结构大纲（{len(items)} 项）"
    tail = f"[共 {total} 行 · 本次给开头 + 大纲；续读请 offset=N]"
    fixed = _escaped_len(nav) + _escaped_len(outline_head) + _escaped_len(tail) + 40
    outline_cost = sum(_escaped_len(x) + 2 for x in items) if items else _escaped_len("（未识别到结构）") + 2
    head_budget = budget - fixed - outline_cost
    if head_budget < 400:
        # 大纲本身吃掉太多预算：截短大纲，保证至少给 400 的开头
        keep = 0
        acc = 0
        for it in items:
            acc += _escaped_len(it) + 2
            if acc > budget * 0.45:
                break
            keep += 1
        if keep < len(items):
            items = items[:keep] + [f"     …（大纲只显示前 {keep} 项，其余用 grep_files 定位）"]
            outline_cost = sum(_escaped_len(x) + 2 for x in items)
        head_budget = max(400, budget - fixed - outline_cost)

    rows, meta = _read_window(p, 1, 10 ** 6, head_budget)
    head = "\n".join(rows)
    label = f"共 {total} 行" if total_exact else f"共 ≥{total} 行（未数完）"
    nav = (f"[{label} · {p.stat().st_size} 字节 · 本次第 1-{meta['last']} 行"
           f" + 大纲 {len(items)} 项 · 下一个 offset={meta['next_offset']} · 后面还有内容]")
    tail = (f"[{label} · 已给第 1-{meta['last']} 行与大纲；"
            f"要看中间内容请 read_file(path=…, offset={meta['next_offset']})]")

    parts = [nav, "", head]
    if items:
        parts += ["", outline_head, *items]
    else:
        parts += ["", "===== 未识别到结构（非 Python/Markdown/C 风格），请用 offset/limit 分段读"]
    parts += ["", tail]
    out = "\n".join(parts)

    # 3) 兜底：仍超预算就按行砍大纲尾部（保持行号连续，不挖中间）
    while _escaped_len(out) > budget and len(items) > 1:
        items.pop()
        parts = [nav, "", head]
        if items:
            parts += ["", outline_head, *items]
        else:
            parts += ["", "===== 大纲已按预算省略，请用 grep_files 定位"]
        parts += ["", tail]
        out = "\n".join(parts)
    return out


_DOC_EXTS = {".pdf", ".docx", ".xlsx"}


def _col_letters_to_idx(ref: str) -> int:
    col = 0
    for ch in ref:
        if "A" <= ch <= "Z":
            col = col * 26 + (ord(ch) - ord("A") + 1)
        elif "a" <= ch <= "z":
            col = col * 26 + (ord(ch) - ord("a") + 1)
        else:
            break
    return max(0, col - 1)


def _extract_pdf_lines(p: pathlib.Path) -> list[str]:
    exe = shutil.which("pdftotext")
    if not exe:
        raise ValueError("未安装 pdftotext（poppler-utils），无法提取 PDF 文本；可用 download_link=true 下载")
    r = subprocess.run([exe, "-layout", str(p), "-"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        r = subprocess.run([exe, str(p), "-"], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    if r.returncode != 0:
        raise ValueError(f"PDF 提取失败: {_clip(r.stderr.strip(), 200)}")
    pages = r.stdout.split("\x0c")
    if pages and not pages[-1].strip():
        pages.pop()
    lines: list[str] = []
    for idx, page in enumerate(pages, 1):
        lines.append(f"=== Page {idx} ===")
        for ln in page.splitlines():
            lines.append(ln.rstrip())
    return lines or ["(PDF 无可提取文本，可能是扫描件；可转图片后用 view_image 查看)"]


def _extract_docx_lines(p: pathlib.Path) -> list[str]:
    try:
        with zipfile.ZipFile(p, "r") as zf:
            xml_bytes = zf.read("word/document.xml")
    except (zipfile.BadZipFile, KeyError, OSError) as e:
        raise ValueError(f"DOCX 解析失败: {e}")
    root = ET.fromstring(xml_bytes)
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    body = root.find("w:body", ns)
    if body is None:
        return ["(DOCX 正文为空)"]
    lines: list[str] = []
    for child in body:
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            texts = [t.text or "" for t in child.findall(".//w:t", ns)]
            line = "".join(texts).strip()
            if not line:
                continue
            pstyle = child.find("w:pPr/w:pStyle", ns)
            val = pstyle.attrib.get(f"{{{ns['w']}}}val", "") if pstyle is not None else ""
            m = re.match(r"Heading([1-6])", val, re.I)
            if m:
                lines.append("#" * int(m.group(1)) + " " + line)
            else:
                lines.append(line)
        elif tag == "tbl":
            for r_idx, tr in enumerate(child.findall("w:tr", ns)):
                cells = []
                for tc in tr.findall("w:tc", ns):
                    c_text = " ".join("".join(t.text or "" for t in pp.findall(".//w:t", ns)).strip() for pp in tc.findall("w:p", ns)).strip()
                    cells.append(c_text.replace("|", "\\|"))
                if any(cells):
                    lines.append("| " + " | ".join(cells) + " |")
                    if r_idx == 0:
                        lines.append("| " + " | ".join("---" for _ in cells) + " |")
    return lines or ["(DOCX 无可提取文本)"]


def _extract_xlsx_lines(p: pathlib.Path) -> list[str]:
    try:
        with zipfile.ZipFile(p, "r") as zf:
            names = set(zf.namelist())
            shared: list[str] = []
            if "xl/sharedStrings.xml" in names:
                sroot = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                for si in sroot:
                    parts = [el.text or "" for el in si.iter() if el.tag.rsplit("}", 1)[-1] == "t"]
                    shared.append("".join(parts))
            rel_map: dict[str, str] = {}
            if "xl/_rels/workbook.xml.rels" in names:
                rroot = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
                for rel in rroot:
                    rid = rel.attrib.get("Id", "")
                    tgt = rel.attrib.get("Target", "").lstrip("/")
                    if rid and tgt:
                        rel_map[rid] = tgt if tgt.startswith("xl/") else f"xl/{tgt}"
            sheets: list[tuple[str, str]] = []
            if "xl/workbook.xml" in names:
                wroot = ET.fromstring(zf.read("xl/workbook.xml"))
                for sh in wroot.iter():
                    if sh.tag.rsplit("}", 1)[-1] == "sheet":
                        sname = sh.attrib.get("name", "Sheet")
                        rid = next((v for k, v in sh.attrib.items() if k.endswith("}id") or k == "r:id"), "")
                        spath = rel_map.get(rid, "")
                        if spath in names:
                            sheets.append((sname, spath))
            if not sheets:
                for n in sorted(names):
                    if re.match(r"^xl/worksheets/sheet\d+\.xml$", n):
                        sheets.append((pathlib.Path(n).stem, n))
            lines: list[str] = []
            for sname, spath in sheets:
                lines.append(f"=== Sheet: {sname} ===")
                sroot = ET.fromstring(zf.read(spath))
                row_count = 0
                for row in sroot.iter():
                    if row.tag.rsplit("}", 1)[-1] != "row":
                        continue
                    cells_map: dict[int, str] = {}
                    next_col = 0
                    for c in row:
                        if c.tag.rsplit("}", 1)[-1] != "c":
                            continue
                        ref = c.attrib.get("r", "")
                        col_idx = _col_letters_to_idx(ref) if ref else next_col
                        next_col = col_idx + 1
                        ctype = c.attrib.get("t", "")
                        val = ""
                        if ctype == "inlineStr":
                            val = "".join(el.text or "" for el in c.iter() if el.tag.rsplit("}", 1)[-1] == "t")
                        else:
                            v_el = next((el for el in c if el.tag.rsplit("}", 1)[-1] == "v"), None)
                            raw_v = (v_el.text or "") if v_el is not None else ""
                            if ctype == "s" and raw_v.isdigit():
                                idx = int(raw_v)
                                val = shared[idx] if 0 <= idx < len(shared) else raw_v
                            elif ctype == "b":
                                val = "TRUE" if raw_v == "1" else "FALSE"
                            else:
                                val = raw_v
                        if val != "":
                            cells_map[col_idx] = val.replace("\n", " ").replace("|", "\\|")
                    if cells_map:
                        max_c = min(max(cells_map.keys()), 60)
                        arr = [cells_map.get(i, "") for i in range(max_c + 1)]
                        lines.append("| " + " | ".join(arr) + " |")
                        row_count += 1
                if row_count == 0:
                    lines.append("(空工作表)")
            return lines or ["(XLSX 无工作表内容)"]
    except (zipfile.BadZipFile, ET.ParseError, KeyError, OSError) as e:
        raise ValueError(f"XLSX 解析失败: {e}")


def _extract_doc_lines(p: pathlib.Path) -> tuple[str, list[str]] | None:
    ext = p.suffix.lower()
    if ext == ".pdf":
        return "PDF", _extract_pdf_lines(p)
    if ext == ".docx":
        return "DOCX", _extract_docx_lines(p)
    if ext == ".xlsx":
        return "XLSX", _extract_xlsx_lines(p)
    return None


def _slice_extracted_lines(kind: str, lines: list[str], offset: int, limit: int, budget: int) -> str:
    total = len(lines)
    start = max(1, int(offset or 1))
    lim = max(1, int(limit or 400))
    if start > total:
        return f"[{kind} 提取 · 共 {total} 行 · 请求的 offset={start} 已超出末尾]"
    rows: list[str] = []
    used = 0
    reserve = 220
    hard = max(200, budget - reserve)
    stopped_by = "eof"
    last = start - 1
    for lineno in range(start, min(total, start + lim - 1) + 1):
        row = f"{lineno:>5}  {lines[lineno - 1]}"
        cost = _escaped_len(row) + 2
        if rows and used + cost > hard:
            stopped_by = "budget"
            break
        rows.append(row)
        used += cost
        last = lineno
    else:
        if last < total:
            stopped_by = "limit"
    nxt = last + 1
    more = "后面还有内容" if last < total else "已到文件末尾"
    nav = f"[{kind} 提取 · 共 {total} 行 · 本次第 {start}-{last} 行 · 下一个 offset={nxt} · {more}]"
    tail = ""
    if stopped_by == "limit":
        tail = f"\n…[已到本次行数上限 limit={lim}；继续读请 offset={nxt}，或调大 limit]…"
    elif stopped_by == "budget":
        tail = f"\n…[已到字符预算（本段约 {used} 转义字符）；继续读请 offset={nxt}]…"
    out = nav + "\n" + "\n".join(rows) + tail
    while _escaped_len(out) > budget and len(rows) > 1:
        rows.pop()
        last = start + len(rows) - 1
        nxt = last + 1
        nav = f"[{kind} 提取 · 共 {total} 行 · 本次第 {start}-{last} 行 · 下一个 offset={nxt} · 后面还有内容]"
        out = nav + "\n" + "\n".join(rows) + f"\n…[已到字符预算；继续读请 offset={nxt}]…"
    return out


@mcp.tool(output_schema=None, annotations=_ANN_READ)
def read_file(
    path: str = "", paths: str = "", offset: int = 1, limit: int = 400,
    max_chars: int = 0, download_link: bool = False, session: str = "default",
) -> str:
    """读文本或文档文件（带行号）。paths 用 `|` 分隔可一次读多个（预算平分）。
    自动支持 .pdf / .docx / .xlsx 结构化文本与表格提取，同样走分页与预算控制。
    返回第一行固定是导航：总行数 / 本次行区间 / 下一个 offset / 后面还有没有内容。
    大文本文件（≥400 行）不带 offset 时返回「导航 + 开头片段 + 结构大纲」，大纲行号可直接当 offset。
    max_chars 为**转义后长度**预算（中文按 6、emoji 按 12；默认取 AGENTDOCK_MAX_CHARS）。
    download_link=true 直接生成临时流式下载链接（适合二进制或超大文件，默认 10 分钟有效）。"""

    def _read_one(p: pathlib.Path, budget: int, allow_outline: bool) -> str:
        if not p.is_file():
            raise FileNotFoundError(f"文件不存在或不是普通文件: {p}")
        if p.suffix.lower() in _DOC_EXTS:
            ext_res = _extract_doc_lines(p)
            if ext_res is not None:
                return _slice_extracted_lines(ext_res[0], ext_res[1], offset, limit, budget)
        if allow_outline and offset <= 1:
            out = _outline_view(p, budget)
            if out is not None:
                return out
        return _slice_text(p, offset, limit, budget)

    def body() -> str:
        targets = [x.strip() for x in (paths or path).split("|") if x.strip()]
        if not targets:
            raise ValueError("请提供 path，或用 paths 一次读多个文件（`a.py|b.py|c.py`）")
        if download_link:
            rows = []
            for raw in targets:
                p = _check_path(raw)
                if not p.is_file():
                    raise FileNotFoundError(f"文件不存在或不是普通文件: {p}")
                size = p.stat().st_size
                url = _mint_download_url(p)
                rows.append(f"{p} ({size} 字节)\n下载: {url}")
            return "\n\n".join(rows) + f"\n（链接 {DL_TOKEN_TTL // 60} 分钟内有效，持有链接即可下载，请勿转发）"
        total_budget = max(200, int(max_chars or MAX_CHARS_DEFAULT))
        if len(targets) == 1:
            p1 = _check_path(targets[0])
            return _read_one(p1, total_budget, allow_outline=True)
        # 每个文件留 80 转义字符给 "===== 路径 =====" 抬头，避免总长超预算
        per = max(300, total_budget // len(targets) - 80)
        chunks = []
        for raw in targets:
            p = _check_path(raw)
            try:
                body_text = _read_one(p, per, allow_outline=False)
            except (FileNotFoundError, ValueError) as e:
                body_text = f"（读取失败: {e}）"
            chunks.append(f"===== {raw} =====\n{body_text}")
        out = "\n\n".join(chunks)
        # 抬头本身也可能把总量顶出去：逐块收缩到刚好装下
        while _escaped_len(out) > total_budget and per > 300:
            per = int(per * 0.85)
            chunks = []
            for raw in targets:
                p = _check_path(raw)
                try:
                    body_text = _read_one(p, per, allow_outline=False)
                except (FileNotFoundError, ValueError) as e:
                    body_text = f"（读取失败: {e}）"
                chunks.append(f"===== {raw} =====\n{body_text}")
            out = "\n\n".join(chunks)
        return out

    return _run(
        "read_file",
        session,
        {"path": path, "paths": paths, "offset": offset, "limit": limit,
         "max_chars": max_chars, **({"download_link": True} if download_link else {})},
        body,
    )


@mcp.tool(output_schema=None, annotations=_ANN_WRITE)
def write_file(
    path: str, content: str, mode: str = "overwrite", session: str = "default"
) -> str:
    """新建文件或整文件覆盖/追加 UTF-8 内容（局部修改请用 edit_file，多文件 diff 用 apply_patch）。
    mode=overwrite 创建或完全覆盖；mode=append 追加到末尾（文件不存在则创建）。"""

    def body() -> str:
        # _check_path(write=True) 必须留在 body() 内：放外面会让 PermissionError 绕过
        # _run 的 try/except，冒泡成 JSON-RPC 错误，客户端只看到「内部错误」，
        # 反而看不到「写路径不在白名单」这条真正原因。
        m = (mode or "overwrite").strip().lower()
        if m not in ("overwrite", "append"):
            raise ValueError(f"未知 mode: {mode}（可选 overwrite / append）")
        target = _check_path(path, write=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        with _file_lock(target):
            bid = _new_batch_id()
            if m == "append":
                suffix = content.replace("\n", os.linesep).encode("utf-8")
                expected = _file_digest(target, suffix) if target.is_file() else hashlib.sha256(suffix).hexdigest()
                bk = _snapshot(target, batch_id=bid, session=session, tool="write_file", expected=expected)
                with _receipt(bid, "write_file", [(target, bk, expected)]):
                    with open(target, "ab") as f:
                        f.write(suffix)
                note = f"\n工作回执 {bid}（控制台可查差异与撤回）\n写前快照: {bk}" if bk else f"\n工作回执 {bid}（新建）"
                return f"OK 已追加到 {target}（+{len(content)} 字符，现共 {target.stat().st_size} 字节）{note}"
            bk = _snapshot(target, batch_id=bid, session=session, tool="write_file", expected=_text_digest(content))
            with _receipt(bid, "write_file", [(target, bk, _text_digest(content))]):
                _atomic_write_text(target, content)
            note = f"\n工作回执 {bid}（控制台可查差异与撤回）\n写前快照: {bk}" if bk else f"\n工作回执 {bid}（新建）"
            return f"OK 已写入 {target}（{len(content)} 字符）{note}"

    return _run(
        "write_file", session, {"path": path, "mode": mode, "session": session}, body,
        idem=f"{path}|{mode}|{hashlib.sha1(content.encode('utf-8')).hexdigest()}",
        idem_paths=[path],
    )


@mcp.tool(output_schema=None, annotations=_ANN_EDIT)
def edit_file(
    path: str = "",
    old_string: str = "",
    new_string: str = "",
    replace_all: bool = False,
    edits: str = "",
    session: str = "default",
) -> str:
    """精确局部替换或批量小改（整文件新建/重写用 write_file，多文件统一 diff 用 apply_patch）。
    把文件中的 old_string 替换为 new_string。默认要求 old_string 恰好出现 1 次；
    replace_all=true 时替换全部出现处；找不到时返回最相似的片段及行号。

    edits 可一次提交多处/多文件修改（省往返），是 JSON 数组字符串：
    `[{"path":"a.py","old_string":"x","new_string":"y"},{"path":"b.py","old_string":"p","new_string":"q","replace_all":true}]`
    全部校验并完成备份后逐文件原子替换，中途写入失败会报告已写入的文件和批次。"""

    def body() -> str:
        if edits:
            try:
                items = json.loads(edits)
            except json.JSONDecodeError as e:
                raise ValueError(f"edits 不是合法 JSON: {e}") from None
            if not isinstance(items, list) or not items:
                raise ValueError("edits 必须是非空 JSON 数组")
            parsed: list[tuple[pathlib.Path, str, str, str, bool]] = []
            for i, it in enumerate(items):
                if not isinstance(it, dict):
                    raise ValueError(f"edits[{i}] 不是对象")
                pth = str(it.get("path") or "").strip()
                old_s = it.get("old_string") or ""
                new_s = it.get("new_string") or ""
                all_ = bool(it.get("replace_all"))
                if not pth or not old_s:
                    raise ValueError(f"edits[{i}] 缺少 path 或 old_string")
                parsed.append((_check_path(pth, write=True), pth, old_s, new_s, all_))
            unique_targets = sorted({t for t, *_ in parsed}, key=str)
            with contextlib.ExitStack() as stack:
                for t in unique_targets:
                    stack.enter_context(_file_lock(t))
                # 按文件暂存「当前文本」：同一文件的多处修改依次叠加在上一步结果上，最后每个文件只写一次
                staged: dict[pathlib.Path, str] = {}
                labels: list[str] = []
                for i, (target, pth, old_s, new_s, all_) in enumerate(parsed):
                    if target not in staged:
                        if not target.is_file():
                            raise FileNotFoundError(f"edits[{i}] 文件不存在: {target}")
                        staged[target] = target.read_text(encoding="utf-8")
                    text = staged[target]
                    n = text.count(old_s)
                    if n == 0:
                        raise ValueError(
                            f"edits[{i}] {pth}: old_string 未找到（已叠加前面对同一文件的修改）\n"
                            + _similar_hint(text, old_s)
                        )
                    if n > 1 and not all_:
                        raise ValueError(
                            f"edits[{i}] {pth}: old_string 出现 {n} 次，请加长匹配串或设 replace_all=true"
                        )
                    staged[target] = text.replace(old_s, new_s)
                    labels.append(f"{pth}（{n} 处）")
                bid = _new_batch_id()
                backups = [
                    _snapshot(t, batch_id=bid, session=session, tool="edit_file", expected=_text_digest(value))
                    for t, value in staged.items()
                ]
                if not all(backups):
                    raise OSError("快照时文件消失，批量编辑未执行")
                entries = [(t, bk, _text_digest(staged[t])) for t, bk in zip(staged, backups)]
                with _receipt(bid, "edit_file", entries):
                    written = []
                    for target, new_text in staged.items():
                        try:
                            _atomic_write_text(target, new_text)
                        except OSError as exc:
                            raise OSError(f"批次 {bid} 写入失败: {target}，已写入 {written}。请检查快照后回滚: {exc}") from exc
                        written.append(str(target))
            done = "\n".join(f"  {label}" for label in labels)
            snapshots = "\n".join(f"  {b}" for b in backups)
            # Keep the lookup ID ahead of both variable-length lists when output is clipped.
            return (f"OK 批量替换成功（{len(labels)} 项，{len(staged)} 个文件）:\n"
                    f"工作回执 {bid}（控制台可查差异与撤回）\n{done}\n写前快照:\n{snapshots}")
        if not path or not old_string:
            raise ValueError("单文件模式需要 path + old_string；批量请用 edits")
        return _edit(path, old_string, new_string, replace_all, session=session)

    _idem_src = f"{path}|{replace_all}|{old_string}|{new_string}|{edits}"
    return _run(
        "edit_file",
        session,
        {"path": path, "replace_all": replace_all, "batch_items": len(edits or ""),
         "session": session},
        body,
        idem=hashlib.sha1(_idem_src.encode("utf-8")).hexdigest(),
        idem_paths=_edit_targets(path, edits),
    )


def _similar_hint(text: str, needle: str, k: int = 3) -> str:
    """在原文里按「同样行数的滑动窗口」找与 needle 最相似的 k 处，返回行号 + 片段。"""
    lines = text.splitlines()
    target = needle.strip("\n")
    nl = max(1, len(target.splitlines()))
    if len(lines) > 20000:
        return "（文件超过 20000 行，未计算相似片段，请先用 grep_files 定位）"
    cands = []
    for i in range(0, max(1, len(lines) - nl + 1)):
        win = "\n".join(lines[i : i + nl])
        sm = difflib.SequenceMatcher(None, win, target, autojunk=False)
        if sm.real_quick_ratio() < 0.3 or sm.quick_ratio() < 0.3:
            continue
        cands.append((sm.ratio(), i))
    cands.sort(key=lambda x: -x[0])
    picked: list[tuple[float, int]] = []
    for r, i in cands:
        if all(abs(i - j) >= nl for _, j in picked):
            picked.append((r, i))
        if len(picked) == k:
            break
    if not picked:
        return "原文中没有相似片段（确认文件路径是否正确，或先 read_file 查看）。"
    out = ["最相似的片段："]
    for r, i in picked:
        snippet = "\n".join(
            f"{i + 1 + j:>5}  {_clip(ln, 200)}" for j, ln in enumerate(lines[i : i + nl][:8])
        )
        out.append(f"-- 第 {i + 1} 行起，相似度 {r:.0%}\n{snippet}")
    return "\n".join(out)


def _edit(path: str, old_string: str, new_string: str, replace_all: bool = False, session: str = "default") -> str:
    p = _check_path(path, write=True)
    if not old_string:
        raise ValueError("old_string 不能为空")
    with _file_lock(p):
        text = p.read_text(encoding="utf-8")
        n = text.count(old_string)
        if n == 0:
            raise ValueError("old_string 未找到（需逐字符一致，含缩进与空白）。\n" + _similar_hint(text, old_string))
        if n > 1 and not replace_all:
            starts, pos = [], text.find(old_string)
            while pos != -1 and len(starts) < 10:
                starts.append(text.count("\n", 0, pos) + 1)
                pos = text.find(old_string, pos + 1)
            raise ValueError(
                f"old_string 出现 {n} 次（行 {', '.join(map(str, starts))}），"
                f"请加长匹配串使其唯一，或设 replace_all=true 全部替换"
            )
        bid = _new_batch_id()
        updated = text.replace(old_string, new_string)
        bk = _snapshot(p, batch_id=bid, session=session, tool="edit_file", expected=_text_digest(updated))
        if not bk:
            raise OSError("快照时文件消失，编辑未执行")
        with _receipt(bid, "edit_file", [(p, bk, _text_digest(updated))]):
            _atomic_write_text(p, updated)
    note = f"\n工作回执 {bid}（控制台可查差异与撤回）\n写前快照: {bk}"
    return f"OK 替换成功（{n} 处）{note}"


@mcp.tool(output_schema=None, annotations=_ANN_READ)
def list_dir(path: str = "", paths: str = "", depth: int = 1, session: str = "default") -> str:
    """列出本地目录内容（类型/大小/名称，每个目录最多 200 条）。
    paths 用 `|` 分隔可一次列多个目录，省掉多次往返；
    depth>1 时递归展开子目录（最多 4 层，超出按目录名提示）。"""

    def one(p: str, d: int) -> str:
        base = _check_path(p)
        if not base.is_dir():
            return f"ERROR [NOT_FOUND] 不是目录: {base}"
        lines: list[str] = []

        def walk(cur: pathlib.Path, level: int) -> None:
            try:
                entries = sorted(cur.iterdir(), key=lambda x: (x.is_file(), x.name.lower()))[:200]
            except OSError:
                if level == 1:
                    raise
                lines.append(f"ERR   {'':>10}  {cur.relative_to(base)} (无权限或不可读)")
                return
            for e in entries:
                rel = e.relative_to(base)
                is_dir = e.is_dir()
                protected = False
                if SENSITIVE_READ_GUARD:
                    try:
                        protected = bool(_SENS.match_sensitive_path(e.resolve(), SENSITIVE_READ_ALLOW))
                    except OSError:
                        protected = False
                try:
                    size = e.stat().st_size if e.is_file() else ""
                except OSError:
                    size = ""
                suffix = " [protected]" if protected else ""
                lines.append(f"{'DIR ' if is_dir else 'FILE'}  {size:>10}  {rel}{suffix}")
                if is_dir and not protected and level < d and len(lines) < 400:
                    walk(e, level + 1)

        walk(base, 1)
        return "\n".join(lines) or "(空目录)"

    def body() -> str:
        targets = [x.strip() for x in (paths or path).split("|") if x.strip()] or ["."]
        dd = max(1, min(4, int(depth or 1)))
        if len(targets) == 1:
            return one(targets[0], dd)
        parts = []
        for p in targets:
            parts.append(f"===== {p}\n{one(p, dd)}")
        return "\n\n".join(parts)

    return _run(
        "list_dir",
        session,
        {"path": path, "paths": paths, "depth": depth, "session": session},
        body,
    )


@mcp.tool(output_schema=None, annotations=_ANN_READ)
def search_files(
    pattern: str, root: str = ".", max_results: int = 100, session: str = "default"
) -> str:
    """按文件名子串或正则搜索文件（最多 max_results 条，默认 100）。
    自动跳过 .git / node_modules / .venv / __pycache__ / .cache，
    有 10 秒墙钟预算与 20 万条目上限，不会把整个文件系统遍历到挂死。"""

    def body() -> str:
        base = _check_path(root)
        if not base.is_dir():
            raise FileNotFoundError(f"目录不存在: {base}")
        rx = re.compile(pattern, re.I)
        limit = max(1, min(1000, int(max_results or 100)))
        deadline = time.monotonic() + 10.0
        hits: list[str] = []
        visited = 0
        skipped_sensitive = 0
        stopped = ""
        stack = [base]
        while stack and not stopped:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    entries = sorted(it, key=lambda e: e.name.lower())
            except OSError:
                continue
            for e in entries:
                visited += 1
                if visited > 200_000:
                    stopped = "条目数超过 20 万"
                    break
                if time.monotonic() > deadline:
                    stopped = "超过 10 秒墙钟预算"
                    break
                try:
                    p_entry = pathlib.Path(e.path)
                    if e.is_dir(follow_symlinks=False):
                        if e.name in _GREP_SKIP_DIRS:
                            continue
                        if SENSITIVE_READ_GUARD and (
                            _SENS.is_sensitive_dir_name(e.name)
                            or _SENS.match_sensitive_path(p_entry.resolve(), SENSITIVE_READ_ALLOW)
                        ):
                            skipped_sensitive += 1
                            continue
                        stack.append(p_entry)
                        continue
                    if SENSITIVE_READ_GUARD and _SENS.match_sensitive_path(p_entry.resolve(), SENSITIVE_READ_ALLOW):
                        skipped_sensitive += 1
                        continue
                    rel = p_entry.relative_to(base)
                    if len(rel.parts) > 12:
                        continue
                    if rx.search(e.name):
                        hits.append(str(rel))
                        if len(hits) >= limit:
                            stopped = f"已达 {limit} 条上限"
                            break
                except OSError:
                    continue
        out = "\n".join(hits) or "(无匹配)"
        if skipped_sensitive:
            out += f"\n[敏感路径保护已跳过 {skipped_sensitive} 项]"
        if stopped:
            out += f"\n…[搜索提前停止：{stopped}；已扫描 {visited} 个条目]…"
        return out[:8000]

    return _run(
        "search_files",
        session,
        {"pattern": pattern, "root": root, "max_results": max_results},
        body,
    )


# ── 内容搜索（ripgrep，缺失时回退纯 Python）──────────────────────────
GREP_TIMEOUT = 60
_GREP_CTX = threading.local()


def _grep_time_left() -> float:
    """本次 grep_files 调用剩余的秒数：多模式 × 多目录共享一个总预算（GREP_TIMEOUT），
    不再是每个组合各给 60 秒、最坏情况下按组合数累加。"""
    deadline = getattr(_GREP_CTX, "deadline", None)
    if deadline is None:
        return float(GREP_TIMEOUT)
    return max(0.5, deadline - time.monotonic())
GREP_CHAR_BUDGET = int(os.environ.get("AGENTDOCK_GREP_CHARS", "8000"))   # 转义后长度
_GREP_SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__", ".cache"}


def _rel(path: str, base: pathlib.Path) -> str:
    if base.is_file():
        return base.name
    try:
        return str(pathlib.Path(path).resolve().relative_to(base))
    except ValueError:
        return path


def _is_sensitive_grep_target(raw_path: str, base: pathlib.Path) -> bool:
    if not SENSITIVE_READ_GUARD:
        return False
    try:
        p = pathlib.Path(raw_path)
        if not p.is_absolute():
            p = base / p
        return bool(_SENS.match_sensitive_path(p.resolve(), SENSITIVE_READ_ALLOW))
    except OSError:
        return False


def _grep_rg(rg: str, pattern: str, base: pathlib.Path, globs: list[str], max_results: int, context: int):
    cmd = [rg, "--json", "--smart-case", "--max-columns", "400", "--max-columns-preview"]
    if context:
        cmd += ["-C", str(context)]
    if SENSITIVE_READ_GUARD and not SENSITIVE_READ_ALLOW:
        for pat in ("!.ssh/**", "!.gnupg/**", "!.aws/**", "!.kube/**", "!*.pem", "!*.key", "!*.p12", "!*.pfx"):
            cmd += ["--glob", pat]
    for g in globs:
        cmd += ["--glob", g]
    cmd += ["-e", pattern, "--", str(base)]
    rows: list[str] = []
    shown = counted = 0
    total = None
    filtered_any = False
    stop_ctx = False
    last: tuple[str, int] | None = None
    with tempfile.TemporaryFile() as errf:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errf, text=True,
                                stdin=subprocess.DEVNULL, env=_command_env(), **_popen_session_kwargs())
        timed_out = threading.Event()

        def _kill():
            timed_out.set()
            _kill_proc_tree(proc.pid, force=True)

        timer = threading.Timer(_grep_time_left(), _kill)
        timer.start()
        try:
            for raw in proc.stdout:
                try:
                    ev = json.loads(raw)
                except ValueError:
                    continue
                t, d = ev.get("type"), ev.get("data", {})
                if t in ("match", "context"):
                    raw_hit_path = d.get("path", {}).get("text", "")
                    if raw_hit_path and _is_sensitive_grep_target(raw_hit_path, base):
                        filtered_any = True
                        continue
                    if t == "match":
                        counted += 1
                        if shown >= max_results:
                            stop_ctx = True
                            continue
                    elif stop_ctx:
                        continue
                    path = _rel(raw_hit_path or "<非 UTF-8 路径>", base)
                    ln = d.get("line_number") or 0
                    txt = d.get("lines", {}).get("text")
                    txt = "<非 UTF-8 内容>" if txt is None else txt.rstrip("\n")
                    if context and rows and last != (path, ln - 1):
                        rows.append("--")
                    sep = ":" if t == "match" else "-"
                    rows.append(f"{path}{sep}{ln}{sep}{txt}")
                    last = (path, ln)
                    if t == "match":
                        shown += 1
                elif t == "begin":
                    if shown >= max_results:
                        stop_ctx = True
                elif t == "summary":
                    total = d.get("stats", {}).get("matched_lines")
        finally:
            timer.cancel()
            proc.wait()
        errf.seek(0)
        err = errf.read().decode("utf-8", "replace").strip()
    # rg 退出码：0 有命中，1 无命中，2 出错（可能伴随部分结果，如权限不足）
    if proc.returncode == 2 and not rows:
        raise ValueError(f"rg 报错: {_clip(err, 600)}")
    note = ""
    if timed_out.is_set():
        note = f"（搜索超过 {GREP_TIMEOUT}s 已中止，结果不完整，请缩小 root 或加 glob）"
    elif err and proc.returncode == 2:
        note = f"（部分路径出错已跳过: {_clip(err.splitlines()[0], 160)}）"
    return rows, shown, (counted if filtered_any or total is None else total), note


def _grep_py(pattern: str, base: pathlib.Path, globs: list[str], max_results: int, context: int):
    flags = 0 if any(c.isupper() for c in pattern) else re.I  # 与 rg --smart-case 一致
    rx = re.compile(pattern, flags)
    files = [base] if base.is_file() else (
        p for p in base.rglob("*")
        if p.is_file() and not (_GREP_SKIP_DIRS & set(p.relative_to(base).parts))
    )
    rows, shown, total = [], 0, 0
    deadline = time.monotonic() + _grep_time_left()
    for f in files:
        if time.monotonic() > deadline:
            return rows, shown, total, f"（搜索超过 {GREP_TIMEOUT}s 已中止）"
        if _is_sensitive_grep_target(str(f), base):
            continue
        rel = _rel(str(f), base)
        if globs and not any(fnmatch.fnmatch(f.name, g) or fnmatch.fnmatch(rel, g) for g in globs):
            continue
        try:
            if f.stat().st_size > 5_000_000:
                continue
            data = f.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:1024]:
            continue
        lines = data.decode("utf-8", "replace").splitlines()
        hits = [i for i, ln in enumerate(lines) if rx.search(ln)]
        total += len(hits)
        printed = -1
        for i in hits:
            if shown >= max_results:
                break
            lo, hi = max(0, i - context), min(len(lines), i + context + 1)
            if context and rows and lo > printed + 1:
                rows.append("--")
            for j in range(max(lo, printed + 1), hi):
                sep = ":" if j in hits else "-"
                rows.append(f"{rel}{sep}{j + 1}{sep}{_clip(lines[j], 400)}")
            printed = hi - 1
            shown += 1
    return rows, shown, total, "（rg 不可用，已回退 Python 实现）"


def _grep_rg_files(rg: str, pattern: str, base: pathlib.Path, globs: list[str], max_results: int):
    cmd = [rg, "--count-matches", "--smart-case", "--no-heading"]
    if SENSITIVE_READ_GUARD and not SENSITIVE_READ_ALLOW:
        for pat in ("!.ssh/**", "!.gnupg/**", "!.aws/**", "!.kube/**", "!*.pem", "!*.key", "!*.p12", "!*.pfx"):
            cmd += ["--glob", pat]
    for g in globs:
        cmd += ["--glob", g]
    cmd += ["-e", pattern, "--", str(base)]
    items: list[tuple[str, int]] = []
    with tempfile.TemporaryFile() as errf:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errf, text=True,
                                stdin=subprocess.DEVNULL, env=_command_env(), **_popen_session_kwargs())
        timed_out = threading.Event()

        def _kill():
            timed_out.set()
            _kill_proc_tree(proc.pid, force=True)

        timer = threading.Timer(_grep_time_left(), _kill)
        timer.start()
        try:
            for raw in proc.stdout:
                line = raw.rstrip("\r\n")
                if not line:
                    continue
                if base.is_file() and ":" not in line:
                    if _is_sensitive_grep_target(str(base), base):
                        continue
                    rel, cnt_s = base.name, line
                elif ":" in line:
                    path_part, cnt_s = line.rsplit(":", 1)
                    if _is_sensitive_grep_target(path_part, base):
                        continue
                    rel = _rel(path_part, base)
                else:
                    continue
                try:
                    items.append((rel, int(cnt_s)))
                except ValueError:
                    continue
        finally:
            timer.cancel()
            proc.wait()
        errf.seek(0)
        err = errf.read().decode("utf-8", "replace").strip()
    if proc.returncode == 2 and not items:
        raise ValueError(f"rg 报错: {_clip(err, 600)}")
    note = ""
    if timed_out.is_set():
        note = f"（搜索超过 {GREP_TIMEOUT}s 已中止，结果不完整，请缩小 root 或加 glob）"
    elif err and proc.returncode == 2:
        note = f"（部分路径出错已跳过: {_clip(err.splitlines()[0], 160)}）"
    items.sort(key=lambda x: (-x[1], x[0]))
    total_files = len(items)
    total_hits = sum(c for _, c in items)
    rows = [f"{rel} ({c})" for rel, c in items[:max_results]]
    return rows, len(rows), total_files, total_hits, note


def _grep_py_files(pattern: str, base: pathlib.Path, globs: list[str], max_results: int):
    flags = 0 if any(c.isupper() for c in pattern) else re.I
    rx = re.compile(pattern, flags)
    files = [base] if base.is_file() else (
        p for p in base.rglob("*")
        if p.is_file() and not (_GREP_SKIP_DIRS & set(p.relative_to(base).parts))
    )
    items: list[tuple[str, int]] = []
    deadline = time.monotonic() + _grep_time_left()
    note = "（rg 不可用，已回退 Python 实现）"
    for f in files:
        if time.monotonic() > deadline:
            note = f"（搜索超过 {GREP_TIMEOUT}s 已中止）"
            break
        if _is_sensitive_grep_target(str(f), base):
            continue
        rel = _rel(str(f), base)
        if globs and not any(fnmatch.fnmatch(f.name, g) or fnmatch.fnmatch(rel, g) for g in globs):
            continue
        try:
            if f.stat().st_size > 5_000_000:
                continue
            data = f.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:1024]:
            continue
        cnt = sum(1 for ln in data.decode("utf-8", "replace").splitlines() if rx.search(ln))
        if cnt:
            items.append((rel, cnt))
    items.sort(key=lambda x: (-x[1], x[0]))
    total_files = len(items)
    total_hits = sum(c for _, c in items)
    rows = [f"{rel} ({c})" for rel, c in items[:max_results]]
    return rows, len(rows), total_files, total_hits, note


@mcp.tool(output_schema=None, annotations=_ANN_READ)
def grep_files(
    pattern: str = "",
    root: str = "",
    glob: str = "",
    max_results: int = 100,
    context: int = 0,
    session: str = "default",
    patterns: str = "",
    paths: str = "",
    files_only: bool = False,
) -> str:
    """按内容搜索（ripgrep 正则；全小写忽略大小写）。
    patterns / paths 各用 `|` 分隔可一次搜多模式×多目录；glob 过滤文件名（逗号分隔）；context 为上下文行数（0-10）。
    files_only=true 只返回命中文件路径与次数，避免高频词打满预算。只搜文件名用 search_files。"""

    def one(pat: str, rt: str) -> str:
        base = _check_path(rt or ".")
        if not base.exists():
            raise FileNotFoundError(f"路径不存在: {base}")
        n = max(1, min(1000, int(max_results)))
        ctx = max(0, min(10, int(context)))
        globs = [g.strip() for g in (glob or "").split(",") if g.strip()]
        rg = shutil.which("rg")
        if files_only:
            if rg:
                rows, shown, total_files, total_hits, note = _grep_rg_files(rg, pat, base, globs, n)
            else:
                rows, shown, total_files, total_hits, note = _grep_py_files(pat, base, globs, n)
            if not rows:
                return f"(无匹配){note}"
            body_budget = max(300, GREP_CHAR_BUDGET - 200)
            out, used = [], 0
            for r in rows:
                cost = _escaped_len(r) + 2
                if used + cost > body_budget:
                    out.append("…[已达字符预算，后续文件省略；请缩小范围或调小 max_results]…")
                    break
                out.append(r)
                used += cost
            more = f"，仅显示前 {shown} 个文件" if total_files > shown else ""
            return "\n".join(out) + f"\n\n共 {total_files} 个文件、{total_hits} 处命中{more}{note}（本次返回 {len(out)} 行）"
        if rg:
            rows, shown, total, note = _grep_rg(rg, pat, base, globs, n, ctx)
        else:
            rows, shown, total, note = _grep_py(pat, base, globs, n, ctx)
        if not rows:
            return f"(无匹配){note}"
        # 预留汇总行（"共 N 处命中…"）的预算
        body_budget = max(300, GREP_CHAR_BUDGET - 200)
        out, used = [], 0
        for r in rows:
            cost = _escaped_len(r) + 2
            if used + cost > body_budget:
                out.append("…[已达字符预算，后续结果省略；请缩小范围、减少 context，或调小 max_results]…")
                break
            out.append(r)
            used += cost
        more = f"，仅显示前 {shown} 处" if total > shown else ""
        shown_lines = len(out)
        return "\n".join(out) + f"\n\n共 {total} 处命中{more}{note}（本次返回 {shown_lines} 行）"

    def body() -> str:
        pats = [x.strip() for x in (patterns or pattern).split("|") if x.strip()]
        roots = [x.strip() for x in (paths or root or ".").split("|") if x.strip()]
        if not pats:
            raise ValueError("请提供 pattern，或用 patterns 一次搜多个模式")
        if not roots or len(pats) * len(roots) > 32:
            raise ValueError("请提供搜索目录，模式 × 目录组合最多 32 组")
        deadline = time.monotonic() + GREP_TIMEOUT

        def run(pair: tuple[str, str]) -> str:
            _GREP_CTX.deadline = deadline
            try:
                return one(*pair)
            finally:
                _GREP_CTX.deadline = None

        if len(pats) == 1 and len(roots) == 1:
            return run((pats[0], roots[0]))
        pairs = [(pat, rt) for pat in pats for rt in roots]
        # 各「模式 × 目录」组合并行搜索，共享一个总时间预算；结果仍按原顺序拼接，
        # 某个组合出错时与旧版一样按顺序抛出第一个错误
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(4, len(pairs))) as ex:
            futures = [ex.submit(run, pair) for pair in pairs]
            texts = [f.result() for f in futures]
        return "\n\n".join(f"===== {pat} @ {rt}\n{text}" for (pat, rt), text in zip(pairs, texts))

    return _run(
        "grep_files",
        session,
        {"pattern": pattern, "patterns": patterns, "root": root, "paths": paths, "glob": glob,
         "max_results": max_results, "context": context, "files_only": files_only, "session": session},
        body,
    )


# ── 多文件补丁 ────────────────────────────────────────────────────────
def _patch_paths(patch: str) -> tuple[list[str], list[str]]:
    """从统一 diff 中提取被改动的路径（原样，未去前缀）以及被删除的文件。"""
    paths, deleted = [], []
    old = None
    # A removed "-- ..." or added "++ ..." line inside a hunk is content,
    # not another target. Count both sides until the next file/hunk header.
    before = after = 0
    for line in patch.split("\n"):
        hunk = re.match(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", line)
        if (before or after) and not line.startswith((" ", "-", "+", "\\ ")):
            raise ValueError("补丁行数与区块头不符")
        if hunk:
            before, after = (int(n or 1) for n in hunk.groups())
            continue
        if (before or after) and line.startswith((" ", "-", "+")):
            before -= line[0] != "+"
            after -= line[0] != "-"
            if min(before, after) < 0:
                raise ValueError("补丁行数与区块头不符")
            continue
        m = re.match(r"^(---|\+\+\+) (.+?)(\t.*)?$", line.rstrip("\r"))
        if m:
            p = m.group(2).strip()
            if p.startswith('"') and p.endswith('"'):
                p = p[1:-1]
            if m.group(1) == "---":
                old = p
            else:
                if p == "/dev/null":
                    if old and old != "/dev/null":
                        deleted.append(old)
                else:
                    paths.append(p)
                if old and old != "/dev/null":
                    paths.append(old)
            continue
        m = re.match(r"^(rename|copy) (from|to) (.+)$", line)
        if m:
            paths.append(("a/" if m.group(2) == "from" else "b/") + m.group(3).strip())
        if line.startswith("deleted file mode"):
            deleted.append("(deleted file mode)")
    if before or after:
        raise ValueError("补丁行数与区块头不符")
    return list(dict.fromkeys(paths)), deleted


def _strip_level(paths: list[str]) -> int:
    return 1 if paths and all(p.startswith(("a/", "b/")) for p in paths) else 0


def _strip(p: str, level: int) -> str:
    return p.split("/", level)[-1] if level else p


@mcp.tool(output_schema=None, annotations=_ANN_EDIT)
def apply_patch(patch: str, root: str = ".", dry_run: bool = False, session: str = "default") -> str:
    """应用多文件统一 diff 补丁（单文件局部改用 edit_file，整文件写用 write_file）。root 为补丁路径的基准目录。
    root 是 git 仓库根时用 git apply，否则用 patch；先整体校验再应用，失败时原样返回报错且不改动任何文件。
    dry_run=true 仅做越权预检与补丁校验，不写快照也不改动文件。不支持在补丁中删除文件（请用 recycle_delete）。"""

    def body() -> str:
        base = _check_cwd(root)
        raw_paths, deleted = _patch_paths(patch)
        if not raw_paths and not deleted:
            raise ValueError("未在补丁中找到 ---/+++ 文件头，不是有效的统一 diff")
        if deleted:
            raise PermissionError(
                f"补丁包含删除文件（{', '.join(deleted)}），硬删除已禁用；请改用 recycle_delete 删除后再应用其余改动"
            )
        level = _strip_level(raw_paths)
        files = []
        # 越权预检：每个目标路径 resolve 后必须在 root 内，且在 AGENTDOCK_ROOTS 写白名单内
        for rp in raw_paths:
            rel = _strip(rp, level)
            if pathlib.PurePosixPath(rel).is_absolute():
                raise PermissionError(f"补丁路径不能是绝对路径: {rp}")
            target = (base / rel).resolve()
            if not (target == base or target.is_relative_to(base)):
                raise PermissionError(f"补丁路径逃出 root 目录: {rp} → {target}")
            _check_path(str(target), write=True)
            files.append(str(target.relative_to(base)))
        files = list(dict.fromkeys(files))

        bid = "" if dry_run else _new_batch_id()
        snapshots: list[str] = []

        toplevel = ""
        if shutil.which("git"):
            r = subprocess.run(["git", "-C", str(base), "rev-parse", "--show-toplevel"],
                               capture_output=True, text=True, timeout=10)
            toplevel = r.stdout.strip() if r.returncode == 0 else ""
        use_git = bool(toplevel) and pathlib.Path(toplevel).resolve() == base

        acquired = _acquire_exec("apply_patch")
        if not acquired:
            raise TimeoutError(_busy_message())
        fd, tmp = tempfile.mkstemp(prefix="agentdock-", suffix=".patch")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(patch if patch.endswith("\n") else patch + "\n")
            if use_git:
                tool = "git apply"
                check = ["git", "apply", "--check", "--whitespace=nowarn", f"-p{level}", tmp]
                apply = ["git", "apply", "--whitespace=nowarn", f"-p{level}", tmp]
            else:
                if not shutil.which("patch"):
                    raise FileNotFoundError("未找到 patch 命令")
                tool = "patch"
                common = ["patch", f"-p{level}", "--forward", "--batch",
                          "--no-backup-if-mismatch", "--reject-file=-", "-i", tmp]
                check = common + ["--dry-run"]
                apply = common
            steps = (("校验", check),) if dry_run else (("校验", check), ("应用", apply))
            for step, cmd in steps:
                if step == "应用":
                    # 校验通过后才拍写前快照：校验失败的补丁不会在回滚列表里留下空批次
                    entries = []
                    for name in files:
                        target = (base / name).resolve()
                        bk = _snapshot(target, batch_id=bid, session=session, tool="apply_patch")
                        entries.append((target, bk, ""))
                        if bk:
                            snapshots.append(bk)
                with _receipt(bid, "apply_patch", entries) if step == "应用" else contextlib.nullcontext():
                    r = subprocess.run(cmd, cwd=str(base), capture_output=True, text=True,
                                       timeout=60, stdin=subprocess.DEVNULL)
                    if r.returncode != 0:
                        detail = (r.stderr + ("\n" + r.stdout if r.stdout else "")).strip()
                        impact = "未改动任何文件" if step == "校验" else f"请核对文件及快照批次 {bid}"
                        raise ValueError(f"{tool} {step}失败（{impact}）:\n{_clip_output(detail, 2500, 1500)}")
        finally:
            _release_exec()
            try:
                os.unlink(tmp)
            except OSError:
                pass
        if dry_run:
            return f"OK [DRYRUN] {tool} 校验通过（-p{level}，root={base}），将涉及 {len(files)} 个文件（未改动任何文件）:\n" + "\n".join(
                f"  {p}" for p in files
            )
        note = "控制台可查差异与撤回" if snapshots else "新建"
        snap = (
            f"\n写前快照（{len(snapshots)} 个）:\n"
            + "\n".join(f"  {s}" for s in snapshots)
        ) if snapshots else ""
        changed = "\n".join(f"  {p}" for p in files)
        return (f"OK 已通过 {tool} 应用补丁（-p{level}，root={base}），涉及 {len(files)} 个文件:\n"
                f"工作回执 {bid}（{note}）\n{changed}{snap}")

    return _run("apply_patch", session,
                {"patch": patch, "root": root, "session": session, **({"dry_run": True} if dry_run else {})},
                body,
                idem="" if dry_run else f"{root}|{hashlib.sha1(patch.encode('utf-8')).hexdigest()}")


# ── 环境一次给齐 ──────────────────────────────────────────────────────
def _first_line(cmd: list[str]) -> str:
    exe = shutil.which(cmd[0])
    if not exe:
        return "未安装"
    try:
        r = subprocess.run([exe] + cmd[1:], capture_output=True, text=True, timeout=4,
                           stdin=subprocess.DEVNULL)
        txt = (r.stdout or r.stderr).strip().splitlines()
        return txt[0][:80] if txt else "?"
    except Exception as e:
        return f"探测失败({type(e).__name__})"


def _dir_usage(path: pathlib.Path) -> tuple[int, int]:
    """返回 (文件数, 字节数)；目录不存在返回 (0,0)。"""
    n = size = 0
    try:
        for root, _dirs, files in os.walk(path):
            for f in files:
                n += 1
                try:
                    size += os.path.getsize(os.path.join(root, f))
                except OSError:
                    pass
    except OSError:
        pass
    return n, size


def _today_stats() -> str:
    """当天 JSONL 的调用摘要（工具分布 + 失败错误码），让模型自己看到最近在哪儿翻车。"""
    path = LOG_DIR / f"agentdock-{dt.date.today().isoformat()}.jsonl"
    if not path.is_file():
        return "今日暂无调用记录"
    tools: dict[str, int] = {}
    codes: dict[str, int] = {}
    ok = fail = 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    continue
                tools[d.get("tool", "?")] = tools.get(d.get("tool", "?"), 0) + 1
                if d.get("ok"):
                    ok += 1
                else:
                    fail += 1
                    c = d.get("code") or "未分类"
                    codes[c] = codes.get(c, 0) + 1
    except OSError:
        return "今日日志读取失败"
    top = ", ".join(f"{k}×{v}" for k, v in sorted(tools.items(), key=lambda x: -x[1])[:6])
    err = ", ".join(f"{k}×{v}" for k, v in sorted(codes.items(), key=lambda x: -x[1])[:5]) or "无"
    return f"成功 {ok} / 失败 {fail}｜工具 {top}｜失败原因 {err}"


_SYS_STATIC_CACHE: dict = {"t": -1e9, "res": {}, "cpu": "?"}
_SYS_STATIC_LOCK = threading.Lock()
SYS_STATIC_TTL = 600.0


def _sys_static_probes() -> tuple[dict[str, str], str]:
    """缓存发行版、CPU 型号与常用工具版本（600s），避免每次 get_system_info 都拉起 7 个子进程。"""
    now = time.monotonic()
    with _SYS_STATIC_LOCK:
        if now - _SYS_STATIC_CACHE["t"] < SYS_STATIC_TTL and _SYS_STATIC_CACHE["res"]:
            return dict(_SYS_STATIC_CACHE["res"]), _SYS_STATIC_CACHE["cpu"]
    probes = {
        "python3": ["python3", "--version"], "node": ["node", "--version"],
        "npm": ["npm", "--version"], "git": ["git", "--version"],
        "docker": ["docker", "--version"], "rg": ["rg", "--version"],
        "distro": ["lsb_release", "-ds"],
    }
    res: dict[str, str] = {}
    threads = [threading.Thread(target=lambda k=k, c=c: res.__setitem__(k, _first_line(c)))
               for k, c in probes.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join(6)
    cpu = "?"
    try:
        for ln in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if ln.startswith("model name"):
                cpu = ln.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    with _SYS_STATIC_LOCK:
        _SYS_STATIC_CACHE.update(t=time.monotonic(), res=dict(res), cpu=cpu)
    return res, cpu


@mcp.tool(output_schema=None, annotations=_ANN_EXEC)
def code_diagnostics(
    path: str = "",
    linters: str = "auto",
    max_items: int = 50,
    timeout: int = 30,
    session: str = "default",
) -> str:
    """运行项目静态类型与代码检查（自动探测 tsc / eslint / ruff / go vet / cargo check），
    返回统一精简格式的诊断摘要（按 error 优先排序）。linters 可填 auto 或逗号分隔的名称。
    注意：该工具会启动本机工具链并可能加载项目插件或生成缓存，归属执行类操作。"""

    def body() -> str:
        raw_target = (path or ".").strip() or "."
        checked = _check_path(raw_target)
        if not checked.exists():
            raise FileNotFoundError(f"路径不存在: {checked}")
        target_dir = _check_cwd(str(checked if checked.is_dir() else checked.parent))
        if _dryrun_for(session):
            planned = _DIAG.select_linters(target_dir, linters=linters)
            if not planned:
                return f"[DRYRUN] code_diagnostics 在 {target_dir} 未检测到受支持的配置文件，不执行外部命令。"
            return (
                f"[DRYRUN] code_diagnostics 将在 {target_dir} 运行检测器: {', '.join(planned)}"
                "（演练模式未启动外部进程）"
            )
        acquired = _acquire_exec("code_diagnostics")
        if not acquired:
            raise TimeoutError(_busy_message())
        try:
            flt = (
                (lambda p: bool(_SENS.match_sensitive_path(p, SENSITIVE_READ_ALLOW)))
                if SENSITIVE_READ_GUARD
                else None
            )
            out = _DIAG.run_diagnostics(
                target_dir,
                linters=linters,
                max_items=max_items,
                timeout=timeout,
                env=_command_env(),
                popen_kwargs=_popen_session_kwargs(),
                kill_fn=lambda pid: _kill_proc_tree(pid, force=True),
                path_filter=flt,
            )
            head = int(MAX_CHARS_DEFAULT * 0.5)
            return _clip_output(out, head, MAX_CHARS_DEFAULT - head)
        finally:
            _release_exec()

    return _run(
        "code_diagnostics",
        session,
        {"path": path, "linters": linters, "max_items": max_items, "timeout": timeout},
        body,
    )


@mcp.tool(output_schema=None, annotations=_ANN_READ)
def get_system_info(session: str = "default") -> str:
    """一次性返回本机环境：系统/内核、CPU、内存、磁盘、常用工具版本、白名单与护栏模式。
    新任务开始时先调用它，代替 uname/lsb_release/free/df 等多条探测命令。"""

    def body() -> str:
        res, cpu = _sys_static_probes()
        u = platform.uname()
        mem = {}
        try:
            for ln in pathlib.Path("/proc/meminfo").read_text().splitlines():
                k, v = ln.split(":", 1)
                if k in ("MemTotal", "MemAvailable", "SwapTotal"):
                    mem[k] = int(v.split()[0]) / 1024 / 1024
        except OSError:
            pass

        def disk(p: pathlib.Path) -> str:
            try:
                d = shutil.disk_usage(p)
                return f"{p} 可用 {d.free / 1e9:.1f}G / 共 {d.total / 1e9:.1f}G"
            except OSError:
                return f"{p} ?"

        load = " ".join(f"{x:.2f}" for x in os.getloadavg()) if hasattr(os, "getloadavg") else "n/a"
        ver = lambda k: res.get(k, "超时").replace("Python ", "").replace("git version ", "")
        root_anchor = pathlib.Path(DEFAULT_WORKSPACE.anchor or "/")
        lines = [
            f"系统: {res.get('distro', '?') if res.get('distro', '?') not in ('?', '缺失') else platform.platform()} | 内核 {u.release} {u.machine} | 主机 {u.node}",
            f"CPU: {cpu} × {os.cpu_count()} 线程 | 负载 {load}",
            f"内存: 共 {mem.get('MemTotal', 0):.1f}G，可用 {mem.get('MemAvailable', 0):.1f}G，swap {mem.get('SwapTotal', 0):.1f}G",
            f"磁盘: {disk(root_anchor)}；{disk(DEFAULT_WORKSPACE)}",
            f"工具: python3 {ver('python3')} | node {ver('node')} | npm {ver('npm')} | git {ver('git')}",
            f"      docker {ver('docker')} | rg {ver('rg')}",
            f"AgentDock 版本: {SERVER_VERSION}",
            f"用户: {os.environ.get('USER') or os.environ.get('USERNAME') or (os.getuid() if hasattr(os, 'getuid') else 'user')} | 服务 Python {platform.python_version()}",
            f"默认工作区: {DEFAULT_WORKSPACE}",
            f"写白名单 AGENTDOCK_ROOTS: {os.pathsep.join(str(r) for r in ALLOWED_ROOTS) or '(不限)'}",
        f"读侧敏感保护: {'开启' if SENSITIVE_READ_GUARD else '关闭'} | 文本双向脱敏: {'开启' if _MASK.enabled else '关闭'}",
            f"操作权限: {PERMISSION}",
            f"护栏模式 GUARD_MODE: {GUARD_MODE}"
            + ("（硬删除全拦，删除走 recycle_delete；丢弃 git 改动走 git_restore）" if GUARD_MODE == "strict"
               else "（⚠ compat：roots 内简单 rm 放行、git reset --hard 先备份后放行，其余照拦）"),
            f"沙箱 SANDBOX: " + ("bwrap（/ 只读，仅 roots 可写，/tmp 为私有 tmpfs）" if SANDBOX else "关闭"),
            f"防自断连接 NETGUARD: " + (f"开启（上网网卡 {', '.join(sorted(_protected_ifaces())) or '?'}、隧道、本服务受保护）"
                                     if NETGUARD else "关闭"),
            f"自动回收站 AUTO_TRASH: " + (
                "开启·执行时接管 + PATH 垫片（rm/rmdir/unlink 怎么写都进回收站，含 xargs/find -exec/sh -c/python subprocess/make；"
                "/bin/rm、sudo、env -i、改写 PATH、busybox rm、git rm 仍拦截；单句 git restore / checkout -- → git_restore）"
                if PATH_SHIM else
                "开启·执行时接管（任意位置的 rm/rmdir/unlink 执行时移入回收站，变量路径也行；"
                "/bin/rm、command/xargs/find -exec/sudo/env/nohup/sh -c 等绕开写法仍拦截；单句 git restore / checkout -- → git_restore）"
                if RUNTIME_TRASH else
                "开启（命令开头的简单 rm/rmdir/unlink → 回收站；单句 git restore / checkout -- → git_restore）"
                if AUTO_TRASH else "关闭") + _trash_count_note(),
            f"命令: run_command 超时 {TIMEOUT_MIN}-{TIMEOUT_MAX}s（默认 300），最多 {EXEC_SLOTS} 条并行；长任务用 run_background",
            f"上限: 单命令 {MAX_COMMAND_CHARS} 字符 / 输出 {MAX_OUTPUT_BYTES // 1024 // 1024}MB（超限杀进程组）"
            f" / read_file 单次 {MAX_CHARS_DEFAULT} 转义字符预算",
            f"占用: 日志 {_dir_usage(LOG_DIR)[1] / 1e6:.1f}MB / {_dir_usage(LOG_DIR)[0]} 文件"
            f"｜命令全文 {_dir_usage(CMD_LOG_DIR)[0]} 个｜写前快照 {_dir_usage(BACKUP_ROOT)[0]} 个",
            f"今日调用: {_today_stats()}",
        ] + ([f"工作区约定: {DEFAULT_WORKSPACE / 'AGENTS.md'}（存在，开工前先读）"]
             if (DEFAULT_WORKSPACE / "AGENTS.md").is_file() else []) + _MEM.brief_for_sysinfo()
        return "\n".join(lines)

    return _run("get_system_info", session, {"session": session}, body)


@mcp.tool(output_schema=None, annotations=_ANN_EDIT)
def memory(
    action: str = "index",
    ids: str = "",
    topic_id: str = "",
    query: str = "",
    fact: str = "",
    topic_hint: str = "",
    content: str = "",
    summary: str = "",
    tags: str = "",
    expected_version: int = -1,
    mode: str = "replace",
    mark_done: str = "",
    source_client: str = "",
    max_results: int = 20,
    session: str = "default",
) -> str:
    """跨平台共享本机记忆库（所有接入 AgentDock 的网页端 AI 共用同一份本机记忆，默认存于 ~/.local/share/agentdock/memory）。

    action 可选：
    - index：查看精简全局索引与待整理 inbox 条数（自动同步 INDEX.md）。
    - get：按 ids 读完整主题（支持 "a|b|c" 批量），返回版本号与正文。
    - search：按 query 关键词检索全部主题与待整理 inbox。
    - inbox：低摩擦追加一条已验证的新事实/环境变更/用户偏好（传 fact，可选 topic_hint），不覆盖主文件。
    - upsert：创建或更新主题（传 topic_id、content，新建需 summary；覆盖已有主题时 mode="replace" 必传 expected_version 防并发覆盖，或用 mode="append" 追加）。
    - consolidate：不传 mark_done 时列出待整理 inbox 条目；归并后传 mark_done="id1|id2" 或 "all" 标记已处理。
    - archive：将过时/结项的主题（topic_id）移入 archive/ 归档。
    严禁写入明文密码/Token/密钥（服务端自动拦截，请改写配置文件路径指针）。"""

    def body() -> str:
        act = (action or "index").strip().lower()
        mdir = _MEM.get_memory_dir()
        client = (source_client or "").strip() or _client_tag() or "unknown"
        bid = _new_batch_id()
        snap = lambda p: _snapshot(p, batch_id=bid, session=session, tool="memory")
        if act == "index":
            return _MEM.action_index(mdir)
        if act == "get":
            return _MEM.action_get(mdir, ids or topic_id)
        if act == "search":
            return _MEM.action_search(mdir, query, max_results=max_results)
        if act == "inbox":
            return _MEM.action_inbox(mdir, fact, topic_hint=topic_hint, source_client=client)
        if act == "upsert":
            exp = None if expected_version is None or int(expected_version) < 0 else int(expected_version)
            return _MEM.action_upsert(
                mdir, topic_id, content,
                summary=summary, tags=tags, expected_version=exp,
                mode=mode, source_client=client, snapshot_fn=snap,
            )
        if act == "consolidate":
            return _MEM.action_consolidate(mdir, mark_done=mark_done, source_client=client)
        if act == "archive":
            return _MEM.action_archive(mdir, topic_id, source_client=client, snapshot_fn=snap)
        raise ValueError(f"未知 action: {action}（可选 index / get / search / inbox / upsert / consolidate / archive）")

    return _run(
        "memory", session,
        {"action": action, "ids": ids, "topic_id": topic_id, "query": query, "topic_hint": topic_hint, "mode": mode},
        body,
    )


# ── 图片查看（实验性）────────────────────────────────────────────────
IMAGE_MAX_BYTES = 5 * 1024 * 1024


def _image_meta(data: bytes) -> tuple[str, int, int]:
    """不依赖 PIL，按文件头解析 (格式, 宽, 高)；无法识别时宽高为 0。"""
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        w, h = struct.unpack(">II", data[16:24])
        return "png", w, h
    if data[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", data[6:10])
        return "gif", w, h
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        chunk = data[12:16]
        if chunk == b"VP8X":
            return "webp", 1 + int.from_bytes(data[24:27], "little"), 1 + int.from_bytes(data[27:30], "little")
        if chunk == b"VP8L":
            b = int.from_bytes(data[21:25], "little")
            return "webp", (b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1
        if chunk == b"VP8 ":
            w, h = struct.unpack("<HH", data[26:30])
            return "webp", w & 0x3FFF, h & 0x3FFF
        return "webp", 0, 0
    if data[:2] == b"\xff\xd8":
        i = 2
        while i + 9 < len(data):
            if data[i] != 0xFF:
                i += 1
                continue
            marker = data[i + 1]
            if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            seg = struct.unpack(">H", data[i + 2 : i + 4])[0]
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                h, w = struct.unpack(">HH", data[i + 5 : i + 9])
                return "jpeg", w, h
            i += 2 + seg
        return "jpeg", 0, 0
    return "", 0, 0


def _shrink_image(src: pathlib.Path, fmt: str) -> tuple[pathlib.Path | None, str]:
    """用 ffmpeg 把图片缩到 ≤2000px、压成 jpg；失败返回 (None, 原因)。"""
    ff = shutil.which("ffmpeg")
    if not ff:
        return None, "未找到 ffmpeg，无法降采样"
    IMG_TMP_DIR.mkdir(parents=True, exist_ok=True)
    out = IMG_TMP_DIR / f"img-{dt.datetime.now().strftime('%Y%m%d-%H%M%S-%f')}.jpg"
    cmd = [
        ff, "-y", "-loglevel", "error", "-i", str(src),
        "-vf", "scale='min(2000,iw)':'min(2000,ih)':force_original_aspect_ratio=decrease",
        "-q:v", "3", str(out),
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, "ffmpeg 超时"
    if r.returncode != 0 or not out.is_file() or out.stat().st_size == 0:
        return None, f"ffmpeg 失败: {_clip(r.stderr.strip(), 300)}"
    return out, ""


def _capture_clipboard_image() -> tuple[pathlib.Path, str]:
    """从本机剪贴板读取图片（优先 Wayland wl-paste，回退 X11 xclip），写入 IMG_TMP_DIR。"""
    IMG_TMP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    mime_ext = [("image/png", "png"), ("image/jpeg", "jpg"), ("image/webp", "webp"), ("image/gif", "gif")]
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-paste"):
        r_types = subprocess.run(["wl-paste", "--list-types"], capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL)
        types = [t.strip() for t in (r_types.stdout or "").splitlines() if t.strip()]
        for mime, ext in mime_ext:
            if mime in types:
                r_img = subprocess.run(["wl-paste", "--type", mime], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
                if r_img.returncode == 0 and r_img.stdout:
                    out = IMG_TMP_DIR / f"clip-{stamp}.{ext}"
                    out.write_bytes(r_img.stdout)
                    return out, f"剪贴板图片（wl-paste {mime}）"
        cur = ", ".join(types[:6]) if types else "空"
        raise ValueError(f"剪贴板当前没有图片（现有类型: {cur}）。可先按 PrintScreen 截图到剪贴板再重试。")
    if os.environ.get("DISPLAY") and shutil.which("xclip"):
        for mime, ext in mime_ext:
            r_img = subprocess.run(["xclip", "-selection", "clipboard", "-t", mime, "-o"], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
            if r_img.returncode == 0 and r_img.stdout:
                out = IMG_TMP_DIR / f"clip-{stamp}.{ext}"
                out.write_bytes(r_img.stdout)
                return out, f"剪贴板图片（xclip {mime}）"
        raise ValueError("X11 剪贴板当前没有图片。可先截图到剪贴板再重试。")
    raise RuntimeError("无法访问剪贴板：需要 Wayland(wl-paste) 或 X11(xclip) 图形会话。")


def _capture_screen_image() -> tuple[pathlib.Path, str]:
    """截取当前桌面屏幕并写入 IMG_TMP_DIR（兼容 wlroots/GNOME Portal/X11）。"""
    IMG_TMP_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    out = IMG_TMP_DIR / f"screen-{stamp}.png"
    errs: list[str] = []
    # 1) wlroots Wayland: grim
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("grim"):
        r = subprocess.run(["grim", str(out)], capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL)
        if r.returncode == 0 and out.is_file() and out.stat().st_size > 0:
            return out, "实时截屏（grim）"
        errs.append(f"grim: {_clip((r.stderr or r.stdout).strip(), 120)}")
    # 2) GNOME / Freedesktop Portal Screenshot (Wayland 通用)
    if shutil.which("gdbus") and (os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DBUS_SESSION_BUS_ADDRESS")):
        token = f"agentdock_{secrets.token_hex(4)}"
        mon = None
        try:
            mon = subprocess.Popen(
                ["gdbus", "monitor", "--session", "--dest", "org.freedesktop.portal.Desktop"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            time.sleep(0.15)
            r = subprocess.run(
                [
                    "gdbus", "call", "--session",
                    "--dest", "org.freedesktop.portal.Desktop",
                    "--object-path", "/org/freedesktop/portal/desktop",
                    "--method", "org.freedesktop.portal.Screenshot.Screenshot",
                    "", f"{{'interactive': <false>, 'handle_token': <'{token}'>}}",
                ],
                capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
            )
            if r.returncode == 0:
                deadline = time.time() + 10.0
                uri = ""
                assert mon.stdout is not None
                while time.time() < deadline:
                    line = mon.stdout.readline()
                    if not line:
                        break
                    if token in line or "'uri':" in line:
                        m = re.search(r"'uri':\s*<'file://([^']+)'>", line)
                        if m:
                            uri = unquote(m.group(1))
                            break
                        if "Response (uint32 1" in line or "Response (uint32 2" in line:
                            errs.append("portal: 用户取消或系统拒绝截屏")
                            break
                if uri and pathlib.Path(uri).is_file():
                    shutil.copy2(uri, out)
                    return out, "实时截屏（xdg-desktop-portal）"
                if not errs or not errs[-1].startswith("portal:"):
                    errs.append("portal: 等待截屏响应超时（若桌面弹出授权框请点击允许，或改用 PrintScreen + clipboard）")
            else:
                errs.append(f"portal: {_clip(r.stderr.strip(), 120)}")
        except Exception as e:
            errs.append(f"portal: {e}")
        finally:
            if mon is not None:
                try:
                    mon.terminate()
                    mon.wait(timeout=1)
                except Exception:
                    pass
    # 3) gnome-screenshot / scrot / X11 ffmpeg
    for tool_name, cmd in (
        ("gnome-screenshot", ["gnome-screenshot", "-f", str(out)]),
        ("scrot", ["scrot", str(out)]),
    ):
        if shutil.which(tool_name):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL)
            if r.returncode == 0 and out.is_file() and out.stat().st_size > 0:
                return out, f"实时截屏（{tool_name}）"
            errs.append(f"{tool_name}: {_clip(r.stderr.strip(), 120)}")
    if os.environ.get("DISPLAY") and not os.environ.get("WAYLAND_DISPLAY") and shutil.which("ffmpeg"):
        r = subprocess.run(
            ["ffmpeg", "-y", "-loglevel", "error", "-f", "x11grab", "-i", os.environ["DISPLAY"], "-frames:v", "1", str(out)],
            capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL,
        )
        if r.returncode == 0 and out.is_file() and out.stat().st_size > 0:
            return out, "实时截屏（ffmpeg x11grab）"
        errs.append(f"x11grab: {_clip(r.stderr.strip(), 120)}")
    detail = "；".join(errs) if errs else "无可用截屏后端"
    raise RuntimeError(f"实时截屏失败（{detail}）。建议按 PrintScreen 截图到剪贴板后调用 view_image(path=\"clipboard\")。")


@mcp.tool(output_schema=None, annotations=_ANN_READ)
def view_image(path: str, session: str = "default") -> ToolResult:
    """查看本地图片（png/jpeg/gif/webp），也支持实时采集本机画面：
    path="clipboard"（或 "clip"）读取剪贴板图片；path="screen"（或 "screenshot"）截取当前屏幕。
    过大或超尺寸时自动用 ffmpeg 降采样后再发送，返回图片内容与尺寸/格式/原始大小信息。"""

    def body():
        key = (path or "").strip().lower()
        src_note = ""
        if key in ("clipboard", "clip"):
            p, src_note = _capture_clipboard_image()
        elif key in ("screen", "screenshot"):
            p, src_note = _capture_screen_image()
        else:
            p = _check_path(path)
        if not p.is_file():
            raise FileNotFoundError(f"文件不存在: {p}")
        size = p.stat().st_size
        with open(p, "rb") as f:
            head = f.read(64 * 1024)
        fmt, w, h = _image_meta(head)
        if not fmt:
            raise ValueError(f"不是支持的图片格式（png/jpeg/gif/webp）: {p}")
        dims = f"{w}×{h}" if w and h else "未知"
        prefix = f"来源 {src_note}\n" if src_note else ""
        meta = f"{prefix}图片 {p}\n格式 {fmt} | 尺寸 {dims} | 原始大小 {size / 1024:.1f} KB"
        big = size > IMAGE_MAX_BYTES or (w and h and max(w, h) > 2000)
        ttl_min = max(1, DL_TOKEN_TTL // 60)
        if big:
            shrunk, why = _shrink_image(p, fmt)
            if shrunk is None:
                img_url = _mint_download_url(p, inline=True, fmt=fmt)
                return (
                    meta
                    + f"\n图片过大（>{IMAGE_MAX_BYTES // 1024 // 1024}MB 或 >2000px），降采样失败：{why}"
                    + f"\n临时直链（{ttl_min} 分钟有效）: {img_url}"
                )
            data = shrunk.read_bytes()
            nw, nh = _image_meta(data[:64 * 1024])[1:]
            img_url = _mint_download_url(shrunk, inline=True, fmt="jpeg")
            meta += (
                f"\n已降采样: {nw}×{nh} | {len(data) / 1024:.1f} KB"
                f"\n临时直链（{ttl_min} 分钟有效）: {img_url}"
                f"\n（临时文件 {shrunk}，按保留策略自动清理）"
            )
            return ToolResult(content=[TextContent(type="text", text=meta), Image(data=data, format="jpeg").to_image_content()])
        data = head if size <= len(head) else None
        if data is None:
            with open(p, "rb") as f:
                data = f.read()
        img_url = _mint_download_url(p, inline=True, fmt=fmt)
        meta += f"\n临时直链（{ttl_min} 分钟有效）: {img_url}"
        return ToolResult(content=[TextContent(type="text", text=meta), Image(data=data, format=fmt).to_image_content()])

    return _run("view_image", session, {"path": path, "session": session}, body)


# ── Cua Driver（本机桌面 Computer Use）桥接 ──────────────────────────────
# computer_use 发现 cua-driver 守护进程没在运行时，是否自动拉起（systemctl --user start / 后台 serve）。
# 默认关闭：一次失败的工具调用不应顺手改动系统服务；需要时设 AGENTDOCK_CUA_AUTOSTART=1。
CUA_AUTOSTART = os.environ.get("AGENTDOCK_CUA_AUTOSTART", "0").strip().lower() in ("1", "true", "yes", "on")


def _find_cua_driver() -> str:
    """按环境变量 / PATH / 跨平台标准安装路径定位 cua-driver 可执行文件。"""
    explicit = os.environ.get("AGENTDOCK_CUA_BIN", "").strip()
    if explicit:
        return explicit
    hit = shutil.which("cua-driver")
    if hit:
        return hit
    home = pathlib.Path.home()
    if _IS_WINDOWS:
        local_app = pathlib.Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
        candidates = [
            local_app / "cua-driver" / "cua-driver.exe",
            home / ".local" / "bin" / "cua-driver.exe",
            home / ".cua-driver" / "packages" / "current" / "cua-driver.exe",
        ]
    else:
        candidates = [
            home / ".local" / "bin" / "cua-driver",
            home / ".cua-driver" / "packages" / "current" / "cua-driver",
        ]
    for c in candidates:
        if c.is_file():
            return str(c)
    return str(candidates[0])


CUA_DRIVER_BIN = _find_cua_driver()
CUA_DRIVER_SOCKET = os.environ.get("AGENTDOCK_CUA_SOCKET", "").strip()
CUA_MAX_TEXT_CHARS = int(os.environ.get("AGENTDOCK_CUA_MAX_CHARS", "14000"))
_CUA_NO_SESSION_TOOLS = frozenset({
    "check_for_update", "check_permissions", "get_config",
    "get_guide", "get_screen_size", "list_apps",
})
_CUA_IMAGE_KEYS = ("screenshot_png_b64", "image_png_b64", "png_b64")


def _cua_env() -> dict[str, str]:
    env = _command_env()
    if _IS_WINDOWS:
        return env
    env.pop("NO_AT_BRIDGE", None)
    env.setdefault("CUA_DRIVER_RS_ENABLE_WAYLAND", "1")
    if not env.get("DISPLAY") and pathlib.Path("/tmp/.X11-unix/X0").exists():
        env["DISPLAY"] = ":0"
    if env.get("CUA_WAYLAND_NEST") == "1" and not env.get("CUA_WAYLAND_NEST_COMPOSITOR"):
        comp = next((c for c in ("labwc", "sway", "cage") if shutil.which(c)), None)
        if comp:
            env["CUA_WAYLAND_NEST_COMPOSITOR"] = comp
    return env


def _cua_subprocess_kwargs(detached: bool = False) -> dict:
    if _IS_WINDOWS:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        if detached:
            flags |= getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        return {"creationflags": flags}
    return {"start_new_session": True} if detached else {}


def _cua_prepare_image(raw_bytes: bytes) -> tuple[bytes, str, str]:
    """把 Cua Driver 返回的 PNG 字节转为可直接发送的图片（超限时自动降采样）。"""
    fmt, w, h = _image_meta(raw_bytes[:64 * 1024])
    fmt = fmt or "png"
    dims = f"{w}×{h}" if w and h else "未知"
    size_kb = len(raw_bytes) / 1024
    if len(raw_bytes) > IMAGE_MAX_BYTES or (w and h and max(w, h) > 2000):
        IMG_TMP_DIR.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        tmp_in = IMG_TMP_DIR / f"cua-{stamp}.{fmt}"
        tmp_in.write_bytes(raw_bytes)
        shrunk, why = _shrink_image(tmp_in, fmt)
        if shrunk is not None:
            data = shrunk.read_bytes()
            nw, nh = _image_meta(data[:64 * 1024])[1:]
            return data, "jpeg", f"<已附带图片: 原 {dims} {size_kb:.1f}KB → 降采样 {nw}×{nh} {len(data)/1024:.1f}KB>"
        return raw_bytes, fmt, f"<已附带图片: {dims} {size_kb:.1f}KB（降采样跳过: {why}）>"
    return raw_bytes, fmt, f"<已附带图片: {dims} {size_kb:.1f}KB>"


def _cua_clip_text(text: str, action: str) -> str:
    if len(text) <= CUA_MAX_TEXT_CHARS:
        return text
    CMD_LOG_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    dump = CMD_LOG_DIR / f"cua-{action}-{stamp}.json"
    try:
        dump.write_text(text, encoding="utf-8", errors="replace")
        tail_note = f"\n…[输出过长已截断：原 {len(text)} 字符，完整结果见 {dump}]…"
    except OSError:
        tail_note = f"\n…[输出过长已截断：原 {len(text)} 字符]…"
    return text[:CUA_MAX_TEXT_CHARS] + tail_note


@mcp.tool(output_schema=None, annotations=_ANN_EXEC)
def computer_use(
    action: str,
    args: str = "{}",
    session: str = "agentdock",
    timeout: int = 30,
) -> ToolResult | str:
    """通过本机常驻 Cua Driver 操控 Ubuntu 桌面 GUI 应用（AT-SPI 控件树 + 后台点击 + 截图）。
    内置元命令：action=\"status\" | \"doctor\" | \"list_tools\" | \"describe\"（args 填工具名或 {\"tool\":\"click\"}）。
    常用操作：list_windows、get_window_state、get_desktop_state、click（优先 element_token）、
    double_click、type_text、press_key、hotkey、scroll、drag、bring_to_front、run_steps、
    clipboard_read、clipboard_write、end_session。
    默认复用持久 session 以保持 snapshot_id/element_token 有效；若返回含截图会自动转为图片附带。"""

    def body():
        act = (action or "").strip()
        if not act:
            raise ValueError("action 不能为空（示例: status / list_tools / list_windows / get_window_state / click）")
        bin_path = pathlib.Path(os.environ.get("AGENTDOCK_CUA_BIN", "").strip() or _find_cua_driver())
        if not bin_path.is_file():
            raise FileNotFoundError(
                f"未找到 cua-driver（{bin_path}）。请先安装或设置 AGENTDOCK_CUA_BIN。"
            )
        t_sec = max(1, min(int(timeout or 30), 180))
        env = _cua_env()
        sock_val = os.environ.get("AGENTDOCK_CUA_SOCKET", "").strip() or CUA_DRIVER_SOCKET
        sock_args = ["--socket", sock_val] if sock_val else []

        def _exec(argv: list[str]) -> subprocess.CompletedProcess:
            return subprocess.run(
                argv, capture_output=True, text=True, timeout=t_sec,
                env=env, stdin=subprocess.DEVNULL, **_cua_subprocess_kwargs(),
            )

        if act in ("list_tools", "list-tools"):
            r = _exec([str(bin_path), "list-tools"])
            if r.returncode != 0:
                raise RuntimeError((r.stderr or r.stdout).strip() or f"list-tools 退出码 {r.returncode}")
            return _cua_clip_text(r.stdout.strip(), "list_tools")

        if act == "describe":
            raw = (args or "").strip()
            tool_name = raw
            if raw.startswith("{"):
                obj = json.loads(raw)
                tool_name = str(obj.get("tool") or obj.get("name") or "").strip()
            if not tool_name:
                raise ValueError("describe 需要在 args 中提供工具名，例如 args='click' 或 args='{\"tool\":\"click\"}'")
            r = _exec([str(bin_path), "describe", tool_name])
            if r.returncode != 0:
                raise RuntimeError((r.stderr or r.stdout).strip() or f"describe 退出码 {r.returncode}")
            return _cua_clip_text(r.stdout.strip(), f"describe-{tool_name}")

        if act == "doctor":
            r = _exec([str(bin_path), "doctor"])
            out = (r.stdout or "") + ("\n" + r.stderr if r.stderr else "")
            return _cua_clip_text(out.strip(), "doctor")

        if act == "status":
            r1 = _exec([str(bin_path), "status", *sock_args])
            r2 = _exec([str(bin_path), "call", *sock_args, "check_permissions", "{}"])
            parts = [(r1.stdout or r1.stderr).strip()]
            if r2.returncode == 0 and r2.stdout.strip():
                parts.append("check_permissions:\n" + r2.stdout.strip())
            elif r2.stderr.strip():
                parts.append("check_permissions error: " + r2.stderr.strip())
            return "\n\n".join(p for p in parts if p)

        # 常规 Cua Driver 工具调用
        raw_args = (args or "").strip()
        if not raw_args:
            payload: dict = {}
        else:
            try:
                payload = json.loads(raw_args)
            except json.JSONDecodeError as e:
                raise ValueError(f"args 不是合法 JSON：{e}") from e
            if not isinstance(payload, dict):
                raise ValueError("args 必须是 JSON 对象（如 '{\"pid\": 1234}'）")

        injected_session = False
        sess = (session or "").strip()
        if sess and "session" not in payload and act not in _CUA_NO_SESSION_TOOLS:
            payload["session"] = sess
            injected_session = True

        def _call_once(p: dict) -> subprocess.CompletedProcess:
            return _exec([str(bin_path), "call", *sock_args, act, json.dumps(p, ensure_ascii=False)])

        r = _call_once(payload)
        # 守护进程未运行时：默认只报错并给出启动方法，不再自作主张去 `systemctl --user start` 或后台拉起
        # cua-driver。需要旧行为（自动拉起）时设置 AGENTDOCK_CUA_AUTOSTART=1。
        daemon_down = False
        if r.returncode != 0:
            err_txt = (r.stderr or r.stdout or "").lower()
            daemon_down = any(k in err_txt for k in ("connection refused", "no such file", "not running", "daemon", "pipe"))
            if daemon_down and CUA_AUTOSTART:
                started = False
                if not sock_val and not _IS_WINDOWS and shutil.which("systemctl"):
                    sr = subprocess.run(
                        ["systemctl", "--user", "start", "cua-driver.service"],
                        capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL,
                    )
                    started = sr.returncode == 0
                if not started:
                    try:
                        subprocess.Popen(
                            [str(bin_path), "serve", *sock_args],
                            env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            **_cua_subprocess_kwargs(detached=True),
                        )
                        started = True
                    except OSError:
                        started = False
                if started:
                    time.sleep(1.5)
                    r = _call_once(payload)
        # 若某个工具不接受自动注入的 session 字段，剥离后重试一次
        if r.returncode != 0 and injected_session:
            err_txt = (r.stderr or r.stdout or "").lower()
            if "session" in err_txt and any(k in err_txt for k in ("additional", "unknown", "unexpected")):
                payload.pop("session", None)
                r = _call_once(payload)

        stdout = (r.stdout or "").strip()
        stderr = (r.stderr or "").strip()
        if r.returncode != 0 and daemon_down and not CUA_AUTOSTART and not stdout:
            how = ("systemctl --user start cua-driver.service（已安装该用户服务时）或 "
                   if not sock_val and not _IS_WINDOWS else "")
            raise RuntimeError(
                f"cua-driver 守护进程未运行（{_clip(stderr, 200) or '连接失败'}）。"
                f"请先启动：{how}{bin_path} serve{(' --socket ' + sock_val) if sock_val else ''}；"
                "或设置 AGENTDOCK_CUA_AUTOSTART=1 让 AgentDock 自动拉起"
            )
        if r.returncode != 0 and not stdout:
            raise RuntimeError(stderr or f"cua-driver call {act} 退出码 {r.returncode}")

        # 尝试解析 JSON 并提取内嵌截图
        img_block = None
        try:
            parsed = json.loads(stdout)
        except Exception:
            parsed = None

        if isinstance(parsed, dict):
            for key in _CUA_IMAGE_KEYS:
                b64_val = parsed.get(key)
                if isinstance(b64_val, str) and len(b64_val) > 64:
                    try:
                        raw_png = base64.b64decode(b64_val)
                        img_bytes, fmt, note = _cua_prepare_image(raw_png)
                        parsed[key] = note
                        img_block = Image(data=img_bytes, format=fmt).to_image_content()
                    except Exception as e:
                        parsed[key] = f"<截图解码失败: {e}>"
                    break
            text_out = json.dumps(parsed, ensure_ascii=False, indent=2)
        else:
            text_out = stdout or stderr

        text_out = _cua_clip_text(text_out, act)
        if img_block is not None:
            return ToolResult(content=[TextContent(type="text", text=text_out), img_block])
        return text_out

    return _run(
        "computer_use",
        session,
        {"action": action, "args": _clip(args, 200), "session": session, "timeout": timeout},
        body,
    )


# ── D 段：cmd 落盘上限 ────────────────────────────────────────────────
# 单条命令日志只保留「开头 1MB + 结尾 256KB」（尾部是报错与退出信息）；
# cmd 目录总量上限 200MB，超出后按 mtime 从最旧的开始删。
CMD_LOG_HEAD = int(os.environ.get("AGENTDOCK_CMD_LOG_HEAD", str(1 * 1024 * 1024)))
CMD_LOG_TAIL = int(os.environ.get("AGENTDOCK_CMD_LOG_TAIL", str(256 * 1024)))
CMD_LOG_TOTAL_MAX = int(os.environ.get("AGENTDOCK_CMD_LOG_TOTAL_MAX", str(200 * 1024 * 1024)))


def _cap_one_log(path: pathlib.Path, head: int = CMD_LOG_HEAD, tail: int = CMD_LOG_TAIL) -> bool:
    """把单条命令日志裁到 head+tail；返回是否裁剪过。裁剪后中间写一行标记。"""
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size <= head + tail:
        return False
    try:
        with open(path, "rb") as f:
            first = f.read(head)
            f.seek(size - tail)
            last = f.read(tail)
        marker = (f"\n…[日志已裁剪：保留开头 {head} 字节 + 结尾 {tail} 字节，"
                  f"原 {size} 字节，省略 {size - head - tail} 字节]…\n").encode("utf-8")
        tmp = path.with_suffix(path.suffix + ".capping")
        with open(tmp, "wb") as f:
            f.write(first + marker + last)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def _cap_cmd_logs() -> str:
    """裁剪超限的单条日志 + 把 cmd 目录总量压到上限（超了删最旧）。返回摘要。"""
    if not CMD_LOG_DIR.is_dir():
        return ""
    capped = 0
    files: list[tuple[float, int, pathlib.Path]] = []
    total = 0
    for f in CMD_LOG_DIR.glob("cmd-*.log"):
        try:
            st = f.stat()
        except OSError:
            continue
        if st.st_size > CMD_LOG_HEAD + CMD_LOG_TAIL:
            if _cap_one_log(f):
                capped += 1
                st = f.stat()
        files.append((st.st_mtime, st.st_size, f))
        total += st.st_size
    removed = 0
    if total > CMD_LOG_TOTAL_MAX:
        files.sort(key=lambda x: x[0])          # 最旧的先删
        for _mt, size, f in files:
            if total <= CMD_LOG_TOTAL_MAX * 0.9:   # 一次多腾 10%，避免每次调用都删
                break
            try:
                f.unlink()
                total -= size
                removed += 1
            except OSError:
                continue
    bits = []
    if capped:
        bits.append(f"裁剪 {capped} 条超长日志")
    if removed:
        bits.append(f"删除最旧 {removed} 条（总量压到 {total / 1e6:.0f}MB）")
    return "；".join(bits)


SSE_KEEPALIVE_SEC = float(os.environ.get("AGENTDOCK_SSE_KEEPALIVE_SEC", "15"))


def _keepalive_wrap(app):
    """给 SSE 流式响应每 N 秒插一行注释帧（`: keepalive`），防止代理掐断空闲连接。"""
    import asyncio

    async def wrapper(scope, receive, send):
        if scope["type"] != "http" or not SSE_KEEPALIVE_SEC:
            return await app(scope, receive, send)

        lock = asyncio.Lock()
        state = {"sse": False}
        last = [asyncio.get_event_loop().time()]
        done = asyncio.Event()

        async def send_patched(msg):
            async with lock:
                if msg["type"] == "http.response.start":
                    hdrs = {k.lower(): v for k, v in (msg.get("headers") or [])}
                    state["sse"] = b"text/event-stream" in hdrs.get(b"content-type", b"")
                if msg["type"] == "http.response.body":
                    last[0] = asyncio.get_event_loop().time()
                    if not msg.get("more_body", False):
                        state["sse"] = False
                await send(msg)

        async def heartbeat():
            while not done.is_set():
                await asyncio.sleep(min(SSE_KEEPALIVE_SEC, 5))
                if done.is_set() or not state["sse"]:
                    continue
                if asyncio.get_event_loop().time() - last[0] < SSE_KEEPALIVE_SEC:
                    continue
                try:
                    async with lock:
                        await send({"type": "http.response.body", "body": b": keepalive\n\n",
                                    "more_body": True})
                    last[0] = asyncio.get_event_loop().time()
                except Exception:
                    return

        hb = asyncio.create_task(heartbeat())
        try:
            await app(scope, receive, send_patched)
        finally:
            done.set()
            hb.cancel()

    return wrapper


def _prune_retention() -> str:
    """按 RETENTION_DAYS 清理命令全文 / 审计 / 截图临时文件 / 旧快照 / 旧 JSONL。"""
    cutoff = time.time() - RETENTION_DAYS * 86400
    removed = 0
    for d in (CMD_LOG_DIR, AUDIT_DIR, IMG_TMP_DIR):
        if not d.is_dir():
            continue
        for f in d.glob("*"):
            try:
                if f.is_file() and f.stat().st_mtime < cutoff:
                    f.unlink()
                    removed += 1
            except OSError:
                continue
    if BACKUP_ROOT.is_dir():
        for sub in BACKUP_ROOT.iterdir():
            if not sub.is_dir():
                continue
            try:
                age = (dt.date.today() - dt.date.fromisoformat(sub.name)).days
            except ValueError:
                continue
            if age > RETENTION_DAYS:
                shutil.rmtree(sub, ignore_errors=True)
                removed += 1
    for f in LOG_DIR.glob("agentdock-*.jsonl"):
        try:
            if f.stat().st_mtime < cutoff:
                f.unlink()
                removed += 1
        except OSError:
            continue
    capped = _cap_cmd_logs()
    extra = f"；{capped}" if capped else ""
    return f"清理 {removed} 项（保留 {RETENTION_DAYS} 天）{extra}"


def _retention_daemon() -> None:
    while True:
        time.sleep(6 * 3600)
        try:
            print(f"[AgentDock] {_prune_retention()}", flush=True)
        except Exception:
            pass


_ACTIVE_DISABLED_TOOLS: set[str] = set()
_ALL_KNOWN_TOOLS: set[str] = set()


def _apply_tool_switches() -> None:
    try:
        import asyncio as _aio
        names = {t.name for t in _aio.run(mcp.list_tools())}
        _ALL_KNOWN_TOOLS.update(names)
        if not TOOLS_DISABLED:
            return
        unknown = TOOLS_DISABLED - names
        if unknown:
            print(f"[AgentDock] ⚠️ AGENTDOCK_TOOLS_DISABLE 里有不存在的工具: {sorted(unknown)}", flush=True)
        valid = TOOLS_DISABLED & names
        if valid:
            mcp.disable(names=valid)
            _ACTIVE_DISABLED_TOOLS.update(valid)
        print(f"[AgentDock] 已按 AGENTDOCK_TOOLS_DISABLE 关闭: {sorted(valid)}", flush=True)
    except Exception as e:
        print(f"[AgentDock] ⚠️ 工具开关应用失败: {type(e).__name__}: {e}", flush=True)


async def _reload_tool_switches(target_disabled: list[str]) -> dict:
    if not _ALL_KNOWN_TOOLS:
        _ALL_KNOWN_TOOLS.update(t.name for t in await mcp.list_tools())
    known = set(_ALL_KNOWN_TOOLS)
    wanted = {str(x).strip() for x in target_disabled if str(x).strip()} & known
    to_disable = wanted - _ACTIVE_DISABLED_TOOLS
    to_enable = _ACTIVE_DISABLED_TOOLS - wanted
    if to_disable:
        mcp.disable(names=to_disable)
    if to_enable:
        mcp.enable(names=to_enable)
    _ACTIVE_DISABLED_TOOLS.clear()
    _ACTIVE_DISABLED_TOOLS.update(wanted)

    attempted_sessions = 0
    sse_subscribers = 0
    # Number of active SSE sessions whose send_tool_list_changed() call completed without error.
    notified_sessions = 0
    if not STATELESS_HTTP:
        dead_sids = [sid for sid, ref in list(_ACTIVE_CONNECTIONS.items()) if ref() is None]
        for sid in dead_sids:
            _ACTIVE_CONNECTIONS.pop(sid, None)
        active_sids = [sid for sid in list(_ACTIVE_CONNECTIONS) if _ACTIVE_SSE_SESSIONS.get(sid, 0) > 0]
        sse_subscribers = len(active_sids)
        if to_disable or to_enable:
            from mcp.server.session import ServerSession as _ServerSession

            for sid in active_sids:
                ref = _ACTIVE_CONNECTIONS.get(sid)
                conn = ref() if ref is not None else None
                if conn is None:
                    _ACTIVE_CONNECTIONS.pop(sid, None)
                    continue
                attempted_sessions += 1
                try:
                    await _ServerSession(conn.outbound, conn).send_tool_list_changed()
                    notified_sessions += 1
                except Exception:
                    _ACTIVE_CONNECTIONS.pop(sid, None)

    return {
        "ok": True,
        "disabled": sorted(_ACTIVE_DISABLED_TOOLS),
        "enabled_delta": sorted(to_enable),
        "disabled_delta": sorted(to_disable),
        "attempted_sessions": attempted_sessions,
        "sse_subscribers": sse_subscribers,
        "notified_sessions": notified_sessions,
        "notified": notified_sessions > 0,
    }


def _download_wrap(app):
    """附件只携带限时随机票据，和 MCP 接入凭证独立。"""
    dl_prefix = "/dl/"
    img_prefix = "/img/"

    async def _send_404(send, msg: bytes = b"Not Found"):
        await send({
            "type": "http.response.start",
            "status": 404,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(msg)).encode("ascii")),
                (b"cache-control", b"no-store"),
            ],
        })
        await send({"type": "http.response.body", "body": msg, "more_body": False})

    async def wrapper(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        path = scope.get("path", "")
        if path.startswith(dl_prefix):
            inline = False
            tok_raw = path[len(dl_prefix):]
        elif path.startswith(img_prefix):
            inline = True
            tok_raw = path[len(img_prefix):]
        else:
            return await app(scope, receive, send)
        method = scope.get("method", "GET").upper()
        if method not in ("GET", "HEAD"):
            return await _send_404(send, b"Method Not Allowed")
        if not tok_raw or "/" in tok_raw:
            return await _send_404(send)
        tok = tok_raw.split(".", 1)[0] if inline else tok_raw
        if not tok:
            return await _send_404(send)
        now = time.monotonic()
        with _DL_LOCK:
            entry = _DL_TOKENS.get(tok)
            if entry and entry[1] <= now:
                _DL_TOKENS.pop(tok, None)
                entry = None
        if not entry or entry[2] != inline:
            return await _send_404(send, b"Expired or invalid download token")
        target = entry[0]
        try:
            fh = open(target, "rb")
        except OSError:
            return await _send_404(send)
        try:
            st = os.fstat(fh.fileno())
            if _file_identity(st) != entry[3]:
                return await _send_404(send)
            size = st.st_size
            ctype = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
            if inline:
                fmt = _image_meta(fh.read(64))[0]
                if fmt not in ("jpeg", "jpg", "webp", "gif", "png"):
                    return await _send_404(send)
                ctype = "image/" + ("jpeg" if fmt == "jpg" else fmt)
                fh.seek(0)
            disp_type = "inline" if inline else "attachment"
            disp = f"{disp_type}; filename*=UTF-8''{quote(target.name)}"
            headers = [
                (b"content-type", ctype.encode("latin-1")),
                (b"content-length", str(size).encode("ascii")),
                (b"content-disposition", disp.encode("latin-1")),
                (b"cache-control", b"no-store"),
                (b"x-content-type-options", b"nosniff"),
                (b"referrer-policy", b"no-referrer"),
            ]
            if inline:
                headers.append((b"access-control-allow-origin", b"*"))
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": headers,
            })
            if method == "HEAD" or size == 0:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            remaining = size
            while True:
                chunk = fh.read(min(remaining, 65536))
                remaining -= len(chunk)
                if not chunk:
                    await send({"type": "http.response.body", "body": b"", "more_body": False})
                    break
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
        finally:
            fh.close()

    return wrapper


_START_MONO = time.monotonic()


def _direct_loopback(scope) -> bool:
    peer = scope.get("client")
    if not peer or peer[0] not in ("127.0.0.1", "::1"):
        return False
    names = {k.lower() for k, _ in scope.get("headers", ())}
    return not (names & {b"forwarded", b"cf-connecting-ip", b"x-real-ip"}
                or any(k.startswith(b"x-forwarded-") for k in names))


def _health_wrap(app):
    """回环直连可看进程信息。公网只返回服务标识与存活标志。"""

    async def wrapper(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        if method in ("GET", "HEAD") and path in ("/healthz", "/_agentdock/healthz"):
            if path == "/healthz" and not _direct_loopback(scope):
                return await app(scope, receive, send)
            data = {"ok": True, "service": "agentdock-mcp"}
            if path == "/healthz":
                data.update(pid=os.getpid(), uptime_sec=round(time.monotonic() - _START_MONO, 1),
                            instance=os.environ.get("AGENTDOCK_INSTANCE", ""), no_confirm=NO_CONFIRM,
                            sensitive_read_guard=SENSITIVE_READ_GUARD, privacy_mask=_MASK.enabled)
            body = json.dumps(data).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            })
            await send({
                "type": "http.response.body",
                "body": b"" if method == "HEAD" else body,
                "more_body": False,
            })
            return
        if method == "GET" and path == "/_agentdock/masking_stats" and _direct_loopback(scope):
            body = json.dumps({"ok": True, **_MASK.stats()}, ensure_ascii=False).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            })
            await send({"type": "http.response.body", "body": body, "more_body": False})
            return
        if method in ("GET", "POST") and path == "/_agentdock/reload_tools" and _direct_loopback(scope):
            expected_inst = os.environ.get("AGENTDOCK_INSTANCE", "").strip()
            hdr_map = {k.lower(): v.decode("latin1") for k, v in scope.get("headers", ())}
            got_inst = hdr_map.get(b"x-agentdock-instance", "").strip()
            if not expected_inst or not got_inst or not hmac.compare_digest(expected_inst, got_inst):
                err_b = json.dumps({"ok": False, "error": "forbidden"}).encode("utf-8")
                await send({
                    "type": "http.response.start",
                    "status": 403,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(err_b)).encode("ascii")),
                    ],
                })
                await send({"type": "http.response.body", "body": err_b, "more_body": False})
                return
            if method == "GET":
                if not _ALL_KNOWN_TOOLS:
                    _ALL_KNOWN_TOOLS.update(t.name for t in await mcp.list_tools())
                res_obj = {
                    "ok": True,
                    "disabled": sorted(_ACTIVE_DISABLED_TOOLS),
                    "known_tools": sorted(_ALL_KNOWN_TOOLS),
                }
                body = json.dumps(res_obj, ensure_ascii=False).encode("utf-8")
                await send({
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode("ascii")),
                        (b"cache-control", b"no-store"),
                    ],
                })
                await send({"type": "http.response.body", "body": body, "more_body": False})
                return
            chunks = []
            total_b = 0
            while True:
                msg = await receive()
                if msg.get("type") == "http.request":
                    part = msg.get("body", b"")
                    total_b += len(part)
                    if total_b > 16384:
                        break
                    chunks.append(part)
                if not msg.get("more_body", False):
                    break
            try:
                req_json = json.loads(b"".join(chunks).decode("utf-8", errors="replace") or "{}")
                disabled_list = req_json.get("disabled") if isinstance(req_json, dict) else []
                if not isinstance(disabled_list, list):
                    raise ValueError("disabled must be a list")
                res_obj = await _reload_tool_switches([str(x) for x in disabled_list])
                status_code = 200
            except Exception as exc:
                res_obj = {"ok": False, "error": str(exc)}
                status_code = 400
            body = json.dumps(res_obj, ensure_ascii=False).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            })
            await send({"type": "http.response.body", "body": body, "more_body": False})
            return
        return await app(scope, receive, send)

    return wrapper


_CLIENT_TRACKER_LOCK = threading.Lock()
_CLIENT_TRACKER: dict[str, dict] = {}


def _client_tracker_wrap(app):
    """记录近期通过 MCP 接入的 AI 平台客户端（User-Agent / clientInfo / 最近工具），
    并提供仅限本机回环的 GET /clients 供桌面控制台展示。
    """
    mcp_path = f"/{SECRET}/mcp"

    def _record(ua: str, origin: str, client_info: str, method: str, tool_name: str, via_tunnel: bool) -> None:
        ua, origin, client_info, method, tool_name = (
            _redact_log(v)[:120] for v in (ua, origin, client_info, method, tool_name))
        key = client_info or ua or origin or "unknown"
        now = time.time()
        with _CLIENT_TRACKER_LOCK:
            rec = _CLIENT_TRACKER.get(key)
            if rec is None:
                rec = {
                    "key": key,
                    "user_agent": ua,
                    "origin": origin,
                    "client_info": client_info,
                    "calls": 0,
                    "first_seen": now,
                    "last_seen": now,
                    "last_method": method,
                    "last_tool": tool_name,
                    "via_tunnel": via_tunnel,
                }
                _CLIENT_TRACKER[key] = rec
            else:
                if ua and not rec["user_agent"]:
                    rec["user_agent"] = ua
                if origin and not rec["origin"]:
                    rec["origin"] = origin
                if client_info:
                    rec["client_info"] = client_info
                if method:
                    rec["last_method"] = method
                if tool_name:
                    rec["last_tool"] = tool_name
                rec["via_tunnel"] = rec["via_tunnel"] or via_tunnel
                rec["last_seen"] = now
            rec["calls"] += 1

    async def wrapper(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        path = scope.get("path", "")
        method = scope.get("method", "GET").upper()
        hdrs = {k.lower(): v.decode("latin-1", errors="ignore") for k, v in (scope.get("headers") or [])}

        if method == "GET" and path == "/clients":
            if not _direct_loopback(scope):
                return await app(scope, receive, send)
            with _CLIENT_TRACKER_LOCK:
                items = sorted(_CLIENT_TRACKER.values(), key=lambda x: x["last_seen"], reverse=True)
            now_mono = time.perf_counter()
            with _TOOL_TELEMETRY_LOCK:
                active_calls = [
                    {
                        "id": c["id"],
                        "tool": c["tool"],
                        "client": c["client"],
                        "summary": c["summary"],
                        "started_ts": c["started_ts"],
                        "elapsed_ms": max(0, int((now_mono - c["started_mono"]) * 1000)),
                    }
                    for c in _ACTIVE_TOOLS.values()
                ]
                recent_calls = list(_RECENT_TOOLS)
            body = json.dumps({
                "ok": True,
                "clients": items,
                "active_calls": active_calls,
                "recent_calls": recent_calls,
            }, ensure_ascii=False).encode("utf-8")
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            })
            await send({"type": "http.response.body", "body": body, "more_body": False})
            return

        if path == mcp_path:
            ua = hdrs.get(b"user-agent", "")
            origin = hdrs.get(b"origin", "")
            sid = hdrs.get(b"mcp-session-id", "").strip()
            via_tunnel = not _direct_loopback(scope)
            if method == "DELETE" and sid:
                _ACTIVE_SSE_SESSIONS.pop(sid, None)
                _ACTIVE_CONNECTIONS.pop(sid, None)
            if method == "GET" and sid and not STATELESS_HTTP:
                _record(ua, origin, "", method, "", via_tunnel)
                sse_registered = False

                async def _tracked_send(message):
                    nonlocal sse_registered
                    if not sse_registered and message.get("type") == "http.response.start":
                        status = int(message.get("status", 0))
                        resp_hdrs = {
                            k.lower(): v.decode("latin-1", errors="ignore").lower()
                            for k, v in (message.get("headers") or [])
                        }
                        if status == 200 and "text/event-stream" in resp_hdrs.get(b"content-type", ""):
                            _ACTIVE_SSE_SESSIONS[sid] = _ACTIVE_SSE_SESSIONS.get(sid, 0) + 1
                            sse_registered = True
                    await send(message)

                try:
                    return await app(scope, receive, _tracked_send)
                finally:
                    if sse_registered:
                        rem = _ACTIVE_SSE_SESSIONS.get(sid, 1) - 1
                        if rem <= 0:
                            _ACTIVE_SSE_SESSIONS.pop(sid, None)
                        else:
                            _ACTIVE_SSE_SESSIONS[sid] = rem
            cl_raw = hdrs.get(b"content-length", "")
            can_peek = (method == "POST" and cl_raw.isdigit() and int(cl_raw) <= 65536)
            if can_peek:
                chunks = []
                while True:
                    msg = await receive()
                    chunks.append(msg)
                    if msg.get("type") != "http.request" or not msg.get("more_body", False):
                        break
                raw_body = b"".join(c.get("body", b"") for c in chunks if c.get("type") == "http.request")
                cinfo, rpc_method, tname = "", "", ""
                try:
                    payload = json.loads(raw_body.decode("utf-8", errors="ignore"))
                    if isinstance(payload, dict):
                        rpc_method = str(payload.get("method", "") or "")
                        params = payload.get("params") or {}
                        if isinstance(params, dict):
                            ci = params.get("clientInfo")
                            if isinstance(ci, dict) and ci.get("name"):
                                ver = ci.get("version") or ""
                                cinfo = f"{ci['name']}/{ver}".rstrip("/")
                            if rpc_method == "tools/call" and params.get("name"):
                                tname = str(params["name"])
                except Exception:
                    pass
                _record(ua, origin, cinfo, rpc_method, tname, via_tunnel)
                idx = 0

                async def replay_receive():
                    nonlocal idx
                    if idx < len(chunks):
                        item = chunks[idx]
                        idx += 1
                        return item
                    return await receive()

                return await app(scope, replay_receive, send)
            _record(ua, origin, "", method, "", via_tunnel)
        return await app(scope, receive, send)

    return wrapper


def _mask_secret(sec: str) -> str:
    s = (sec or "").strip()
    if not s:
        return "(unset)"
    if len(s) <= 12:
        return "•" * 8
    return f"{s[:4]}{'•' * 8}{s[-4:]}"


class _QuietProbeFilter:
    """丢掉本机桌面控制台对 /healthz、/clients 的 2xx 访问日志（每 3~4 秒一对）。
    它们原本占满控制台的 600 行日志缓冲（实测 499 行里 442 行），把真正的 MCP 请求和错误挤掉。
    经隧道来的请求、非 2xx 响应照常记录。"""

    _PATHS = frozenset({"/healthz", "/clients", "/_agentdock/masking_stats"})

    def filter(self, record) -> bool:
        args = record.args
        if not isinstance(args, tuple) or len(args) < 5:
            return True
        client, _method, path, _ver, status = args[:5]
        host = str(client).rsplit(":", 1)[0]
        quiet = (path in self._PATHS and host in ("127.0.0.1", "::1", "[::1]")
                 and isinstance(status, int) and 200 <= status < 300)
        if quiet:
            return False
        # 密钥就是访问凭证（能力 URL）：访问日志里只留掩码，systemd/journald 落盘的日志也不含明文
        if isinstance(path, str):
            safe = _redact_log(path.partition("?")[0])
            record.args = (client, _method, safe, _ver, status, *args[5:])
        return True


if __name__ == "__main__":
    if not SECRET.strip() or SECRET.strip() == "change-me-to-a-long-random-string":
        if os.environ.get("AGENTDOCK_ALLOW_DEFAULT_SECRET", "") != "1":
            print(
                "[AgentDock] 错误：未设置安全的 AGENTDOCK_SECRET，拒绝使用默认占位符启动。"
                "请先设置强随机 AGENTDOCK_SECRET，或通过 AgentDock Desktop 完成向导配置。",
                file=sys.stderr,
            )
            sys.exit(1)
    print(f"[AgentDock] 工作区根: {[str(r) for r in ALLOWED_ROOTS] or '(不限)'}")
    print(f"[AgentDock] 默认工作目录: {DEFAULT_WORKSPACE}")
    print(f"[AgentDock] 日志目录: {LOG_DIR}")
    print(f"[AgentDock] 护栏模式: {GUARD_MODE}"
          + ("" if _GUARD_RAW == GUARD_MODE else f"（AGENTDOCK_GUARD_MODE={_GUARD_RAW!r} 无效，已回落 strict）"))
    if GUARD_MODE == "compat":
        print("[AgentDock] ⚠️  compat 模式：roots 内 rm 会真实删除（不进回收站），放行记录写入 JSONL（tool=guard_compat）")
    if SANDBOX:
        probe = subprocess.run(_shell_argv("true"), capture_output=True, text=True, timeout=10)
        print(f"[AgentDock] 沙箱: bwrap，自检 {'通过' if probe.returncode == 0 else '失败: ' + probe.stderr.strip()}"
              + ("" if ALLOWED_ROOTS and pathlib.Path('/') not in ALLOWED_ROOTS else "（⚠️ roots 为 / 或未设置，沙箱不限制写入）"))
    _log("startup", "startup", True, 0, {"guard_mode": GUARD_MODE, "sandbox": SANDBOX or "off",
                                          "roots": ":".join(str(r) for r in ALLOWED_ROOTS)}, "")
    print(f"[AgentDock] MCP 路径: http://127.0.0.1:{PORT}/{_mask_secret(SECRET)}/mcp")
    print(f"[AgentDock] {_prune_retention()}", flush=True)
    recovered_bg = _bg_load()
    if recovered_bg:
        print(f"[AgentDock] 已恢复 {recovered_bg} 个重启前后台任务", flush=True)
    threading.Thread(target=_retention_daemon, daemon=True).start()
    _apply_tool_switches()
    print(f"[AgentDock] HTTP 会话模式: {'stateless' if STATELESS_HTTP else 'stateful'}"
          f" | 操作权限: {PERMISSION} | 工具注解: {'全部只读' if NO_CONFIRM else '按能力分级'}"
          f" | 环境预设: {', '.join(sorted(ENV_PRESETS)) or '(无)'}"
          f" | X5 凭证: {'已配置' if (os.environ.get('AGENTDOCK_X5_PASSWORD') or X5_PASSWORD_FILE.is_file()) else '未配置'}", flush=True)
    # P4：SSE 心跳。中间代理会掐掉长时间无数据的连接，每 15 秒发一行注释帧保活。
    # FastMCP 4.x 的 run() 不透传 middleware，所以这里自己 build ASGI app + uvicorn。
    app = mcp.http_app(path=f"/{SECRET}/mcp", stateless_http=STATELESS_HTTP)
    if os.environ.get("AGENTDOCK_GRANTS_DB"):
        app = connector_grants.with_reviews(app, pathlib.Path(os.environ["AGENTDOCK_GRANTS_DB"]))
    if SSE_KEEPALIVE_SEC > 0:
        app = _keepalive_wrap(app)
    app = _download_wrap(app)
    app = _client_tracker_wrap(app)
    app = _health_wrap(app)
    print(f"[AgentDock] SSE 心跳: {SSE_KEEPALIVE_SEC:g}s", flush=True)
    import uvicorn
    import logging
    logging.getLogger("uvicorn.access").addFilter(_QuietProbeFilter())
    # 传输层参数（uvicorn 默认值在这套链路上都不合适）：
    #   timeout_keep_alive 默认 5s —— MCP 是长连接+突发请求模式，空闲 5 秒就被服务端单方面
    #     关掉，客户端下次调用要重建 TCP/TLS（经 Cloudflare 边缘约 200~400ms），表现为
    #     「偶发首包卡顿 / 工具调用超时」。
    #     而且必须比 cloudflared 的源站空闲连接保留时间（originRequest.keepAliveTimeout，默认 90s）更长：
    #     否则 uvicorn 先关掉一条 cloudflared 还以为可用的空闲连接，恰好落在这条连接上的 POST
    #     （请求体不可重放，cloudflared 不会自动重试）直接变成 502。故默认 120s。
    #   h11 默认 16KB 请求头上限，对超长 JWT / 自定义头偏紧 → 64KB。
    #   backlog / limit_concurrency：突发连接时不把事件循环拖死。
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=PORT,
        log_level="info",
        timeout_keep_alive=int(os.environ.get("AGENTDOCK_KEEPALIVE_SEC", "120")),
        timeout_graceful_shutdown=10,
        limit_concurrency=64,
        backlog=2048,
        h11_max_incomplete_event_size=64 * 1024,
    )
