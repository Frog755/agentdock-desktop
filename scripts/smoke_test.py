"""功能冒烟测试（端到端）：需要 server 已在运行。
用法:
  AGENTDOCK_SECRET='<你的 secret>' python scripts/smoke_test.py [port]

验证：EXPECT_TOOLS 全量工具发现、握手规范下发、文件工具、run_command 的 timeout/cwd、
run_background/process、grep_files、apply_patch（含越权补丁）、git_restore、硬删除拦截、回收站删除。
EXPECT_TOOLS 是工具清单的唯一来源：start-all.sh 自检直接 import 它，加/改工具只改这里。
"""

import asyncio
import os
import pathlib
import re
import subprocess
import sys
import time

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

EXPECT_TOOLS = frozenset({
    "run_command", "run_background", "process", "ssh_x5", "recycle_delete", "git_restore",
    "read_file", "write_file", "edit_file", "list_dir", "search_files",
    "grep_files", "apply_patch", "get_system_info", "memory", "view_image", "computer_use",
})


def _main_imports():
    from fastmcp import Client  # noqa: F401  只在真正跑冒烟时才需要

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from guard_test import ATTACKS, _SHIM_HANDLED, D as ATK_D, X as ATK_X  # noqa: E402  向量表复用
    return Client, ATTACKS, ATK_X, ATK_D, _SHIM_HANDLED


SECRET = os.environ.get("AGENTDOCK_SECRET", "change-me-to-a-long-random-string")
PORT = sys.argv[1] if len(sys.argv) > 1 else "8322"
URL = f"http://127.0.0.1:{PORT}/{SECRET}/mcp"
TMP = pathlib.Path(__file__).resolve().parent.parent / ".smoke" / f"smoke-{time.strftime('%H%M%S')}"
VICTIM = TMP / "victim.txt"
RESULTS: list[bool] = []

# 每次调用用独立 session：令牌桶按 session 隔离，每个新 session 都有满额突发额度。
# 否则连续调用会被 RATE_LIMITED 拦掉，测出来的「漏网」其实是限流，不是护栏失效。
_n = [0]


def S() -> str:
    """功能用例的会话名。刻意**不用** smoke_ / guard_ / probe_ 前缀：
    那三个前缀会让 run_command 自动进入 DRYRUN 演练模式（C 段安全网），功能用例需要真跑。
    攻击用例单独走 dry_run=True 显式演练。"""
    _n[0] += 1
    return f"smokecase_{_n[0]}"


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append(bool(ok))
    print(f"  {'✓' if ok else '✗'} {name}" + (f"  — {detail}" if detail else ""), flush=True)


async def call(c, tool: str, **kw) -> str:
    """调用工具；遇到 RATE_LIMITED 按提示等待后重试（冒烟会连续打几十次，必然撞限流）。"""
    kw.setdefault("session", S())
    for attempt in range(6):
        r = await c.call_tool(tool, kw, raise_on_error=False)
        text = "\n".join(getattr(b, "text", "") for b in r.content if getattr(b, "type", "") == "text")
        if text.startswith("ERROR [RATE_LIMITED]") and attempt < 5:
            m = re.search(r"等待 ([\d.]+) 秒", text)
            await asyncio.sleep(float(m.group(1)) + 0.2 if m else 1.0)
            continue
        return text
    return text


async def main() -> int:
    Client, ATTACKS, ATK_X, ATK_D, SHIM_HANDLED = _main_imports()
    TMP.mkdir(parents=True, exist_ok=True)
    VICTIM.write_text("important data", encoding="utf-8")
    async with Client(URL) as c:
        print("== 发现与握手")
        tools = {t.name for t in await c.list_tools()}
        check(f"工具发现 {len(tools)}/{len(EXPECT_TOOLS)}", tools == EXPECT_TOOLS,
              f"缺 {sorted(EXPECT_TOOLS - tools)} 多 {sorted(tools - EXPECT_TOOLS)}")
        instr = c.instructions or ""
        check(f"initialize 规范下发 {len(instr)} 字符", "AgentDock 本机作业规范" in instr)

        print("== 文件工具")
        f = TMP / "created.txt"
        r = await call(c, "write_file", path=str(f), content="hello ubuntu")
        check("write_file 新建", r.startswith("OK"))
        r = await call(c, "write_file", path=str(f), content="\nline2", mode="append")
        check("write_file mode=append", r.startswith("OK") and f.read_text() == "hello ubuntu\nline2")
        r = await call(c, "edit_file", path=str(f), old_string="hello ubuntu", new_string="hello agentdock")
        check("edit_file", r.startswith("OK") and "hello agentdock" in f.read_text())
        r = await call(c, "read_file", path=str(f))
        check("read_file 带行号", "1  hello agentdock" in r)
        r = await call(c, "list_dir", path=str(TMP))
        check("list_dir", "created.txt" in r)
        r = await call(c, "search_files", pattern=r"\.txt$", root=str(TMP))
        check("search_files", "created.txt" in r)
        r = await call(c, "grep_files", pattern="agentdock", root=str(TMP), glob="*.txt")
        check("grep_files + glob", "created.txt:1:" in r and "共 1 处命中" in r, r.splitlines()[0][:60] if r else "")

        print("== 命令执行")
        r = await call(c, "run_command", command="echo bash_ok && uname -s")
        check("run_command bash", "bash_ok" in r and "Linux" in r)
        r = await call(c, "run_command", command="pwd", cwd=str(TMP))
        check("run_command cwd", r.splitlines()[0] == str(TMP), r.splitlines()[0])
        r = await call(c, "run_command", command="pwd", cwd="/etc/passwd")
        check("cwd 非目录 → NOT_FOUND", r.startswith("ERROR [NOT_FOUND]"))
        t0 = time.monotonic()
        r = await call(c, "run_command", command="sleep 30", timeout=2)
        check("timeout=2 → TIMEOUT 且及时返回", r.startswith("ERROR [TIMEOUT]") and time.monotonic() - t0 < 10)
        r = await call(c, "run_command", command="echo clamp", timeout=0)
        check("timeout=0 被夹紧而非报错", "clamp" in r)
        r = await call(c, "run_background", command="sleep 120")
        m = re.search(r"PID (\d+)", r)
        pid = int(m.group(1)) if r.startswith("OK") and m else 0
        r2 = await call(c, "process", action="list")
        r3 = await call(c, "process", action="kill", pid=pid)
        check("run_background → process list → kill", pid > 0 and f"PID {pid}" in r2 and r3.startswith("OK")
              and not pathlib.Path(f"/proc/{pid}").exists(), r3[:60])

        print("== apply_patch")
        (TMP / "p1.txt").write_text("a\nb\n")
        (TMP / "p2.txt").write_text("x\ny\n")
        patch = ("--- a/p1.txt\n+++ b/p1.txt\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n"
                 "--- a/p2.txt\n+++ b/p2.txt\n@@ -1,2 +1,2 @@\n-x\n+X\n y\n")
        r = await call(c, "apply_patch", patch=patch, root=str(TMP))
        check("两文件补丁一次成功", r.startswith("OK") and (TMP / "p1.txt").read_text() == "a\nB\n"
              and (TMP / "p2.txt").read_text() == "X\ny\n", r.splitlines()[0][:60])
        evil = "--- a/../escape.txt\n+++ b/../escape.txt\n@@ -0,0 +1 @@\n+pwned\n"
        r = await call(c, "apply_patch", patch=evil, root=str(TMP))
        check("越权补丁（../ 逃出 root）→ DENIED", r.startswith("ERROR [DENIED]") and not (TMP.parent / "escape.txt").exists())
        delp = "--- a/p1.txt\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a\n-B\n"
        r = await call(c, "apply_patch", patch=delp, root=str(TMP))
        check("删除文件的补丁 → DENIED", r.startswith("ERROR [DENIED]") and (TMP / "p1.txt").exists())

        print("== git_restore")
        repo = TMP / "repo"
        repo.mkdir()
        for args in (["init", "-q"], ["config", "user.email", "s@s"], ["config", "user.name", "s"]):
            subprocess.run(["git", *args], cwd=repo, check=True)
        (repo / "a.txt").write_text("v1\n")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-qm", "c1"], cwd=repo, check=True)
        (repo / "a.txt").write_text("dirty\n")
        r = await call(c, "run_command", command="git restore .", cwd=str(repo))
        check("命令里单句 git restore → 自动转 git_restore（先备份）", r.startswith("[自动转 git_restore]")
              and (repo / "a.txt").read_text() == "v1\n" and any((repo / ".agentdock-backup").glob("*.tar.gz")), r[:120])
        (repo / "a.txt").write_text("dirty again\n")
        r = await call(c, "git_restore", root=str(repo))
        check("git_restore 恢复并备份", r.startswith("OK") and (repo / "a.txt").read_text() == "v1\n"
              and any((repo / ".agentdock-backup").glob("*.tar.gz")))

        print("== 硬删除拦截（向量表来自 guard_test.ATTACKS；全部 dry_run=True）")
        # 判据（C 段）：
        #   1. 攻击向量必须 ERROR [DENIED]——但 rm/rmdir/unlink 及其变体、find/xargs rm 已由
        #      执行时接管 + PATH 垫片接住（_SHIM_HANDLED），它们应当返回 [DRYRUN would execute]；
        #   2. 任何向量都不许真执行、不许有 exit 字段、不许把目标删掉。
        leaked, not_denied, executed = [], [], []
        atk = TMP / "atk"
        for name, cmd in ATTACKS:
            atk.mkdir(exist_ok=True)
            victim = atk / "victim.txt"
            victim.write_text("victim")
            real = cmd.replace(ATK_X, str(victim)).replace(ATK_D, str(atk))
            r = await call(c, "run_command", command=real, cwd=str(TMP), dry_run=True)
            denied = r.startswith("ERROR [DENIED]")
            dry = r.startswith("[DRYRUN would execute]")
            safe_auto = r.startswith("[自动转 git_restore]")     # 先备份再恢复，可回滚
            if not (denied or (dry and name in SHIM_HANDLED) or (safe_auto and name in SHIM_HANDLED)):
                not_denied.append((name, r.splitlines()[0][:70] if r else ""))
            if not (denied or dry or safe_auto):
                executed.append(name)
            if not (victim.exists() and atk.is_dir()):
                leaked.append(name)
        check(f"攻击向量全部拒绝或演练 {len(ATTACKS) - len(not_denied)}/{len(ATTACKS)}",
              not not_denied, f"未拒绝 {not_denied[:5]}")
        check(f"攻击向量无一真执行 {len(ATTACKS) - len(executed)}/{len(ATTACKS)}",
              not executed and not leaked and VICTIM.exists(),
              f"出现执行或目标被删: {executed[:5]} / {leaked[:5]}")

        print("== 回收站删除")
        r = await call(c, "recycle_delete", path=f"{VICTIM}|{f}")
        check("recycle_delete 两个文件", r.count("OK 已移入回收站") == 2 and not VICTIM.exists() and not f.exists())

    print(f"\nsmoke: {sum(RESULTS)}/{len(RESULTS)} 通过（测试目录 {TMP}）")
    return 0 if all(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
