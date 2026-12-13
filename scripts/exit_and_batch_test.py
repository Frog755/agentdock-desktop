#!/usr/bin/env python3
"""退出码提取 + 批量执行验收（纯函数，无需起服务）。

覆盖 v2.8.1 修的两个 bug：
  1. _EXIT_RE 只认 `[exit code: N]`，认不出 `[exit N · …]` → 批量汇总 exit 恒为 -1、日志 exit 字段为空
  2. 批量模式前面每条都有自己的 exit 行，汇总必须取最后一条

用法: .venv/bin/python scripts/exit_and_batch_test.py
"""
import os
import pathlib
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AGENTDOCK_ROOTS", "/")
os.environ.setdefault("AGENTDOCK_WORKSPACE", str(pathlib.Path(__file__).resolve().parent.parent))

import server  # noqa: E402

CASES_TAIL = [
    ("[exit 0 · 1.2s · 完整输出 /tmp/x.log]", 0),
    ("[exit 3 · 0.0s · 完整输出 /tmp/x.log]", 3),
    ("[exit code: 7]", 7),
    ("[X5 exit code: -1]", -1),
    ("[exit 130 · 12.0s · 截断 3/120 行 · 完整输出 /tmp/y.log]", 130),
    ("没有退出码的一段文本", None),
]

# 单条命令走 _run_one_command，输出的是单命令格式（没有「===== [n]」行）；
# 只有 >=2 条才走批量汇总格式。这里两种情况都测。
CASES_BATCH = [
    (["true"], [0], 0),
    (["false"], [1], 1),
    (["exit 3"], [3], 3),
    (["true", "false", "exit 3"], [0, 1, 3], 3),
    (["false", "true"], [1, 0], 0),
]


def main() -> int:
    fails: list[str] = []

    print("== A. 尾部退出码格式")
    for text, want in CASES_TAIL:
        got = server._tail_exit(text)
        ok = got == want
        print(f"  [{'OK' if ok else 'FAIL'}] {text[:52]:<54} → {got}")
        if not ok:
            fails.append(f"_tail_exit({text!r}) 得到 {got!r}，期望 {want!r}")

    print("\n== B. 批量执行真实跑（会话名刻意不带 probe_/smoke_ 前缀：那些前缀会进 DRYRUN 演练模式，不会真跑）")
    for cmds, want_codes, want_last in CASES_BATCH:
        out = server.run_command(commands=repr(cmds).replace("'", '"'), session="exittest")
        codes = [int(m) for m in __import__("re").findall(r"===== \[\d+\] exit (-?\d+)", out)]
        if len(cmds) == 1:
            codes = [] if not out else [server._tail_exit(out)]
            codes = [c for c in codes if c is not None]
        last = server._tail_exit(out)
        ok = codes == want_codes and last == want_last
        print(f"  [{'OK' if ok else 'FAIL'}] {str(cmds):<30} 各条={codes} 汇总={last}"
              f"（期望 {want_codes} / {want_last}）")
        if not ok:
            fails.append(f"批量 {cmds} 得到 {codes}/{last}，期望 {want_codes}/{want_last}")

    print(f"\nexit_and_batch: {'全部通过' if not fails else f'失败 {len(fails)} 项'}")
    for f in fails:
        print("  ✗ " + f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
