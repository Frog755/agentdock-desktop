#!/usr/bin/env python3
"""read_file 预算与分页验收测试（纯函数，无需起服务）。

检查 4 件事（每种样本 x 每档预算）：
  1. 返回体转义后长度 <= budget
  2. 不出现「中间省略」（分页工具自己控预算，不该走到 _clip_escaped 兜底）
  3. 正文行号连续
  4. 首行导航里的「下一个 offset」== 最后一个完整行号 + 1

用法: .venv/bin/python scripts/read_budget_test.py
"""
import os
import pathlib
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("AGENTDOCK_ROOTS", "/")

import server  # noqa: E402


def make_samples(d: pathlib.Path) -> dict[str, pathlib.Path]:
    zh = []
    for i in range(1, 1225):
        if i % 51 == 1:
            zh.append(f"## 第{(i // 51) + 1}节")
        zh.append(f"第 {i} 行：这是一段用于测试 read_file 预算计数的中文内容，包含标点，长度大致固定。")
    en = [f"line {i}: the quick brown fox jumps over the lazy dog and keeps running far away."
          for i in range(1, 2001)]
    em = [f"line {i}: emoji test 🎉🚀🔥✨ and some more text to pad it out a bit"
          for i in range(1, 1501)]
    out = {}
    for name, lines in (("zh", zh), ("en", en), ("emoji", em)):
        p = d / f"{name}.txt"
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        out[name] = p
    # 边界样本（v2.8.2）：末行没有换行 / 空文件 / 只有换行
    (d / "no_nl.txt").write_text("a\nb\nc\nd", encoding="utf-8")
    (d / "empty.txt").write_text("", encoding="utf-8")
    (d / "only_nl.txt").write_text("\n\n\n", encoding="utf-8")
    out["no_nl"] = d / "no_nl.txt"
    out["empty"] = d / "empty.txt"
    out["only_nl"] = d / "only_nl.txt"
    return out


def body_numbers(text: str) -> list[int]:
    """只取正文块（大纲区之前）的连续行号。"""
    nums: list[int] = []
    started = False
    for ln in text.splitlines():
        if ln.startswith(("===== 结构大纲", "===== 未识别")):
            break
        m = re.match(r"^\s*(\d+)\s{2}", ln)
        if m:
            nums.append(int(m.group(1)))
            started = True
        elif started and ln.strip() and not ln.startswith("["):
            break
    return nums


def main() -> int:
    fails: list[str] = []
    with tempfile.TemporaryDirectory(prefix="adread-") as td:
        samples = make_samples(pathlib.Path(td))
        for label in ("zh", "en", "emoji"):
            path = samples[label]
            for mc in (4000, 8000, 12000, 16000, 0):
                budget = mc or server.MAX_CHARS_DEFAULT
                text = server.read_file(path=str(path), max_chars=mc, session="probe_readtest")
                esc = server._escaped_len(text)
                nav = text.splitlines()[0] if text else ""
                nums = body_numbers(text)
                mid = "中间省略" in text or "按转义后长度省略" in text
                contig = all(b == a + 1 for a, b in zip(nums, nums[1:])) if len(nums) > 1 else True
                m = re.search(r"下一个 offset=(\d+)", nav)
                nxt = int(m.group(1)) if m else None
                ok_next = True if not (nums and nxt) else (nxt == nums[-1] + 1)
                ok = esc <= budget and not mid and contig and ok_next
                print(f"  [{'OK' if ok else 'FAIL'}] {label:<8} max={str(mc or 'default'):<8} "
                      f"esc={esc:<6} budget={budget:<6} 行={nums[0] if nums else 0}-{nums[-1] if nums else 0}"
                      f" next={nxt} 中间省略={'有' if mid else '无'} 连续={'是' if contig else '否'}")
                if not ok:
                    fails.append(f"{label} max={mc}: esc={esc}/{budget} mid={mid} contig={contig} next={nxt}")
        # ── v2.8.2：导航行的「共 N 行」必须是真实总行数（不能是停下的位置） ──
        print("\n== C. 总行数准确性（提前停下时也要数全）")
        zh_path = samples["zh"]
        zh_total = sum(1 for _ in zh_path.open("rb"))          # 换行数
        if not zh_path.read_bytes().endswith(b"\n"):
            zh_total += 1
        for off, want_total, want_eof in ((78, zh_total, False), (1200, zh_total, True)):
            text = server.read_file(path=str(zh_path), offset=off, session="probe_total")
            nav = text.splitlines()[0]
            ok = f"共 {want_total} 行" in nav and (("已到文件末尾" in nav) == want_eof)
            print(f"  [{'OK' if ok else 'FAIL'}] zh offset={off:<5} → {nav[:78]}")
            if not ok:
                fails.append(f"zh offset={off} 导航行不符：{nav}（期望 共 {want_total} 行"
                             f"{' · 已到文件末尾' if want_eof else ''}）")

        for name, want, desc in (("no_nl", 4, "末行无换行"), ("empty", 0, "空文件"), ("only_nl", 3, "三个空行")):
            text = server.read_file(path=str(samples[name]), session="probe_total")
            nav = text.splitlines()[0]
            ok = f"共 {want} 行" in nav
            print(f"  [{'OK' if ok else 'FAIL'}] {desc:<10} → {nav[:78]}")
            if not ok:
                fails.append(f"{desc} 行数不符：{nav}（期望 共 {want} 行）")

        # 缓存生效：第二次数行应比第一次快一个量级
        import time as _t
        server._LINE_COUNT_CACHE.clear()
        t0 = _t.perf_counter(); server._count_lines(zh_path); t1 = _t.perf_counter()
        server._count_lines(zh_path); t2 = _t.perf_counter()
        cached = (t2 - t1) < max((t1 - t0) / 3, 1e-5)
        print(f"  [{'OK' if cached else 'FAIL'}] 行数缓存生效：首次 {(t1-t0)*1000:.2f}ms / "
              f"二次 {(t2-t1)*1000:.3f}ms")
        if not cached:
            fails.append("行数缓存未生效")

        # 数不完时不给确定值
        server._LINE_COUNT_CACHE.clear()
        saved = server.LINE_COUNT_TIME_LIMIT
        server.LINE_COUNT_TIME_LIMIT = -1.0
        try:
            text = server.read_file(path=str(zh_path), offset=78, limit=20, session="probe_total")
            ok = "≥" in text.splitlines()[0] and "未数完" in text.splitlines()[0]
            print(f"  [{'OK' if ok else 'FAIL'}] 数不完 → {text.splitlines()[0][:78]}")
            if not ok:
                fails.append("数不完时未显示 ≥N 行（未数完）")
        finally:
            server.LINE_COUNT_TIME_LIMIT = saved
            server._LINE_COUNT_CACHE.clear()

    print(f"\nread_budget: {'全部通过' if not fails else f'失败 {len(fails)} 项'}")
    for f in fails:
        print("  ✗ " + f)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
