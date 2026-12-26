#!/usr/bin/env python3
"""执行时接管 rm / rmdir / unlink：把目标移入回收站，而不是真删。

由 scripts/trash_shim.bash 里的同名 bash 函数调用（run_command / run_background 通过 BASH_ENV 载入），
所以 rm 写在命令的哪个位置、目标是不是变量（rm -rf "$BUILD_DIR"），拿到的都是 bash 展开后的真实路径。
沿用 trash_core 的检查：根目录、家目录、默认工作区及其上级、系统目录、'.'/'..' 一律拒绝。

环境变量（由服务端注入）：
  AGENTDOCK_SHIM_ROOTS      写白名单（: 分隔，空 = 不限）
  AGENTDOCK_SHIM_WORKSPACE  默认工作区（受保护）
  AGENTDOCK_TRASH_LOG       每次调用追加一行 JSON，服务端执行完汇总到返回结果里
  AGENTDOCK_SHIM_DRYRUN=1   只判定不移动（回归测试用）
退出码与 rm 一致：全部成功 0，任一目标失败或被拒 1。
"""
import datetime as dt
import json
import os
import pathlib
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import trash_core as C  # noqa: E402


def _record(rec: dict) -> None:
    log = os.environ.get("AGENTDOCK_TRASH_LOG")
    if not log:
        return
    try:
        # Only the command summary consumes these records. Keep refusal details out of them.
        with open(log, "a", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[1] not in ("rm", "rmdir", "unlink"):
        print("trash_shim: 用法 trash_shim.py rm|rmdir|unlink [参数...]", file=sys.stderr)
        return 2
    head, args = argv[1], argv[2:]
    if args in (["--help"], ["--version"]):
        # 只查帮助 / 版本、没有操作数：交给真程序（configure 一类脚本偶尔会探测）
        real = next((p for p in (f"/usr/bin/{head}", f"/bin/{head}") if os.path.exists(p)), None)
        if real:
            os.execv(real, [head, *args])
    cwd = pathlib.Path.cwd()
    roots = [pathlib.Path(r).resolve() for r in os.environ.get("AGENTDOCK_SHIM_ROOTS", "").split(":") if r.strip()]
    ws = pathlib.Path(os.environ.get("AGENTDOCK_SHIM_WORKSPACE")
                      or pathlib.Path.home() / "ai_workspace/gpt_workspace").resolve()
    dry = os.environ.get("AGENTDOCK_SHIM_DRYRUN") == "1"
    rec = {"ts": dt.datetime.now().isoformat(timespec="seconds"), "head": head,
           "moved": [], "skipped": [], "errors": [], "denied": [], "dry": dry}

    spec, err = C.parse_rm_ex(head, args)
    if err:
        print(f"{head}: {err}，未删除任何文件（AgentDock 回收站接管）", file=sys.stderr)
        rec["errors"].append(err)
        _record(rec)
        return 1
    if not spec["targets"]:
        if head == "rm" and spec["force"]:
            return 0
        print(f"{head}: 缺少操作数", file=sys.stderr)
        return 1

    plan: list[str] = []
    lifted: set[str] = set()   # rmdir -p 顺带尝试的上级目录
    for t in spec["targets"]:
        one = dict(spec, targets=[t])
        try:
            todo, sk, er = C.resolve_targets(head, one, cwd, roots, ws, literal=True)
        except PermissionError as e:
            rec["denied"].append("受保护目标，整批未执行")
            print(f"{head}: 已拒绝删除 '{t}'：{e}", file=sys.stderr)
            continue
        rec["skipped"] += sk
        for e in er:
            rec["errors"].append(e)
            print(f"{head}: 无法删除：{e}", file=sys.stderr)
        plan += [p for p in todo if p not in plan]
        # rmdir -p a/b/c：c 之后依次尝试 a/b、a（只沿参数里写出来的路径往上走）
        if head == "rmdir" and spec["parents"] and todo:
            parent = os.path.dirname(t.rstrip("/"))
            while parent and parent not in ("/", ".", ".."):
                ap = os.path.normpath(parent if os.path.isabs(parent) else str(cwd / parent))
                if C.rm_target_check(ap, cwd, roots, ws, True) or C.system_problem(ap):
                    break
                if ap not in plan:
                    plan.append(ap)
                    lifted.add(ap)
                parent = os.path.dirname(parent)

    if rec["denied"]:
        _record(rec)
        return 1

    if not dry:
        from send2trash import send2trash
    for p in plan:
        if p in lifted:
            # 上级目录只有在子目录移走后变空才处理；不空就停（与 rmdir -p 一致）
            left = [x for x in os.listdir(p) if os.path.join(p, x) not in rec["moved"]] if os.path.isdir(p) else [p]
            if left:
                continue
        try:
            if not dry:
                send2trash(p)
            rec["moved"].append(p)
            # 没有汇总通道（env -i 等清掉了 AGENTDOCK_TRASH_LOG）时自己报告，删除不能悄无声息
            if spec["verbose"] or not os.environ.get("AGENTDOCK_TRASH_LOG"):
                print(f"已移入回收站 '{p}'", file=sys.stdout if spec["verbose"] else sys.stderr)
        except Exception as e:  # noqa: BLE001 — 任何失败都只报告，不退回真删
            rec["errors"].append(f"{p}: {type(e).__name__}: {e}")
            print(f"{head}: 移入回收站失败 '{p}'：{type(e).__name__}: {e}", file=sys.stderr)
    _record(rec)
    return 1 if (rec["errors"] or rec["denied"]) else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except Exception as e:  # noqa: BLE001 — fail closed：出错就不删
        print(f"rm: AgentDock 回收站接管出错，未删除：{type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)
