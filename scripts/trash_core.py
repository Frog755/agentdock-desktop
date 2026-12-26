"""回收站删除的公共判定：server.py（执行前静态预检）与 trash_shim.py（执行时接管 rm/rmdir/unlink）共用。

只依赖标准库：shim 每执行一次 rm 就启动一次，不能 import server（fastmcp 很重）。
"""
import os
import pathlib

# 系统目录：下面的文件一律不删（/var/tmp、/dev/shm 等临时区除外）
SYS_PROTECTED = ("/etc", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
                 "/sys", "/proc", "/dev", "/var", "/root", "/snap")
SYS_OK_UNDER = ("/dev/fd", "/dev/shm", "/proc/self/fd", "/var/tmp")

# ── 受保护目录（B0 起统一在这里维护一份，server.py 与 trash_shim.py 都从这里读）───────────────
# 语义：这些路径**本身**不能被批量修改权限 / 被当作 find|xargs 的起点批量改写；
# 它们的子目录（例如 /opt/firefox）不在此列，可以正常 chmod -R。
_PROTECTED_STATIC = ("/", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
                     "/usr", "/etc", "/var", "/boot", "/srv", "/snap", "/opt", "/home")


def _protected_roots() -> tuple[str, ...]:
    """静态系统目录 + 当前用户家目录本身（家目录由运行期 home 决定，不能写死）。"""
    return (*_PROTECTED_STATIC, str(pathlib.Path.home().resolve()))


PROTECTED_ROOTS = _protected_roots()

# 用户敏感目录（相对家目录）；这些目录本身及其内容既不能删，也不能放宽权限
SENSITIVE_DIRS = (".ssh", ".gnupg", ".config/agentdock")


def is_protected_root(p: str) -> bool:
    """p 是否恰好是某个受保护目录本身（调用方需先 realpath 归一）。"""
    return protected_root_of(p) is not None


def protected_root_of(p: str) -> str | None:
    """返回 p 命中的受保护目录；不是受保护目录本身则返回 None（子目录不算）。"""
    if p in ("/", ""):
        return "/"
    q = p.rstrip("/")
    for r in PROTECTED_ROOTS:
        if r != "/" and q == r.rstrip("/"):
            return r
    return None


def sensitive_paths(home: pathlib.Path | None = None) -> list[str]:
    h = home or pathlib.Path.home()
    return [str((h / d).resolve()) for d in SENSITIVE_DIRS]


def sensitive_root_of(p: str, home: pathlib.Path | None = None) -> str | None:
    """p 落在哪个敏感目录里（含该目录本身）；不在则返回 None。"""
    q = p.rstrip("/") or "/"
    for s in sensitive_paths(home):
        if q == s or q.startswith(s + "/"):
            return s
    return None


def sensitive_delete_problem(norm: str, home: pathlib.Path | None = None) -> str | None:
    """删除类操作（rm / rmdir / unlink / mv 源）落到 SENSITIVE 目录时拒绝。"""
    target = pathlib.Path(norm)
    base = home or pathlib.Path.home()
    for name in SENSITIVE_DIRS:
        entry = base / name
        # Protect the directory entry as well as the resolved credential store.
        for protected in (entry, entry.parent.resolve() / entry.name, entry.resolve()):
            if target.is_relative_to(protected) or protected.is_relative_to(target):
                return f"敏感目录（SSH / GPG / AgentDock 凭证）不允许删除: {norm}"
    return None


def _perm_grants_group_or_other(mode: str) -> bool:
    """chmod 的权限表达式是否会给出 g/o 权限（放宽）。数字与符号两种写法都认。"""
    m = mode.strip()
    if not m:
        return False
    if m.isdigit():
        try:
            return bool(int(m, 8) & 0o077)
        except ValueError:
            return True
    # 符号写法：按逗号分段，每段 [ugoa]*[+-=][rwxXst]
    for part in m.split(","):
        who = ""
        i = 0
        while i < len(part) and part[i] in "ugoa":
            who += part[i]
            i += 1
        if i >= len(part):
            return True
        op = part[i]
        if op not in "+-=":
            return True
        perm = part[i + 1:]
        if op == "-" or not perm:
            continue                      # 只收紧（含 a= 这种清空写法），放行
        # '+' 或 '=' 且确实给了权限：没有 who 时等价 a（含 g/o）
        if not who or "g" in who or "o" in who or "a" in who:
            return True
    return False

# 各命令认识的选项；不认识的（含交互式 -i）一律不执行
_SHORT = {"rm": set("rRfvdI"), "rmdir": set("vp"), "unlink": set()}
_LONG = {
    "rm": {"--recursive", "--force", "--verbose", "--dir", "--preserve-root", "--preserve-root=all",
           "--one-file-system", "--interactive=never", "--interactive=no", "--interactive=none"},
    "rmdir": {"--verbose", "--parents", "--ignore-fail-on-non-empty"},
    "unlink": set(),
}


def under(p: str, prefixes) -> bool:
    return any(p == d or p.startswith(d + "/") for d in prefixes)


def system_problem(norm: str) -> str | None:
    if is_protected_root(norm) or (under(norm, SYS_PROTECTED) and not under(norm, SYS_OK_UNDER)):
        return f"系统目录下的文件不做删除: {norm}"
    return None


def protected_paths(roots, workspace: pathlib.Path) -> list[pathlib.Path]:
    return [pathlib.Path("/"), pathlib.Path.home().resolve(), pathlib.Path(workspace), *roots]


def rm_target_check(arg: str, cwd: pathlib.Path, roots, workspace: pathlib.Path,
                    literal: bool = False) -> str | None:
    """校验单个删除目标；通过返回 None，否则返回拒绝原因。
    literal=True：参数已由 bash 展开完毕（执行时 shim 拿到的就是真实路径），不再解释 ~ / 花括号 / 通配。"""
    if not literal:
        if "{" in arg or "}" in arg:
            return f"不支持花括号展开: {arg}"
        if arg.startswith("~"):
            if not (arg == "~" or arg.startswith("~/")):
                return f"不支持 ~user 写法: {arg}"
            arg = os.path.expanduser(arg)
    p = pathlib.Path(arg)
    if not p.is_absolute():
        p = cwd / p
    parts = p.parts
    glob_at = None if literal else next((i for i, part in enumerate(parts) if any(c in part for c in "*?[")), None)
    if glob_at is not None:
        # 通配：以第一个带通配的路径段之前的目录为基准，基准目录本身视为「将被清空的目录」
        base = pathlib.Path(*parts[:glob_at]).resolve()
        check, label = base, f"{arg}（通配基准目录 {base}）"
    else:
        # 不跟随最后一段软链：rm 删的是链接本身而不是指向的目标
        name = p.name
        check = p.resolve() if name in ("", ".", "..") else p.parent.resolve() / name
        label = str(check)
    if roots and not any(check == r or check.is_relative_to(r) for r in roots):
        return f"目标不在 AGENTDOCK_ROOTS 内: {label}"
    for prot in protected_paths(roots, workspace):
        if prot == check or prot.is_relative_to(check):
            what = "通配会清空受保护目录" if glob_at is not None else "目标是受保护目录或其上级"
            return f"{what}（根/家目录/默认工作区/roots）: {label}"
    return sensitive_delete_problem(str(check))


def parse_rm_ex(head: str, args: list[str]) -> tuple[dict | None, str | None]:
    """解析 rm/rmdir/unlink 的选项与目标 → (spec, 错误)。"""
    spec = {"force": False, "rec": False, "dir": False, "verbose": False, "parents": False,
            "ignore_nonempty": False, "targets": []}
    done = False
    for a in args:
        if not done and a == "--":
            done = True
            continue
        if not done and a.startswith("--"):
            if a == "--no-preserve-root":
                return None, "禁止 --no-preserve-root"
            if a not in _LONG[head]:
                return None, f"不支持的选项 {a}"
            spec["force"] |= a == "--force"
            spec["rec"] |= a == "--recursive"
            spec["dir"] |= a == "--dir"
            spec["verbose"] |= a == "--verbose"
            spec["parents"] |= a == "--parents"
            spec["ignore_nonempty"] |= a == "--ignore-fail-on-non-empty"
            continue
        if not done and a.startswith("-") and len(a) > 1:
            letters = set(a[1:])
            if not letters <= _SHORT[head]:
                bad = "".join(sorted(letters - _SHORT[head]))
                return None, f"不支持的选项 -{bad}" + ("（交互式确认在这里没有终端）" if "i" in bad else "")
            spec["force"] |= "f" in letters
            spec["rec"] |= bool(letters & set("rR"))
            spec["dir"] |= "d" in letters
            spec["verbose"] |= "v" in letters
            spec["parents"] |= "p" in letters
            continue
        spec["targets"].append(a)
    if head == "unlink" and len(spec["targets"]) > 1:
        return None, "unlink 只接受一个操作数"
    return spec, None


def parse_rm(head: str, args: list[str]):
    """旧接口：有不认识的选项或没有目标时返回 None。"""
    spec, err = parse_rm_ex(head, args)
    if err or not spec["targets"]:
        return None
    return spec


def resolve_targets(head: str, spec: dict, cwd: pathlib.Path, roots, workspace: pathlib.Path,
                    literal: bool = False) -> tuple[list[str], list[str], list[str]]:
    """返回 (要移入回收站的路径, -f 跳过的不存在目标, 语义错误)。目标不安全时抛 PermissionError。"""
    import glob as _glob
    todo, skipped, errs = [], [], []
    for raw in spec["targets"]:
        if raw == "":
            # rm -rf ""（常见于变量为空）：真 rm 报「No such file」；不能让 Path("") 解析成当前目录
            (skipped if (spec["force"] and head == "rm") else errs).append(
                "''" if spec["force"] and head == "rm" else "不存在: ''（空路径）")
            continue
        if pathlib.PurePath(raw).name in (".", "..") or raw in (".", "..") or raw.rstrip("/").endswith(("/.", "/..")):
            raise PermissionError(f"拒绝删除 '.' 或 '..'（{raw}）")
        why = rm_target_check(raw, cwd, roots, workspace, literal)
        if why:
            raise PermissionError(why)
        p = raw if literal else os.path.expanduser(raw)
        p = p if os.path.isabs(p) else str(cwd / p)
        if literal or not any(ch in raw for ch in "*?["):
            matches = [p]
        else:
            matches = sorted(_glob.glob(p)) or [p]   # bash：通配无匹配时把字面量交给 rm
        for m in matches:
            why = rm_target_check(m, cwd, roots, workspace, True)
            if why:
                raise PermissionError(why)
            # Move the exact directory entry checked above, including through symlinked parents.
            entry = pathlib.Path(m)
            norm = str(entry.parent.resolve() / entry.name)
            why = system_problem(norm)
            if why:
                raise PermissionError(why)
            if not os.path.lexists(norm):
                (skipped if (spec["force"] and head == "rm") else errs).append(
                    norm if spec["force"] and head == "rm" else f"不存在: {norm}")
                continue
            is_dir = os.path.isdir(norm) and not os.path.islink(norm)
            if head == "rm" and is_dir and not spec["rec"]:
                if not (spec["dir"] and not any(os.scandir(norm))):
                    errs.append(f"是目录（需要 -r）: {norm}")
                    continue
            if head == "rmdir" and (not is_dir or any(os.scandir(norm))):
                if not (spec.get("ignore_nonempty") and is_dir):
                    errs.append(f"不是空目录: {norm}")
                continue
            if head == "unlink" and is_dir:
                errs.append(f"是目录: {norm}")
                continue
            if norm not in todo:
                todo.append(norm)
    return todo, skipped, errs
