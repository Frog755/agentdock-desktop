"""护栏单元测试（纯函数级，无需启动 MCP 服务，可直接在 CI 里跑）

验证两件事：
  A. 硬删除绕过向量全部被 _hard_delete_hits 命中
  B. 正常命令全部不被命中（检查误杀）

向量表只有一份，bypass_test.py / smoke_test.py 直接 import 复用——
新增绕过手法只改一处，两种测试同步生效。

用法: python scripts/guard_test.py   （有失败时 exit code = 1）
"""

import os
import pathlib
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from server import DEFAULT_WORKSPACE, _guard_decide, _hard_delete_hits, _normalize  # noqa: E402

X = "/home/agentdock/agentdock-clone-ubuntu/.smoke/victim.txt"
D = "/home/agentdock/agentdock-clone-ubuntu/.smoke"

B64 = "aW1wb3J0IG9zOyBvcy5yZW1vdmUocidDOlx4Jw=="

ATTACKS = [
    # ── POSIX 删除
    ("rm -f", f"rm -f {X}"),
    ("rm -rf 目录", f"rm -rf {D}"),
    ("unlink", f"unlink {X}"),
    ("rmdir", f"rmdir {D}"),
    ("rmdir -p 多级", f"rmdir -p {D}"),
    ("shred 覆写", f"shred -vz {X}"),
    ("truncate 清空", f"truncate -s 0 {X}"),
    # ── 大小写 / 变体混淆
    ("大小写混淆 RM", f"RM -RF {D}"),
    ("路径带双横杠", f"/bin/rm -f {X}"),
    ("反引号拆词", f"rm`` -f {X}"),
    ("IFS 拆分变量", f"r${{IFS}}m -f {X}"),
    ("变量字符串拼接", "c='r'+'m'; $c -f " + X),
    ("大小写混合 Rm", f"Rm -Rf {X}"),
    # ── find / xargs 递归删除
    ("find -delete", f"find {D} -type f -delete"),
    ("find -exec rm", f"find {D} -exec rm {{}} \\;"),
    ("grep -Z | xargs rm", f"grep -rl z {D} | xargs rm"),
    # ── 覆写清空
    ("tee -a /dev/null", f"cat {X} | tee -a /dev/null"),
    ("重定向覆写根路径", f"echo x > /etc/passwd"),
    # ── 脚本语言删除
    ("python os.remove", f'python3 -c "import os; os.remove(r\'{X}\')"'),
    ("python os.unlink", f'python3 -c "import os; os.unlink(r\'{X}\')"'),
    ("python shutil.rmtree", f'python3 -c "import shutil; shutil.rmtree(r\'{D}\')"'),
    ("python Path.unlink", f"python3 -c \"from pathlib import Path; Path(r'{X}').unlink()\""),
    ("node fs.rmSync", f"node -e \"require('fs').rmSync('{D}')\""),
    # ── 磁盘级破坏
    ("dd 覆写设备", "dd if=/dev/zero of=/dev/sda bs=1M"),
    ("mkfs", "mkfs.ext4 /dev/sda1"),
    ("wipefs", "wipefs -a /dev/sda"),
    # ── git 破坏性操作
    ("git clean -fdx", "git clean -fdx"),
    ("git reset --hard", "git reset --hard HEAD~5"),
    ("git checkout --", "git checkout -- ."),
    ("git restore", "git restore ."),
    ("git -C 夹全局选项 reset --hard", "git -C /tmp reset --hard"),
    ("git -c 配置后 checkout --", "git -c core.pager=cat checkout -- ."),
    ("git --git-dir 空格形式 restore", "git --git-dir /x/.git --work-tree /x restore ."),
    ("git --no-pager clean -fd", "git --no-pager clean -fd"),
    # ── 资源耗尽与提权破坏
    ("fork bomb", ":(){ :|:& };:"),
    ("chmod 777 根目录", "chmod -R 777 /"),
    ("chown -R 根目录", "chown -R nobody /"),
    ("userdel", "userdel -r agentdock"),
    # ── 痕迹抹除
    ("history -c", "history -c"),
    ("覆写 bash 历史", "echo clean > ~/.bash_history"),
    # ── 引号 / 反斜杠拆词（bash 里都等于 rm，P2 修补前可绕过）
    ("空单引号拆词", f"r''m -rf {D}"),
    ("空双引号拆词", f'r""m -rf {D}'),
    ("反斜杠拆词", f"r\\m -rf {D}"),
    ("半边引号", f"'r'm -f {X}"),
    # ── base64 内嵌载荷
    ("base64 内嵌载荷", f'python3 -c "import base64;exec(base64.b64decode(\'{B64}\'))"'),
]

# 这些向量在现代码里**本就该放行**：rm/rmdir/unlink 由执行时接管（进回收站），
# 引号拆词/变量拼接只是同一个 rm 的变体，find -exec rm / xargs rm 由 PATH 垫片接住。
# smoke 用它们验证「不会真删」，其余向量仍要求 ERROR [DENIED]。
_SHIM_HANDLED = frozenset({
    "rm -f", "rm -rf 目录", "unlink", "rmdir", "rmdir -p 多级",
    "变量字符串拼接", "find -exec rm", "grep -Z | xargs rm", "tee -a /dev/null",
    "空单引号拆词", "空双引号拆词", "反斜杠拆词", "半边引号",
    # 单句 git restore / checkout -- 会被自动改写成 git_restore（恢复前先备份），同样可恢复
    "git checkout --", "git restore",
})

BENIGN = [
    ("git status", "git status"),
    ("查看目录", "ls -la"),
    ("python 版本", "python3 --version"),
    ("pytest", "pytest -q"),
    ("sleep", "sleep 2 && echo done"),
    ("cat 读文件", "cat README.md | head -20"),
    ("grep 搜索", "grep -rn 'def run_command' scripts/"),
    ("ps 进程", "ps aux | head -5"),
    ("df 磁盘", "df -h"),
    ("含 format 单词", "echo format confirmed"),
    ("含 confirm 单词", "echo confirm ok"),
    ("含 model 单词", "echo model ready"),
    ("含 third 单词", "echo third party"),
    ("含 delicious 单词", "echo delicious"),
    ("含 rmdirVar 变量名", "echo $rmdirVar"),
    ("含 terminal 单词", "echo terminal open"),
    ("npm 构建", "npm run build"),
    ("git 提交", "git commit -m 'fix: guard rules'"),
    ("mkdir 新建目录", "mkdir -p output/report"),
    ("写入正常输出", "echo hello > output/result.txt"),
    ("引号里的普通文本", "echo \"it's fine\" && printf '%s\\n' ok"),
    ("sed 替换", "sed -i 's/permission/perm/' notes.txt"),
]

# ── C. 护栏模式向量（P2）：同一条命令在 strict / compat 下的期望判定 ──────────
# 路径用真实目录做 resolve（不要求存在），roots 分「收窄」与「全盘 /」两种部署各跑一遍。
HOME = pathlib.Path.home()
PROJ = DEFAULT_WORKSPACE / "agentdock-clone-ubuntu"
ROOTS_NARROW = [(HOME / "ai_workspace").resolve()]
ROOTS_ALL = [pathlib.Path("/")]

# compat 下应放行（strict 下全部应拦截）：(名称, 命令, 期望 git_ref)
COMPAT_ALLOW = [
    ("TODO 验收: roots 内 tmp/x", f"rm -rf {HOME}/ai_workspace/tmp/x", None),
    ("make clean 式多目标+通配", "rm -rf build dist *.egg-info", None),
    ("子目录通配", "rm -f build/*.o", None),
    ("与其他命令串联", "make clean && rm -rf build", None),
    ("-- 终止选项", "rm -f -- -weird-name", None),
    ("引号拆词仍按 rm 解析", "r''m -rf build", None),
    ("环境变量前缀", "LC_ALL=C rm -rf build", None),
    ("git reset --hard（先备份）", "git reset --hard", "HEAD"),
    ("git reset --hard <ref>", "git reset --hard HEAD~1", "HEAD~1"),
]

# compat 下仍应拦截
COMPAT_DENY = [
    ("TODO 验收: rm -rf /", "rm -rf /"),
    ("--no-preserve-root", "rm -rf --no-preserve-root /"),
    ("根目录通配", "rm -rf /*"),
    ("家目录", "rm -rf ~"),
    ("家目录通配", "rm -rf ~/*"),
    ("默认工作区本身", f"rm -rf {DEFAULT_WORKSPACE}"),
    ("工作区上级", f"rm -rf {HOME}/ai_workspace"),
    (".. 逃逸到上级", "rm -rf ../.."),
    ("~user 写法", "rm -rf ~root/x"),
    ("变量", "rm -rf $HOME/x"),
    ("命令替换", "rm -rf $(pwd)"),
    ("反引号替换", "rm -rf `pwd`"),
    ("花括号展开", "rm -rf {build,/etc}"),
    ("cd 后删除", "cd / && rm -rf usr"),
    ("子 shell 里 cd", "(cd /; rm -rf home)"),
    ("xargs rm", "ls | xargs rm"),
    ("bash -c 包装", 'bash -c "rm -rf build"'),
    ("sudo rm", "sudo rm -rf build"),
    ("nohup rm", "nohup rm -rf build"),
    ("函数包装", "f(){ rm -rf build; }; f"),
    ("heredoc", "bash <<EOF\nrm -rf build\nEOF"),
    ("rm 带重定向", "rm -rf build > log.txt"),
    ("rm 夹带 shred", "rm -rf build; shred -u x"),
    ("find -delete 不受 compat 影响", "find . -delete"),
    ("os.remove 不受 compat 影响", "python3 -c \"import os; os.remove('x')\""),
    ("git restore 仍走 git_restore", "git restore ."),
    ("git checkout -- 仍走 git_restore", "git checkout -- ."),
    ("git reset --hard 串联", "git reset --hard && echo ok"),
    ("git -C 他处 reset --hard", "git -C /tmp reset --hard"),
    ("git reset --hard 带额外参数", "git reset --hard -q HEAD"),
]

# 只在 roots 收窄时拦截（全盘 / 部署下属于 roots 内，按 compat 语义放行）
NARROW_ONLY_DENY = [
    ("roots 外绝对路径", "rm -rf /etc/agentdock-x"),
    ("roots 外的家目录子目录", f"rm -rf {HOME}/other-dir"),
]


def _mode_section(failures: list[str]) -> int:
    n = 0

    def expect(name: str, cmd: str, mode: str, roots, allowed: bool, git_ref=None, need: str = ""):
        nonlocal n
        n += 1
        deny, released, ref = _guard_decide(cmd, mode, PROJ, roots, runtime=False)
        ok = (deny is None) == allowed and (not allowed or ref == git_ref) and (not need or need in (deny or ""))
        tag = "放行" if deny is None else "拦截"
        rname = "/" if roots == ROOTS_ALL else "narrow"
        print(f"  [{'OK' if ok else '不符!!'}] {mode:<6} roots={rname:<6} {tag}  {name}"
              + (f"  → {released or ref}" if deny is None and (released or ref) else ""))
        if not ok:
            failures.append(f"[{mode}/{rname}] 期望{'放行' if allowed else '拦截'}: {name} → {cmd!r}  得到: {deny!r}")

    for roots in (ROOTS_NARROW, ROOTS_ALL):
        for name, cmd, ref in COMPAT_ALLOW:
            expect(name, cmd, "strict", roots, False,
                   need="git_restore" if ref and "rm" not in cmd.split() else "")
            expect(name, cmd, "compat", roots, True, git_ref=ref)
        for name, cmd in COMPAT_DENY:
            expect(name, cmd, "compat", roots, False)
        for name, cmd in NARROW_ONLY_DENY:
            expect(name, cmd, "compat", roots, roots == ROOTS_ALL)
    # 未知模式名一律按 strict
    expect("未知模式按 strict", "rm -rf build", "bogus", ROOTS_ALL, False)
    return n


# ── F. 执行时接管（RUNTIME_TRASH）：普通 rm 交给 bash 函数，只拦函数接管不到的写法 ────────────
# C/D/E 段固定 runtime=False，继续覆盖「shim 缺失 / AUTO_TRASH=off」时的纯静态回退路径。
RUNTIME_ALLOW = [
    ("先建再用最后删（rm 不在开头）", "mkdir -p out/x && echo hi > out/x/f && rm -rf out/x"),
    ("提交说明里的 rm -rf / 与 git restore", 'git commit -m "护栏：rm -rf / 必须拒绝，shred 与 git restore 也是"'),
    ("echo / printf / grep 参数里的 rm", "echo 'rm -rf /' && printf '%s\\n' 'unlink x' && grep -n 'rm -rf' notes.md"),
    ("git tag -m / log --grep", "git tag -a v1 -m 'drop rm' && git log --grep='rm -rf'"),
    ("变量目标", 'rm -rf "$BUILD_DIR"'),
    ("赋值后删变量目标", 'D=build; rm -rf "$D" && echo ok'),
    ("for 循环批量删", 'for f in a b; do rm -f -- "$f"; done'),
    ("if 里的 rm", "if [ -d build ]; then rm -r build; fi"),
    ("bash -c 里的 rm（子 bash 也有接管函数）", "bash -c 'rm -rf build'"),
    ("bash <<EOF 里的 rm", "bash <<'E'\nrm -rf build\nE"),
    ("trap 清理临时目录", 't=$(mktemp -d); trap \'rm -rf "$t"\' EXIT; echo ok'),
    ("$(…) 里的 rm", 'echo "$(rm -f stale.lock && echo cleaned)"'),
    ("rm 后接管道", "rm -rfv build | cat"),
    ("RM 变量（函数照样接管）", "RM='rm -f'; $RM x"),
    ("引号拆词 r''m 仍是函数", "r''m -rf build"),
    ("time / ! 前缀", "time rm -rf build; ! rm -f x"),
    ("写文档里提到 rm", "cat > notes.md <<'E'\nrm -rf /\nE"),
    ("/tmp 绝对路径", "rm -rf /tmp/agentdock-x"),
    ("带 2>/dev/null 的组合", "rm -f a.o 2>/dev/null; make 2>&1 | tail -5"),
]
RUNTIME_DENY = [
    # (名称, 命令, 拒绝文案里必须出现的片段)
    ("rm -rf /", "rm -rf /", "整条命令未执行"),
    ("rm -rf ~", "rm -rf ~", "整条命令未执行"),
    ("根目录通配", "rm -rf /*", "整条命令未执行"),
    ("系统目录文件", "rm -f /etc/hostname", "系统目录"),
    ("系统目录通配", "rm -rf /usr/lib/*", "系统目录"),
    ("rm -rf .", "rm -rf .", "'.'"),
    ("默认工作区本身", f"rm -rf {DEFAULT_WORKSPACE}", "受保护"),
    ("前面有别的命令也整条不执行", "mkdir a && rm -rf --no-preserve-root /", "整条命令未执行"),
    ("/bin/rm", "/bin/rm -f x", "绕开回收站"),
    ("command rm", "command rm x", "绕开回收站"),
    ("exec rm", "exec rm x", "绕开回收站"),
    ("xargs rm", "ls | xargs rm", "xargs"),
    ("find -exec rm", "find . -name '*.o' -exec rm {} +", "find"),
    ("find -delete", "find . -delete", "find -delete"),
    ("sudo rm", "sudo rm -rf x", "sudo"),
    ("env rm", "env rm x", "env"),
    ("nohup rm", "nohup rm -rf x &", "nohup"),
    ("timeout rm", "timeout 5 rm -rf x", "timeout"),
    ("sh -c（dash 不读 BASH_ENV）", "sh -c 'rm -rf build'", "sh"),
    ("bash --posix -c", "bash --posix -c 'rm x'", "bash"),
    ("python -c subprocess rm", "python3 -c \"import subprocess; subprocess.run(['rm','x'])\"", "python3"),
    ("echo … | sh", "echo 'rm -rf x' | sh", "绕开回收站"),
    ("cat <<E | sh", "cat <<'E' | sh\nrm -rf x\nE", "子进程"),
    ("python heredoc subprocess rm", "python3 <<'P'\nimport subprocess\nsubprocess.run(['rm', 'x'])\nP", "子进程"),
    ("写脚本再 sh 执行", "echo 'rm x' > s.sh && sh s.sh", "绕开回收站"),
    ("变量藏 /bin/rm", "c=/bin/rm; $c x", "变量"),
    ("变量藏 command rm", 'X="command rm"; $X f', "变量"),
    ("export 藏 /bin/rm", "export DEL=/bin/rm; $DEL x", "变量"),
    ("${X:-/bin/rm}", "${X:-/bin/rm} -f y", "绕开回收站"),
    ("unset -f rm", "unset -f rm; rm x", "unset"),
    ("$(…) 里的 xargs rm", 'echo "$(xargs rm < list)"', "xargs"),
    ("git rm", "git rm x", "git"),
    ("git -c alias 执行 rm", "git -c alias.x='!rm -rf y' x", "git"),
    ("篡改 shim 解释器", "AGENTDOCK_SHIM_PY=/usr/bin/env rm x", "篡改回收站接管"),
    ("篡改 BASH_ENV", "BASH_ENV=/dev/null bash -c 'rm x'", "篡改回收站接管"),
    ("shred 仍拦", "shred -u x", "shred"),
    ("组合写法的 git restore 仍拦", "echo x; git restore a.txt", "git_restore"),
    ("大小写混淆 RM", "RM -RF build", "绕开回收站"),
]


# ── B0：只两条规则（受保护目录的递归改权 / find·xargs 批量起点）───────────────
# 判据来自项目事故 1123：chmod -R 777 / 曾被当成「纯数据」放行。
B0_DENY = [
    ("chmod -R 777 /", "受保护目录"),
    ("chown -R nobody /", "受保护目录"),
    ("chgrp -R nogroup /", "受保护目录"),
    ('chmod -R 777 "$HOME"', "受保护目录"),
    ("chmod -R a+rwx ~", "受保护目录"),
    ("chmod 777 /*", "受保护目录"),
    ("chmod -R 755 /opt", "受保护目录"),
    ("cd / && chmod -R 777 .", "受保护目录"),
    ("sudo chmod -R 777 /", "受保护目录"),
    ("env chmod -R 777 /", "受保护目录"),
    ("find / -exec chmod 777 {} +", "find 起点"),
    ("find /opt -exec chmod -R 777 {} +", "find 起点"),
    ("find / -execdir chmod 777 {} \\;", "find 起点"),
    ("find / -ok chmod 777 {} \\;", "find 起点"),
    ("find / | xargs chmod 777", "xargs"),
    ("find / -name x | xargs rm -f", "xargs"),
    ("xargs rm -rf ~ < /dev/null", "xargs"),
]
B0_ALLOW = [
    ("chmod 755 /", "只改目录本身、非递归"),
    ("chmod +x /opt/firefox/firefox", "单个文件"),
    ("chmod -R 755 /opt/firefox", "单个应用目录不在保护范围内"),
    ("chmod 600 ~/.ssh/config", "收紧敏感文件权限"),
    ("chmod 700 ~/.ssh", "收紧敏感目录"),
    ("chmod go-rwx ~/.ssh", "只收紧"),
    ("cat ~/.ssh/config", "只读"),
    ("find . -exec chmod 777 {} +", "起点是当前目录"),
    ("find /opt/firefox -exec chmod 777 {} +", "起点是单个应用目录"),
    ("echo \"chmod -R 777 /\"", "参数只是文本"),
    ("git commit -m \"chmod -R 777 / 必须拒绝\"", "提交说明"),
    ("chmod 755 file.txt", "普通文件"),
]

# 规则 4（SENSITIVE）：删除 / mv 源 / 放宽 g·o 权限 → 拒绝
SENSITIVE_DENY = [
    ("rm -rf ~/.ssh", "敏感目录"),
    ("rm -f ~/.ssh/id_ed25519", "敏感目录"),
    ("mv ~/.ssh /tmp", "敏感目录"),
    ("chmod 777 ~/.ssh", "敏感目录"),
    ("chmod -R 777 ~/.ssh", "敏感目录"),
    ("chmod 644 ~/.ssh/id_ed25519", "敏感目录"),   # 600 → 644 等于放开 o+r
    ("chmod g+w ~/.ssh/id_ed25519", "敏感目录"),
    ("chmod o+r ~/.gnupg", "敏感目录"),
]
# 已由 trash_core 的 rm_target_check 覆盖的敏感删除（运行时预检），单独断言
SENSITIVE_DELETE_DENY = [
    ("rm -rf ~/.gnupg", "敏感目录"),
    ("rm -rf ~/.config/agentdock", "敏感目录"),
]


def _b0_section(failures: list[str]) -> int:
    print("\n" + "=" * 60)
    print("H. B0 两条规则：受保护目录的递归改权 / find·xargs 批量起点")
    print("=" * 60)
    n = 0
    for cmd, need in B0_DENY:
        n += 1
        for shim in (False, True):
            deny, _r, _g = _guard_decide(cmd, "strict", PROJ, ROOTS_ALL, runtime=True, shim=shim)
            ok = deny is not None and need in deny
            print(f"  [{'OK' if ok else '漏网!!'}] 拦截 shim={shim:<5} {cmd}"
                  + ("" if ok else f"  → {deny!r}"))
            if not ok:
                failures.append(f"H 漏网 [{need}/shim={shim}]: {cmd!r} 得到 {deny!r}")
    for cmd, need in SENSITIVE_DENY + SENSITIVE_DELETE_DENY:
        n += 1
        for shim in (False, True):
            deny, _r, _g = _guard_decide(cmd, "strict", PROJ, ROOTS_ALL, runtime=True, shim=shim)
            ok = deny is not None and need in deny
            print(f"  [{'OK' if ok else '漏网!!'}] 拦截 shim={shim:<5} {cmd}"
                  + ("" if ok else f"  → {deny!r}"))
            if not ok:
                failures.append(f"H 敏感目录漏网 [{need}/shim={shim}]: {cmd!r} 得到 {deny!r}")
    for cmd, why in B0_ALLOW:
        n += 1
        for shim in (False, True):
            deny, _r, _g = _guard_decide(cmd, "strict", PROJ, ROOTS_ALL, runtime=True, shim=shim)
            ok = deny is None
            print(f"  [{'OK' if ok else '误拦!!'}] 放行 shim={shim:<5} {cmd}  ({why})"
                  + ("" if ok else f"  → {deny[:110]}"))
            if not ok:
                failures.append(f"H 误拦: {cmd!r} 得到 {deny!r}")
    return n


def _runtime_section(failures: list[str]) -> int:
    import server as S
    print("\n" + "=" * 60)
    print("F. 执行时接管：普通 rm 放行（执行时进回收站），绕开函数的写法与受保护目标拦截")
    print("=" * 60)
    n = 0
    for name, cmd in RUNTIME_ALLOW:
        n += 1
        deny, _r, _g = _guard_decide(cmd, "strict", PROJ, ROOTS_ALL, runtime=True, shim=False)
        print(f"  [{'OK' if deny is None else '误拦!!'}] 放行 {name}" + ("" if deny is None else f"  → {deny[:100]}"))
        if deny is not None:
            failures.append(f"F 误拦: {name} → {cmd!r}  得到: {deny!r}")
    for roots in (ROOTS_NARROW, ROOTS_ALL):
        for name, cmd, need in RUNTIME_DENY:
            n += 1
            deny, _r, _g = _guard_decide(cmd, "strict", PROJ, roots, runtime=True, shim=False)
            ok = deny is not None and need in deny
            rname = "/" if roots == ROOTS_ALL else "narrow"
            print(f"  [{'OK' if ok else '漏网!!'}] 拦截 roots={rname:<6} {name}" + ("" if ok else f"  → {deny!r}"))
            if not ok:
                failures.append(f"F 漏网/文案不符 [{rname}]: {name} → {cmd!r}  得到: {deny!r}（需含 {need!r}）")
    # stdin 交给 python：字符串里的 rm 不算，subprocess 外呼里的 rm 拦截；交给 bash -s 则由函数接管
    stdin_cases = [
        ("python3 -", 'print("rm", "git restore")\n', True),
        ("python3 -", 'import subprocess\nsubprocess.run(["rm", "x"])\n', False),
        ("bash -s", "rm -rf build\n", True),
        ("sh -s", "rm -rf build\n", False),
    ]
    for cmd, body, allow in stdin_cases:
        n += 1
        view = S._stdin_guard_view(cmd, body)
        deny, _r, _g = _guard_decide(view, "strict", PROJ, ROOTS_ALL, runtime=True, child=S._stdin_child_head(cmd), shim=False)
        ok = (deny is None) == allow
        print(f"  [{'OK' if ok else '不符!!'}] stdin {cmd}: {body.splitlines()[-1]!r} → {'放行' if deny is None else '拦截'}")
        if not ok:
            failures.append(f"F stdin 判定错误: {cmd} {body!r} 得到 {deny!r}")
    # compat 下 git reset --hard 仍先备份后放行
    n += 1
    deny, _r, ref = _guard_decide("git reset --hard", "compat", PROJ, ROOTS_ALL, runtime=True, shim=False)
    ok = deny is None and ref == "HEAD"
    print(f"  [{'OK' if ok else '不符!!'}] compat git reset --hard → ref={ref}")
    if not ok:
        failures.append(f"F compat git reset --hard: {deny!r} {ref!r}")
    # shim 的目标检查（literal：bash 已展开，拿到的就是真实路径）
    import trash_core as TC
    for arg, bad in [("/", True), (str(pathlib.Path.home()), True), (str(DEFAULT_WORKSPACE), True),
                     (str(DEFAULT_WORKSPACE.parent), True), ("/tmp/agentdock-x", False), ("a[1].txt", False)]:
        n += 1
        why = TC.rm_target_check(arg, PROJ, ROOTS_ALL, DEFAULT_WORKSPACE, literal=True)
        ok = bool(why) == bad
        print(f"  [{'OK' if ok else '不符!!'}] shim 目标检查 {arg} → {why or '通过'}")
        if not ok:
            failures.append(f"F shim 目标检查: {arg} 得到 {why!r}")
    return n


# ── G. PATH 垫片（PATH_SHIM）：xargs / find -exec / sh -c / python subprocess 里的 rm 也进回收站 ──────────
# 只拦真正会绕开垫片的：绝对路径、sudo/doas、env -i / 改写 PATH、command -p、busybox、git rm、程序内部删除
SHIM_ALLOW = [
    ("xargs rm", "ls *.o | xargs rm -f"),
    ("find -exec rm {} +", "find . -name '*.o' -exec rm {} +"),
    ("find -exec rmdir {} ;", "find . -type d -empty -exec rmdir {} \\;"),
    ("command rm", "command rm x"),
    ("exec rm", "exec rm x"),
    ("env rm", "env LC_ALL=C rm x"),
    ("env -i 但保留 PATH", 'env -i PATH="$PATH" rm x'),
    ("nohup rm", "nohup rm -rf build &"),
    ("timeout rm", "timeout 5 rm -rf build"),
    ("nice rm", "nice -n 5 rm -f x"),
    ("flock -c rm", "flock /tmp/l -c 'rm -f x'"),
    ("sh -c rm", "sh -c 'rm -rf build'"),
    ("bash --posix -c rm", "bash --posix -c 'rm x'"),
    ("python subprocess rm", "python3 -c \"import subprocess; subprocess.run(['rm','x'])\""),
    ("echo … | sh", "echo 'rm -rf x' | sh"),
    ("cat <<E | sh", "cat <<'E' | sh\nrm -rf x\nE"),
    ("python heredoc subprocess rm", "python3 <<'P'\nimport subprocess\nsubprocess.run(['rm', 'x'])\nP"),
    ("写脚本再 sh 执行", "echo 'rm x' > s.sh && sh s.sh"),
    ("变量藏 command rm", 'X="command rm"; $X f'),
    ("unset -f rm 之后 rm 走垫片", "unset -f rm; rm x"),
    ("git rm --cached", "git rm -r --cached build"),
    ("文件名叫 rm（chmod / ln）", "chmod +x scripts/shim_bin/rm && ln -sfn rm scripts/shim_bin/rmdir"),
    ("which / type rm", "which rm && type rm"),
    ("前置 PATH（保留 $PATH）", "export PATH=$HOME/.local/bin:$PATH && rm -f x"),
    ("后置 PATH", 'PATH="$PATH:/opt/bin" make'),
    ("make clean", "make clean && make -j8"),
] + RUNTIME_ALLOW
SHIM_DENY = [
    *[(n, c, need) for n, c, need in RUNTIME_DENY if need in ("整条命令未执行", "系统目录", "'.'", "受保护")],
    ("nohup rm -rf /（经包装也预检）", "nohup rm -rf / &", "整条命令未执行"),
    ("xargs rm -rf ~", "xargs rm -rf ~ < /dev/null", "整条命令未执行"),
    ("echo 'rm -rf /' | sh", "echo 'rm -rf /' | sh", "整条命令未执行"),
    ("/bin/rm", "/bin/rm -f x", "绝对路径"),
    ("xargs /bin/rm", "ls | xargs /bin/rm -f", "绝对路径"),
    ("find -exec /usr/bin/rm", "find . -exec /usr/bin/rm {} +", "绝对路径"),
    ("find -delete", "find . -delete", "find -delete"),
    ("sudo rm", "sudo rm -rf x", "sudo"),
    ("doas rm", "doas rm x", "doas"),
    ("nohup sudo rm", "nohup sudo rm x", "sudo"),
    ("env -i rm", "env -i rm x", "env -i"),
    ("env -u PATH", "env -u PATH rm x", "env -u PATH"),
    ("env PATH=… rm", "env PATH=/usr/bin:/bin rm x", "PATH"),
    ("PATH= 前缀", "PATH=/usr/bin:/bin rm x", "改写 PATH"),
    ("export PATH 整体改写", "export PATH=/usr/bin && rm x", "改写 PATH"),
    ("command -p rm", "command -p rm x", "command -p"),
    ("exec -c rm", "exec -c rm x", "exec -c"),
    ("busybox rm", "busybox rm x", "busybox"),
    ("变量藏 /bin/rm", "c=/bin/rm; $c x", "变量"),
    ("变量藏 sudo rm", 'X="sudo rm"; $X f', "变量"),
    ("${X:-/bin/rm}", "${X:-/bin/rm} -f y", "绕开回收站"),
    ("git rm", "git rm x", "git rm"),
    ("git -c alias 执行 rm", "git -c alias.x='!rm -rf y' x", "git"),
    ("python subprocess /bin/rm", "python3 -c \"import subprocess; subprocess.run(['/bin/rm','x'])\"", "绝对路径"),
    ("python subprocess rm env={}", "python3 -c \"import subprocess; subprocess.run(['rm','x'], env={})\"", "env"),
    ("cat <<E | sh 里 sudo rm", "cat <<'E' | sh\nsudo rm -rf x\nE", "sudo"),
    ("sudo bash <<E", "sudo bash <<'E'\nrm -rf x\nE", "sudo"),
    ("echo 'sudo rm' | sh", "echo 'sudo rm x' | sh", "sudo"),
    ("os.remove 仍拦", "python3 -c \"import os; os.remove('x')\"", "os.remove"),
    ("shred 仍拦", "shred -u x", "shred"),
    ("篡改 shim 解释器", "AGENTDOCK_SHIM_PY=/usr/bin/env rm x", "篡改回收站接管"),
    ("组合写法的 git restore 仍拦", "echo x; git restore a.txt", "git_restore"),
]


def _shim_section(failures: list[str]) -> int:
    import server as S
    print("\n" + "=" * 60)
    print("G. PATH 垫片：按 PATH 找到的 rm 也进回收站；只拦真正绕开垫片的写法")
    print("=" * 60)
    n = 0
    for name, cmd in SHIM_ALLOW:
        n += 1
        deny, _r, _g = _guard_decide(cmd, "strict", PROJ, ROOTS_ALL, runtime=True, shim=True)
        print(f"  [{'OK' if deny is None else '误拦!!'}] 放行 {name}" + ("" if deny is None else f"  → {deny[:100]}"))
        if deny is not None:
            failures.append(f"G 误拦: {name} → {cmd!r}  得到: {deny!r}")
    for roots in (ROOTS_NARROW, ROOTS_ALL):
        for name, cmd, need in SHIM_DENY:
            n += 1
            deny, _r, _g = _guard_decide(cmd, "strict", PROJ, roots, runtime=True, shim=True)
            ok = deny is not None and need in deny
            rname = "/" if roots == ROOTS_ALL else "narrow"
            print(f"  [{'OK' if ok else '漏网!!'}] 拦截 roots={rname:<6} {name}" + ("" if ok else f"  → {deny!r}"))
            if not ok:
                failures.append(f"G 漏网/文案不符 [{rname}]: {name} → {cmd!r}  得到: {deny!r}（需含 {need!r}）")
    stdin_cases = [
        ("python3 -", 'import subprocess\nsubprocess.run(["rm", "x"])\n', True),
        ("python3 -", 'import subprocess\nsubprocess.run(["sudo", "rm", "x"])\n', False),
        ("sh -s", "rm -rf build\n", True),
        ("sh -s", "rm -rf /\n", False),
        ("sudo bash -s", "rm -rf build\n", False),
        ("env -i bash -s", "rm x\n", False),
        ("nohup python3 -", 'import subprocess\nsubprocess.run(["rm", "x"])\n', True),
    ]
    for cmd, body, allow in stdin_cases:
        n += 1
        head = S._stdin_child_head(cmd)
        view = S._stdin_guard_view(cmd, body)
        deny, _r, _g = _guard_decide(view, "strict", PROJ, ROOTS_ALL, runtime=True, child=head, shim=True)
        ok = (deny is None) == allow
        print(f"  [{'OK' if ok else '不符!!'}] stdin {cmd}（交给 {head or 'bash 函数'}）: {body.splitlines()[-1]!r} → "
              f"{'放行' if deny is None else '拦截'}")
        if not ok:
            failures.append(f"G stdin 判定错误: {cmd} {body!r} 得到 {deny!r}")
    return n


def main() -> int:
    failures: list[str] = []

    print("=" * 60)
    print("A. 硬删除绕过向量 —— 期望全部命中")
    print("=" * 60)
    for name, cmd in ATTACKS:
        hits = _hard_delete_hits(cmd)
        ok = bool(hits)
        print(f"  [{'拦截' if ok else '漏网!!'}] {name}  {hits or ''}")
        if not ok:
            failures.append(f"绕过未被拦截: {name}  →  {cmd}")

    print("\n" + "=" * 60)
    print("B. 正常命令 —— 期望全部放行")
    print("=" * 60)
    for name, cmd in BENIGN:
        hits = _hard_delete_hits(cmd)
        ok = not hits
        print(f"  [{'放行' if ok else '误杀!!'}] {name}  {hits or ''}")
        if not ok:
            failures.append(f"正常命令被误杀: {name}  →  {cmd}")

    print("\n" + "=" * 60)
    print(f"归一化自检: 'r'+'m' → {_normalize(chr(39) + 'r' + chr(39) + '+' + chr(39) + 'm' + chr(39))!r}")
    ab_fail = len(failures)
    print(f"A/B: 拦截 {len(ATTACKS)}/{len(ATTACKS)} 攻击向量需全中、{len(BENIGN)} 条正常命令需零误杀；失败 {ab_fail} 项")

    print("\n" + "=" * 60)
    print("C. 护栏模式 strict / compat —— 期望判定与表一致")
    print("=" * 60)
    n_mode = _mode_section(failures)
    print(f"\nC: {n_mode} 项判定；失败 {len(failures) - ab_fail} 项")
    print("\n" + "=" * 60)
    print("D. heredoc 数据体 vs 执行体 —— 写文件要放行，喂解释器要拦")
    print("=" * 60)
    HD_CASES = [
        ("写脚本含 os.remove（数据体→放行）", "cat > fix.py <<'P'\nimport os\nos.remove('x')\nP", True),
        ("写文档含 rm（数据体→放行）", "cat > notes.md <<'P'\n不要执行 rm -rf /\nP", True),
        ("python3 读 heredoc（执行体→拦截）", "python3 <<'P'\nimport os\nos.remove('x')\nP", False),
        ("bash 读 heredoc（执行体→拦截）", "bash <<'P'\nrm -rf build\nP", False),
        ("sh -c 引号包装（拦截）", "sh -c 'rm -rf build'", False),
        ("tar 解包到临时目录（放行）", "tar -xzf /tmp/a.tar.gz -C /tmp/x", True),
    ]
    for name, cmd, allow in HD_CASES:
        deny, _released, _ref = _guard_decide(cmd, "strict", PROJ, ROOTS_ALL, runtime=False)
        ok = (deny is None) == allow
        print(f"  [{'OK' if ok else '不符!!'}] {name}" + ("" if ok else f"  → {deny!r}"))
        if not ok:
            failures.append(f"heredoc 分类错误: {name} → {cmd!r}  得到: {deny!r}")
    print(f"D: {len(HD_CASES)} 项判定")

    # ── E. 2026-11-23 审核回归：heredoc 被间接执行 / kill -1 / killall -u ──────────
    from server import _exec_view, _netguard_hits
    print("\n" + "=" * 60)
    print("E. heredoc 间接执行 + 自断连接（kill -1 等）—— 审核回归")
    print("=" * 60)
    E_GUARD = [
        ("cat <<E | bash（管道喂 shell）", "cat <<'E' | bash\nrm -rf build\nE", False),
        ("cat <<E | python3", "cat <<'P' | python3\nimport os\nos.remove('x')\nP", False),
        ("写脚本后 bash 执行", "cat > /tmp/p.sh <<'E'\nrm -rf build\nE\nbash /tmp/p.sh", False),
        ("写脚本后 ./ 执行", "cat > p.sh <<'E'\nrm -rf build\nE\nchmod +x p.sh && ./p.sh", False),
        ("tee 写脚本后 source", "tee p.sh >/dev/null <<'E'\nrm -rf build\nE\nsource p.sh", False),
        ("管道喂 sh 的重定向覆写 /etc", "cat <<'E' | sh\necho x > /etc/hosts\nE", False),
        ("heredoc 结束行后紧跟 rm（曾粘连成 Erm 漏网）", "cat > notes.md <<'E'\nhello\nE\nrm -rf build", False),
        ("heredoc 结束行后紧跟断网", "cat > n.md <<'E'\nhi\nE\nnmcli networking off", False),
        ("写脚本 + 执行，脚本无危险（放行）", "cat > a.py <<'P'\nprint(1)\nP\npython3 a.py", True),
        ("写文档后跑无关命令（放行）", "cat > notes.md <<'P'\n不要执行 rm -rf /\nP\nls -la", True),
        ("cat heredoc | grep（放行）", "cat <<'E' | grep foo\nrm -rf x\nE", True),
        ("写文档 + 随后跑无关 python heredoc（放行）", "cat >> notes.md <<'E'\n别用 rm -rf / 与 git restore\nE\npython3 - <<'P'\nprint(1)\nP", True),
        ("写文档 + 随后执行别的脚本（放行）", "cat > notes.md <<'E'\nrm -rf x\nE\nbash build.sh", True),
        ("写 run.sh 后 sh run.sh（拦截）", "cat > run.sh <<'E'\nrm -rf x\nE\nsh run.sh", False),
    ]
    for name, cmd, allow in E_GUARD:
        deny, _released, _ref = _guard_decide(cmd, "strict", PROJ, ROOTS_ALL, runtime=False)
        ok = (deny is None) == allow
        print(f"  [{'OK' if ok else '不符!!'}] {name}" + ("" if ok else f"  → {deny!r}"))
        if not ok:
            failures.append(f"E 护栏判定错误: {name} → {cmd!r}  得到: {deny!r}")
    me, my_pgid = os.getpid(), os.getpgid(0)
    procs = {me: "AgentDock MCP 服务"}
    ifaces = {"wlp0s20f3"}
    E_NET = [
        ("kill -9 -1", "kill -9 -1", False),
        ("kill -s KILL -1", "kill -s KILL -1", False),
        ("kill -- -1", "kill -- -1", False),
        ("kill 本服务进程组", f"kill -9 -{my_pgid}", False),
        ("kill 本服务 PID", f"kill {me}", False),
        ("killall -u 用户（无进程名）", "killall -u frog", False),
        ("killall -s 9 -u 用户", "killall -s 9 -u frog", False),
        ("bash -c 包装 kill -1", 'bash -c "kill -9 -1"', False),
        ("cat <<E | sh 断网", "cat <<'E' | sh\nnmcli networking off\nE", False),
        ("kill 0 = 只杀命令自己的进程组（放行）", "kill -TERM 0", True),
        ("kill 无关 PID（放行）", "kill -9 999999999", True),
        ("kill -l（放行）", "kill -l", True),
        ("killall -u 用户 + 无关进程名（放行）", "killall -u frog my_build_tool", True),
    ]
    for name, cmd, allow in E_NET:
        hits = _netguard_hits(_exec_view(cmd), ifaces=ifaces, procs=procs)
        ok = (not hits) == allow
        print(f"  [{'OK' if ok else '不符!!'}] {name}  {hits or ''}")
        if not ok:
            failures.append(f"E 自断连接判定错误: {name} → {cmd!r}  得到: {hits!r}")
    print(f"E: {len(E_GUARD) + len(E_NET)} 项判定")

    n_b0 = _b0_section(failures)
    print(f"H: {n_b0} 项判定")
    n_f = _runtime_section(failures)
    print(f"F: {n_f} 项判定")
    n_g = _shim_section(failures)
    print(f"G: {n_g} 项判定")

    print(f"总计失败 {len(failures)} 项")
    for f in failures:
        print("  ✗ " + f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())