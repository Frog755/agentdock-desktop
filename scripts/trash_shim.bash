# AgentDock 执行时接管：rm / rmdir / unlink → 回收站（实际工作在 scripts/trash_shim.py）。
#
# run_command / run_background 通过 BASH_ENV 载入本文件：顶层 bash 和它下面所有 bash 子进程
# （bash -c "…"、bash x.sh、bash <<EOF、$(…)、trap、eval）都会先定义这三个同名函数，
# 所以 rm 写在命令的哪个位置、目标带不带变量，都在执行时按真实路径移入回收站。
# 函数够不到的（sh -c、xargs、find -exec、python subprocess…）由 PATH 最前的 scripts/shim_bin 接住；
# 两者都绕开的写法（/bin/rm、sudo、env -i、改写 PATH、busybox rm）由静态护栏拦截。
# 只定义函数、不输出任何内容，避免污染命令输出。

__agentdock_trash() {
    if [ "$1" = rm ]; then
        # 快速路径：rm -f 且目标全都不存在——不会删任何东西，直接成功，省一次 Python 启动
        local a force=0 fast=1 endopt=0
        for a in "${@:2}"; do
            if [ $endopt = 0 ]; then
                case "$a" in
                    --) endopt=1; continue ;;
                    --force) force=1; continue ;;
                    --recursive|--verbose|--dir|--interactive=never) continue ;;
                    --*) fast=0; break ;;
                    -?*)
                        case "$a" in *[!rRfvd-]*) fast=0; break ;; esac
                        case "$a" in *f*) force=1 ;; esac
                        continue ;;
                esac
            fi
            if [ -e "$a" ] || [ -L "$a" ]; then fast=0; break; fi
        done
        if [ $fast = 1 ] && [ $force = 1 ]; then return 0; fi
    fi
    if [ -z "${AGENTDOCK_SHIM:-}" ] || [ -z "${AGENTDOCK_SHIM_PY:-}" ]; then
        echo "$1: AgentDock 回收站接管未就绪，未删除任何文件" >&2
        return 1
    fi
    "$AGENTDOCK_SHIM_PY" "$AGENTDOCK_SHIM" "$@"
}
rm()     { __agentdock_trash rm "$@"; }
rmdir()  { __agentdock_trash rmdir "$@"; }
unlink() { __agentdock_trash unlink "$@"; }
