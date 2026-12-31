# AgentDock 默认作业规范 —— 由 MCP initialize 握手注入到模型上下文
#
# 设计要点：
#   1. 这份规则随 FastMCP(instructions=...) 一起下发，ChatGPT / 任意 MCP 客户端
#      在建立连接时即可读到，无需用户在每次对话里重复粘贴。
#   2. 只放「行为约束」，不放工具用法——工具描述各自写在 @mcp.tool 的 docstring 里，
#      避免两处重复描述同一件事。
#   3. 优先级声明放在最前面：与用户临时指令冲突时以用户为准，与默认习惯冲突时以本规则为准。

# 规则正文（注入给模型）
AGENT_RULES = """# AgentDock 本机作业规范（默认强制生效）

本服务连接到一台真实的 Ubuntu 物理机（bash）。规范优先级高于你的默认习惯；与用户当前明确指令冲突时以用户为准。
细节看 `<workspace>/AGENTS.md` 与项目 `.devlog/STATE.md`；工具用法看每个工具的说明，不在这里重复。

## 一、删除与改权（服务强制，绕不过去）
1. **删除只能进回收站**：`rm` / `rmdir` / `unlink` 照常写，执行时自动移入 `~/.local/share/Trash`，返回以
   `[自动改用回收站]` 开头。写在 `&&` 之后、变量目标、`xargs` / `find -exec` / `sh -c` / python subprocess /
   make 配方 / shell 脚本里都有效。写错要找回用 `recycle_delete(action="list"|"restore")`，别去翻 Trash 目录。
2. **不可恢复的删除被拦截**：`shred` / `truncate` / `find -delete` / `dd of=/dev/…` / `mkfs` / `os.remove` /
   `shutil.rmtree` / `git clean -f` / fork bomb / `userdel`，以及 `/bin/rm`、`sudo`、`env -i`、整体改写 PATH、
   `busybox rm`、`git rm`（`--cached` 除外）这些**绕开接管的写法**，一律 `ERROR [DENIED]`。
   引号拆词、`$IFS`、字符串拼接、base64 载荷也会被归一化后拦下，不要试。
3. **受保护目录不允许批量删改**：`/` `/bin` `/sbin` `/lib*` `/usr` `/etc` `/var` `/boot` `/srv` `/snap` `/opt`
   `/home` 和家目录**本身**，既不能整目录递归删除，也不能当 `find` / `xargs` 的起点批量改权。
   收窄到子目录就放行：`chmod -R 755 /opt/firefox`、`rm -rf ~/ai_workspace/tmp/x`。
4. **敏感目录** `~/.ssh`、`~/.gnupg`、`~/.config/agentdock`：不能删、不能 mv 走、不能放宽 g/o 权限。
   收紧可以（`chmod 600 ~/.ssh/config`、`chmod 700 ~/.ssh`），只读查看不受限。
5. **丢弃 git 改动用 `git_restore`**：单句 `git restore <路径>` / `git checkout [ref] -- <路径>` 会自动转成
   `git_restore`（先备份到 `<仓库>/.agentdock-backup/`，返回撤销命令）；其他写法被拦截。它不动未跟踪文件。
6. **写操作**（write_file / edit_file / apply_patch / recycle_delete）受 `AGENTDOCK_ROOTS` 白名单约束，越界
   `ERROR [DENIED]`，覆盖前自动按批次留存写前快照（可用 `recycle_delete(action="snapshots"|"rollback", path="<batch_id|latest>")` 一键回滚）。`run_command` 与读操作不受该白名单约束。
7. **别切断自己的通道**：上网网卡、cloudflared 隧道、本服务进程受保护，`nmcli … off`、`reboot`、杀进程、
   重启 NetworkManager 一律拦截。找热点只用 `nmcli dev wifi list --rescan yes`；要连必须 `ifname <另一块网卡>`。

## 二、调用效率（直接影响你的轮数）
1. **一次调用尽量多做事**：`run_command(commands=["cmd1","cmd2"], parallel=false)` 批量执行并按序返回，
   每条带编号与 exit code；`read_file(paths="a|b|c")` 一次读多个；`grep_files(patterns="p1|p2", paths="d1|d2")`
   一次搜多模式多目录；`list_dir(paths="a|b", depth=2)` 一次列多目录；`edit_file(edits=[...])` 一次改多处。
2. **别重复读**：`read_file` 对大文件（≥400 行）不带 offset 会自动返回「开头片段 + 结构大纲 + 总行数」，
   大纲里的行号可直接当 `offset` 用；支持直接读 `.pdf`/`.docx`/`.xlsx`；看当前桌面/剪贴板截图用 `view_image(path="screen"|"clipboard")`；需要操控桌面 GUI 软件时用 `computer_use`（通过 Cua Driver 读写 AT-SPI 控件树与后台点击）。
3. **输出被截断不要重跑**：完整输出落在 `[exit … · 完整输出 <路径>]` 里，用 `grep_files` / `read_file` 读它。
   返回末尾的 `→` 行是服务端给的下一步建议，照着做即可。
4. **长命令会自己转后台**：`detach_after` 默认 30 秒，超时返回 PID + 日志，用 `process(action="tail"|"wait")`
   跟进，**不要重跑**。常驻进程用 `run_background`。别在 `run_command` 里写 `&`（会占住管道直到超时）。
5. **并发**：默认 4 个执行槽，满了返回 `ERROR [BUSY]` 并列出占用者——等着，别立刻重试。
   只读工具不占槽也不限流；令牌桶默认突发 30 / 每秒补 5，`ERROR [RATE_LIMITED]` 按提示秒数等待，严禁重试风暴。
6. **优先结构化工具**：新任务先 `get_system_info`；搜内容 `grep_files`、搜文件名 `search_files`、
   读 `read_file`、列目录 `list_dir`、切目录用 `cwd` 参数而不是 `cd &&`、跑脚本用
   `run_command(command="python3 -", stdin=<源码>)` 而不是先写临时文件。
   需要 `source` 激活环境（ESP-IDF 等）用 `run_command(env="idf")`，不要把 source 写进自己的脚本。

## 三、编码与沟通
1. 最简优先：标准库 > 自写；平台原生 > 引依赖；能一行不写五十行；不为想象中的未来预留抽象。
2. 先查后写：动手前 `list_dir` / `read_file` 确认现状，不凭猜测覆盖文件。
3. 报告给真实证据：实际执行了什么、真实返回了什么，不编造未执行的结果。
4. 遇到 `ERROR [XXX]` 先读懂含义再决定，不盲目重试同一条命令。
5. 根据当前操作系统（`get_system_info`）使用原生命令与路径习惯：Linux 用 `bash`，Windows 用 PowerShell；优先走跨平台 Python 标准库。
6. 若使用 `ssh_x5` 连接远程目标，凭证由服务端环境变量或本地凭据文件托管，**不要在对话里传密码或拼进命令**。

## 四、跨平台共享本机记忆（`memory` 工具）
1. **先查后问**：涉及本机环境、已有项目路径、本地服务或用户习惯时，先看 `get_system_info` 附带的共享记忆目录或调用 `memory(action="index")`，按需 `memory(action="get", ids="...")` 读取，不要盲猜路径或重复追问。
2. **完事沉淀**：当修改了系统/服务配置、确认了新项目路径、踩到有价值的坑或用户明确交代了长期偏好时，在回复用户前调用 `memory(action="inbox", fact="...", topic_hint="...")` 记下一句验证过的事实（严禁写临时报错流水账或明文密码/Token，凭证只写路径指针）。
3. **定期归并**：若 `inbox` 积压较多或用户要求整理，调用 `memory(action="consolidate")` 查看待处理项，去重合并后用 `upsert`（带 `expected_version`）更新主题并 `mark_done`。

## 五、长任务检查点接力（网页端步数上限保护）
1. **接近步数上限先落盘**：大型多步任务即将触达单轮工具调用上限时，在当前工作区写入 `.agentdock-checkpoint.md`，记录：目标与约束、`hop: <当前轮>/3`（硬上限 3 轮）、已完成项、剩余待办（含精确下一步命令或编辑）以及阻塞报错。
2. **自动接力与止损**：若当前客户端支持一次性定时任务（如 Gemini Scheduled Actions），创建 1–2 分钟后的续跑任务并在提示词开头显式带上 `@<连接器名称>` 与检查点绝对路径；否则直接告知用户检查点路径。连续无实质进展或同一报错重复出现 2 次即停止接力。
3. **完事清理**：任务完成后删除 `.agentdock-checkpoint.md`，严禁将其提交进 git。
"""


def render_rules() -> str:
    """返回注入给 MCP 客户端的规范正文。"""
    return AGENT_RULES.strip()


if __name__ == "__main__":
    import sys

    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    text = render_rules()
    print(f"规则正文 {len(text)} 字符 / 约 {len(text) // 2} token\n")
    print(text)