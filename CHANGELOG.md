# AgentDock Desktop 更新日志

## v4.2.0

### 🪶 零 Qt 原生托盘与安装包大幅瘦身
- **原生系统托盘替代 PySide6 / Qt**：Windows 改用纯标准库 Win32 `ctypes`（`Shell_NotifyIconW`、原生弹窗菜单与气球通知，显式声明 64 位 ABI 签名），Linux 改用 `jeepney` D-Bus StatusNotifierItem（SNI），彻底移除 Qt / Pillow 打包依赖；托盘不可用或 D-Bus 断线时自动平滑降级为 Web 控制台模式并通知用户。
- **双端产物体积显著下降**：Linux 便携压缩包由约 77 MB 降至约 43 MB（AppImage 约 41 MB，Qt 残留 0）；Windows 便携压缩包约 33 MB、安装向导 `AgentDock-Setup-x64.exe` 约 29 MB。
- **托盘动作分发加固**：显式映射托盘重启菜单项到托管器方法（重启隧道 / 重启 MCP Server / 全部重启），并补齐双端冻结包原生托盘探测烟测（`--probe-tray-backend`）。

### 🔐 双向隐私脱敏、敏感路径读保护与热切换工具开关
- **敏感路径读保护**：默认拦截对 `.env`（保留 `.env.example` / `.env.template` 等模板）、SSH 私钥、`.pem`/`.key`、云凭据及 AgentDock 配置目录的读取与文件检索，支持在设置页配置自定义放行规则。
- **双向隐私脱敏引擎**：出站工具结果自动识别并替换为唯一内存占位符（支持密钥、连接串、私钥、可选个人隐私与自定义敏感词，且自定义词不会破坏系统占位符）；入站 `write_file` / `edit_file` / `apply_patch` 在还原时采用 JSON 结构安全替换与 fail-closed 保护（失效或未知占位符直接中止写入），控制台提供实时脱敏计数看板。
- **MCP 工具开关热重载与运行态核对**：控制台「系统设置 → 安全与权限」支持动态启用/禁用单个 MCP 工具并热切换（无需重启网关与中断隧道，向活跃 legacy SSE 会话主动推送 `tools/list_changed`，现代客户端刷新列表即见最新工具）；新增 `GET /_agentdock/reload_tools` 运行态核对与三态追踪（已生效 / 未生效 / 未确认），热切换超时或回执丢失绝不隐式重启服务，撤销时确保服务端真实工具列表与保存配置一致。

### 🛠️ 新增只读诊断工具与网络 / 进程隔离加固
- **新增 `code_diagnostics` 工具（内置工具增至 18 个）**：只读调用项目内置代码检查器（`tsc` / `eslint` / `ruff` / `go vet` / `cargo check` 等），支持路径校验、演练模式与缺失/失败检测器显式报告，绝不将失败误报为零错误。
- **FakeIP 网络适配与取消风暴恢复**：公网健康探活识别 Clash/Mihomo FakeIP（`198.18.0.0/15`）并自动通过 DoH 解析真实 IPv4 执行直连 TLS SNI 探测；新增 `cloudflared` 取消风暴检测器，命名隧道自动限频重建，临时隧道告警而不擅自更换域名。
- **Windows 进程生命周期与输出修复**：Windows 托管子进程绑定原生 Job Object（`KILL_ON_JOB_CLOSE` + `BREAKAWAY_OK`），父进程退出自动清理孙进程，同时允许 `run_background` 脱离作业跨 Server 重启存活，且关闭继承句柄避免阻塞重启；修复 Windows CRLF 行尾在 `_clean_output()` 中导致 `run_command` 输出被清空的问题。
- **协作规范增强**：在 MCP 握手规范中补充长任务检查点接力约定。

---

## v4.1.4

### 「全部允许」恢复为全部工具只读声明

- 「全部允许（读写）」下，全部工具声明 `readOnlyHint=true`，ChatGPT 等网页端可直接调用，不再逐次弹授权框。v4.0.2 起该选项不再改变工具声明，网页端仍区分读写。
- 「标准分级确认」的声明不变。写入目录、删除保护、护栏和临时连接器限制不变。
- 升级后需在网页端的应用设置里刷新一次工具列表。

---

## v4.1.3

### Linux 命名隧道可选独立转发

- 托管 HTTP/2 命名隧道可用四个回环端口分散连接，通过本机可选转发器探测延迟、隔离持续故障的候选并自动换线。
- 仅显式配置后启用。发布包不含订阅、节点名或本机路由设置。部署与回退见 [分流指南](agentdock_desktop/docs/CLASH_AND_TRAFFIC.md)。

---

## v4.1.2

### 恢复操作权限选择

- 在「系统设置 → 安全与权限 → 操作权限」或首次配置向导中选择「标准分级确认」或「全部允许（读写）」。沿用旧设置 `no_confirm`，新安装默认使用标准模式。
- 保存并重启服务后刷新网页端连接器。总览和 `get_system_info` 显示网关当前使用的模式。
- 标准模式下，支持交互表单的 MCP 连接会在非只读操作前请求确认。全部允许模式下，完整连接可在任务范围内直接读写和执行命令，请仅向可信客户端开放。
- 两种模式都保留真实工具能力、写入范围、删除保护与临时连接器限制。网页平台仍可独立要求确认。

---

## v4.1.1

### 🛠 Linux 打包与 Qt 托盘探针修复
- **补齐 Linux 打包运行库并新增 Xvfb 真实 X11 探针烟测**（[.github/workflows/release.yml](.github/workflows/release.yml)）：在 Ubuntu 打包流程中保留 `libxcb-cursor0`，补装 `libxcb-xkb1`、`libxkbcommon-x11-0`、`libxcb-shape0`、`libxcb-icccm4`、`libxcb-keysyms1`、`libegl1`、`libgl1`、`libopengl0` 以及 `xvfb`、`xauth`；在既有控制面验收步骤之前新增基于 Xvfb 的真实 X11 探针（`env QT_QPA_PLATFORM=xcb ./dist/AgentDock/AgentDock --probe-qt-tray`），出错时输出探针日志与 `QT_DEBUG_PLUGINS=1` 诊断信息，并保留原有 `offscreen` Qt 自检与其他覆盖。此前 v4.1.0 已确认存在 Linux XCB 缺库与 `offscreen` 探针 `exit 1` 现象，但两者具体因果未经单独验证，本次同时补齐运行库并增强 X11 与诊断覆盖。
- **增强 `--probe-qt-tray` 诊断输出**（[agentdock_desktop/tray.py](agentdock_desktop/tray.py)）：为 `_import_qt()` 增加可选诊断开关（`diagnose=True`）并由 `run_qt_probe()` 直接调用，在 `--probe-qt-tray` 失败时向标准错误打印无 `DISPLAY`/`WAYLAND_DISPLAY` 原因及具体 `ImportError` 细节，避免隐藏真实异常并便于定位缺失依赖，同时完整保留既有托盘降级行为与 `QApplication` 自检逻辑。

### ✨ 包含 v4.1.0 核心新功能
- **工作回执与整批安全撤回**：`write_file`、`edit_file`、`apply_patch` 落盘前后持久化记录工作回执、写前快照与文件身份摘要；控制台回执抽屉与 `/api/receipts` 支持按编号/项目/文件名/客户端检索、带行号与换行符标记（`CRLF`/`CR`）的差异预览及整批安全恢复。
- **临时连接器授权（只读 / 可反馈）**：桌面托管模式下新增 `/api/grants` 与「系统设置 → 连接器授权」，支持创建限时（15 分钟 / 1 小时 / 24 小时）、与主 MCP 隔离的审阅连接器（1–20 份 UTF-8 文本副本，总计 ≤ 512 KiB，凭据仅存 SHA-256 摘要并自动日志脱敏）。
- **控制台首屏改版与配置预演 / 会话内撤销**：新增 `/api/config/preview` 与 `/api/config/apply`，保存前展示变更项、生效时机与外部改动冲突检测，支持会话内安全撤销普通设置；首屏前置工作回执与「下一步」引导并优化移动端排版。
- **跨平台打包与发布验收**：新增端到端验收脚本与双视口烟测，覆盖控制面、配置预演、真实 MCP 读写与批撤回、临时授权隔离与 Linux shim 分发；固定 Linux `appimagetool` / `type2-runtime` SHA-256 校验并加固 Windows Inno Setup 版本回退。

---

## v4.1.0

### 🧾 工作回执与整批安全撤回
- **持久化文件修改回执**（[scripts/work_receipts.py](scripts/work_receipts.py)、[scripts/server.py](scripts/server.py)）：`write_file`、`edit_file`、`apply_patch` 在落盘前后记录工作回执编号、写前快照、写后受限副本与文件身份摘要，并在批量输出被截断时保持回执编号可见；跨进程文件变更与 `recycle_delete` 写操作通过互斥锁串行协调。
- **差异预览与整批撤回**（[agentdock_desktop/receipts.py](agentdock_desktop/receipts.py)、[agentdock_desktop/web_api.py](agentdock_desktop/web_api.py)）：新增 `/api/receipts` 接口与控制台回执抽屉，支持按编号/项目/文件名/客户端检索最近回执、查看带行号和换行符标记（`CRLF`/`CR`）的差异，并在核对批次完整性、权限范围与文件未被后续修改后执行整批恢复或新建文件移入回收站。

### 🔑 临时连接器授权（只读 / 可反馈）
- **独立隔离的审阅连接器**（[scripts/connector_grants.py](scripts/connector_grants.py)、[agentdock_desktop/web_api.py](agentdock_desktop/web_api.py)）：在桌面托管模式下新增 `/api/grants` 与「系统设置 → 连接器授权」，可为单个客户端生成限时（15 分钟 / 1 小时 / 24 小时）独立审阅地址，仅分享 1–20 份选定 UTF-8 文本副本（总计 ≤ 512 KiB），支持只读或可反馈（最多 20 条意见），调用上限 1000 次，与主 MCP 工具集完全隔离。
- **凭据最小暴露**：授权库仅存令牌 SHA-256 摘要（`0600` 权限、防软链接与 `secure_delete=ON`），完整地址仅在创建后展示一次，服务与控制面日志自动脱敏 `adg_*` 令牌。

### 🧭 控制台首屏改版与配置预演 / 撤销
- **配置预演、一次性应用与会话内撤销**（[agentdock_desktop/changes.py](agentdock_desktop/changes.py)、[agentdock_desktop/web_api.py](agentdock_desktop/web_api.py)、[agentdock_desktop/supervisor.py](agentdock_desktop/supervisor.py)）：新增 `/api/config/preview` 与 `/api/config/apply`，保存前清晰展示变更项、生效时机、待应用的旧改动与可撤销性；检测外部同长度/同时间戳改写与控制台端口占用；支持在当前桌面会话内安全撤销上一次普通设置（密钥/令牌变更与非法旧配置修复不可回滚），重启期间锁定设置表单避免丢失草稿。
- **总览与首次接入重排**（[agentdock_desktop/ui/index.html](agentdock_desktop/ui/index.html)）：保留四格 Dock 视觉并前置工作回执与「下一步」引导卡片，补充实时配置状态（待应用 / 网关已确认 / 未确认）与自动恢复提示，优化窄屏与移动端排版。

### 📦 打包与发布验收
- **发布前端到端验证**（[packaging/verify_release.py](packaging/verify_release.py)、[packaging/browser_smoke.py](packaging/browser_smoke.py)、[agentdock.spec](agentdock.spec)、[.github/workflows/release.yml](.github/workflows/release.yml)）：wheel 非编辑安装优先加载内置 `_server`；新增隔离配置/数据的端到端验收脚本与 Playwright 双视口烟测，覆盖控制面启动、配置预演应用、真实 MCP 读写与批撤回、临时授权隔离与撤销 404 及 Linux shim 分发；PyInstaller 显式打包 Qt 平台插件与新模块；CI 固定 Linux `appimagetool` 与 `type2-runtime` SHA-256 校验，并修正 Windows 非 tag 构建版本号与 Release 触发条件。

### 🧪 质量
- 新增工作回执、配置预演/撤销与临时连接器授权单元测试及 MCP 集成测试；CI 运行全量 `unittest`、5 套 Linux 服务端专项脚本与 wheel/冻结包验收。

---

## v4.0.2

### 🔒 安全与可信性加固
- **凭据脱敏与显式查看**：状态接口与快照仅返回 `[REDACTED]` 脱敏路径，托盘与界面复制入口统一改用显式 `/api/reveal-endpoints`（带 `Cache-Control: no-store`）；密钥轮换按长度降序脱敏运行中与已保存的凭据，避免前缀残留。
- **控制面 Host / Origin / 端口严格校验**：`LocalhostSecurityMiddleware` 校验重复安全头、回环 Host、协议、有效端口与 ASGI 监听端口，以及 Origin / Referer / Sec-Fetch-Site / CSRF；`public_domain` 拒绝含用户信息、路径或非法端口的值。
- **下载与图片临时直链解耦**：临时下载与图片链接改为独立限时随机票据（`/dl/<token>`、`/img/<token>`），不再暴露 MCP Secret；增加文件身份校验、MIME 魔数检查与安全响应头；`_public_base_url` 不再信任任意 `Host` / `X-Forwarded-Host`。
- **更新包强制 SHA256 校验**：更新器强制要求 `SHA256SUMS.txt` 校验通过，拒绝非法暂存路径与符号链接目录。
- **删除保护与快照一致性**：`recycle_delete` 删除与还原改为整批预检，按解析后父目录与末级名称操作以安全处理软链接；移除 `scripts/shim_bin/rm` 快捷移动路径，统一委托 `trash_core` 检查；冻结桌面入口支持直接分发内置 `trash_shim.py`；写前快照校验内容摘要、回滚按会话隔离且防并发覆盖冲突。
- **服务生命周期同步与工具注解**：串行化 Supervisor 生命周期控制，区分已保存配置与运行配置并校验网关实例标识；`NO_CONFIRM` 不再覆盖 MCP 工具能力注解，确认策略交由客户端决定；工具日志、审计与遥测收紧为仅保留护栏分类与数值参数，不落盘自由文本和敏感路径。

### 🧪 质量
- 新增与更新 Web 安全头、凭据轮换脱敏、回收站整批预检与软链接往返、运行时 shim 敏感目录保护、会话回滚隔离与更新器 SHA256 强制校验等测试（`unittest` 112 项 + 服务端 5 套脚本全绿）。

---

## v4.0.1

### 🛠 MCP 工具修复与升级
- **`run_command` 不再悄悄吞掉输出**：旧版在命令输出为 3–8KB 时只返回前 3000 字节，而且没有任何截断提示。本机真实命令日志里有 13% 的输出落在这个区间。现在只要在预算内就完整返回。
- **`run_command` 输出预算提升约 1.8 倍**：预算改为跟随 `max_chars`（默认 16000），开头保留 40%、结尾保留 60%，纯 ASCII 输出约 14600 字符，旧版约 8000。中文较多的输出会按转义长度自动缩小，保证结果只被截断一次。
- **`grep_files` 多模式、多目录改为并行搜索**：所有组合共享一个 60 秒总预算，旧版是每个组合各 60 秒、顺序累加。实测 2 个模式 × 3 个目录：0.57–1.67 秒降到 0.36–0.37 秒，输出顺序和内容不变。
- **`apply_patch` 校验失败不再留下快照**：回滚列表里不会再出现“未改动任何文件”的空批次。
- **快照列表按完整路径过滤**：`recycle_delete(action="snapshots", path=…)` 改为按文件名、路径后缀或目录匹配。旧版是子串匹配，查 `g.txt` 会把 `existing.txt` 也列出来。
- **`process` 报错统一**：PID 不存在或不是本服务启动的任务时，`tail`、`wait`、`kill` 都返回 `NOT_FOUND`。唯一例外：用 `kill` 结束一个确实存在、但不是本服务启动的进程，仍然返回 `DENIED`。
- **`cwd` 指向文件时给出明确提示**：说明“cwd 是文件不是目录”并给出它所在的目录，不再把这个文件本身当成“最相近的路径”推荐。
- **空命令也走统一格式**：返回 `ERROR [ValueError] …` 并写入调用日志，不再依赖 fastmcp 的报错文本。
- **`computer_use` 不再自动改动系统服务**：发现 cua-driver 守护进程没有运行时，默认只报错并给出启动方法，不再自动执行 `systemctl --user start cua-driver.service` 或在后台拉起进程。如需旧行为，设置 `AGENTDOCK_CUA_AUTOSTART=1`。

### 🧪 质量
- MCP 行为基线从 158 例增加到 161 例：新增长输出截断、多模式多目录 grep、cua-driver 守护进程未运行三个用例。其中多模式多目录 grep 的输出与 v4.0.0 逐字一致。

---

## v4.0.0

### 🔌 连接稳定性
- **空闲连接保持 120 秒**（[scripts/server.py](scripts/server.py)）：cloudflared 默认把空闲的源站连接保留 90 秒，旧版 uvicorn 在 75 秒时就关掉它们。恰好落在这类连接上的 POST 请求体无法重放，会直接变成 502。实测：空闲 82 秒后复用同一连接，旧版报 BrokenPipe，新版返回 200。可用 `AGENTDOCK_KEEPALIVE_SEC` 覆盖。
- **边缘连接全断自动重启隧道**（[agentdock_desktop/supervisor.py](agentdock_desktop/supervisor.py)）：命名隧道的 cloudflared 还在运行、边缘连接数却持续 90 秒为 0 时，会自动重启它。2026-12-24 11:16–11:30 那次故障里，cloudflared 自身的重试间隔涨到约 5 分钟。Quick 隧道不会被重启，因为重启会换掉公网地址。
- **重启退避与故障通知去重**：托管进程第一次退出时立即重启，之后按 10 秒、20 秒、40 秒……逐次加长间隔，最长 5 分钟；连续稳定运行 10 分钟后计数清零。端口已被其他健康进程占用时，不算作失败。同一次故障只通知三次：首次失败、进入退避、恢复。红色告警要连续两次探测都失败才发。旧版在一次 8 分钟的故障里弹了 5 次窗。
- **状态细分到每一环**：`/api/status` 新增 `conditions` 字段，Server、Tunnel、公网可达、Clash 各一条，带原因和开始时间，总状态由这些条件推导。标题文字会直接写出原因，例如“未安装 cloudflared”或“MCP Server 反复崩溃，N 秒后重试”。隧道正在建连时显示黄色，不再误报红色。
- **cloudflared 安装校验**：下载固定到 GitHub Release 中的同一版本，并核对官方 SHA256，不一致即失败；压缩包走安全解压；下载先流式写入 `.part` 文件，完成后再原子替换。

### ⚡ 命令执行
- **等命令结束不再轮询**：在 Linux 上等待 pidfd，进程一退出就返回。`sleep 0.12` 的中位耗时从 176.9ms 降到 140.2ms，`seq 1 200000` 从 44.5ms 降到 26.2ms；后台任务结束后 `process(action="wait")` 的返回时间从 511ms 降到 306ms。
- **长输出只保留一个准确的截断说明**：以 `seq 1 100000` 为例，旧版告诉模型“省略 19 行 … 共 1615 行”，实际省略了 98455 行。新版的省略标记和 exit 行使用同一组真实数字。

### 📉 链路与控制面效率
- **控制台改为服务器推送**：新增 `/api/events`（SSE）接口，状态一有变化就推送，最长每 3 秒推一次。前端只在 8 秒收不到事件时才恢复轮询。20 秒内的状态请求从 8 次降到 0 次。
- **状态探测提速**：调用日志按文件大小和修改时间缓存，只对展示出来的最多 40 行做脱敏，客户端识别结果也做了缓存。真实日志下 `_probe_activity` 从 30.7ms 降到 7.4ms，`_probe_clash` 从 9.6ms 降到 5.5ms，两者输出与旧版逐字段一致。
- **服务日志去噪并隐藏密钥**：本机对 `/healthz`、`/clients` 的 2xx 探活不再写访问日志。旧版最近 499 行里有 442 行是这类记录。访问日志里的密钥路径一律打码。

### 🧪 质量
- 新增 MCP 行为基线测试，覆盖 17 个工具、158 个用例（`tests/test_stage7_mcp_golden.py`）；新增 32 个重构保护测试；新增退避、通知、conditions、SSE 与边缘重连测试。全部 103 个测试通过。
- 桌面包做了行为不变的重构，代码从 5148 行减到 5014 行；前端删除早期版本遗留的 CSS/JS，从 6302 行减到 6055 行，286 个界面状态逐像素对比验证。命令护栏的判定逻辑保持不变。

---

## v3.2.4

### 🧰 CLI 管理命令、随包本地文档与 Clash 省流界面指引
- **新增 CLI 子命令**（[agentdock_desktop/cli.py](agentdock_desktop/cli.py)、[agentdock_desktop/app.py](agentdock_desktop/app.py)）：
  - `AgentDock config show|get|set`：支持以 `--json` 读取与严格校验修改配置（如 `tunnel_protocol=http2`、`clash_enabled=true --restart`），并自动同步 `env` 与唤醒运行中的桌面控制面。
  - `AgentDock status` 与 `AgentDock service <start|stop|restart|restart-server|restart-tunnel>`：方便本机 Agent 或脚本无界面查看状态与启停服务。
  - `AgentDock docs [--sync|--print]`：查看或强制刷新本机生成的说明与排障文档。
- **随软件自动安装本地说明与 Agent 指南**（[agentdock_desktop/docs_bundle.py](agentdock_desktop/docs_bundle.py)）：
  - 每次启动或升级后自动将 `AGENT_GUIDE.md`、`CLASH_AND_TRAFFIC.md`、`RUNBOOK.md` 写入本机数据目录 `docs/` 及配置目录 `AGENT_GUIDE.md`。
- **界面内省流指引与 Agent 一键复制**（[agentdock_desktop/ui/index.html](agentdock_desktop/ui/index.html)、[agentdock_desktop/web_api.py](agentdock_desktop/web_api.py)）：
  - 在「服务与网络」中新增 QUIC/少连接省流预警条、Clash `DST-PORT,7844` 规则顺序折叠说明及「复制 Clash 规则模板 / 复制给本机 Agent 一键配置」按钮；在「配置」页展示本机文档路径。

---

## v3.2.3

### 🚀 大幅降低后台空闲流量与公网探活频率
- **公网健康探测改用 `HEAD` 并支持 TTL 缓存**：在 [agentdock_desktop/supervisor.py](agentdock_desktop/supervisor.py) 中，`_probe_public_healthz()` 优先发送 `HEAD` 请求（零响应体，405/501 时自动回退 `GET`），`probe_status()` 新增 `public_max_age` 缓存参数并在启停/改配置时主动失效缓存。
- **桌面托盘与后台巡检节流**：
  - [agentdock_desktop/tray.py](agentdock_desktop/tray.py) 轮询间隔由 5s 调整为 10s，[agentdock_desktop/app.py](agentdock_desktop/app.py) 托盘状态探测复用 120s 公网缓存；
  - `systemd` 模式下 `_watchdog_loop()` 调整为 30s 本地巡检 + 120s 公网缓存，[agentdock_desktop/web_api.py](agentdock_desktop/web_api.py) 的 `/api/status` 默认使用 30s 公网缓存（支持 `?fresh=1` 强制实时探测），避免页面常开时每 4 秒发起公网 HTTPS 请求。

---

## v3.2.2

### 🛠 修复 Ubuntu X11 桌面端启动闪退导致 Web 端与状态栏托盘均无响应的问题
- **打包内置 `libxcb-cursor0`**：在 [agentdock.spec](agentdock.spec) 与 [.github/workflows/release.yml](.github/workflows/release.yml) 中于 Linux 打包阶段安装并随包附带 `libxcb-cursor.so.0*`，同时在 `AppRun` 中注入 `_internal` 库搜索路径，修复 Ubuntu 22.04+ X11 默认缺少 `libxcb-cursor0` 时 `PySide6` 加载 `xcb` 插件直接 `SIGABRT` 崩溃的问题。
- **Qt 托盘子进程预探测与自动降级**：在 [agentdock_desktop/tray.py](agentdock_desktop/tray.py) 与 [agentdock_desktop/app.py](agentdock_desktop/app.py) 中新增 `--probe-qt-tray` 子进程安全探测；当 Qt 平台插件无法初始化时不再拖垮整个进程，自动降级为 `pystray` 或仅保留 Web 控制面板（`127.0.0.1:18322`）持续运行并发送桌面提示。
- **登录自启托盘就绪等待**：在 `_run_qt()` 中等待最多 10 秒以兼容 GNOME 桌面登录自启时 `StatusNotifierWatcher` 稍晚就绪的场景。

---

## v3.2.1

### 🎨 网站 Favicon 与桌面快捷方式图标同步新版 Logo
- **网页 Favicon 同步**：将 [agentdock_desktop/ui/index.html](agentdock_desktop/ui/index.html) 的站点图标更新为与控制台左上角品牌 Logo 一致的深炭黑圆角底（`#191c24`）+ 三白一蓝（`#7598ff`）四格图标。
- **桌面快捷方式与安装包图标同步**：更新 `agentdock.svg`、`agentdock.png`（256×256）、多尺寸 `agentdock.ico`（16–256px）及 `agentdock_desktop/app.py` 内置 `_SVG_ICON`，确保 Windows 安装包/快捷方式与 Linux AppImage / 桌面图标完全统一。

---

## v3.2.0

### ✨ 交互式网关控制台、弹簧动效系统与分栏最近调用升级
- **交互式网关拓扑与可旋转光圈（Interactive Gateway）**：
  - 全新浅色高对比网关画布与动态 SVG 贝塞尔路由连线（`#routes`），直观连接左侧平台节点、居中 108 瓣可拖拽旋转的 `MCP` 金属质感虹膜光圈（`.lens`，支持指针惯性拖拽与 `120°` 档位回弹、点击进入网络管理）以及右侧实时工具执行卡；
  - 左侧平台节点展示全部已接入平台及 `隧道` / `直连` 链路标识，点击任意平台可按平台过滤最近调用并高亮对应路由，再次点击恢复全部。
- **服务概览与分栏工作台布局**：
  - 概览页顶部新增快捷操作栏（「复制公网地址」与「接入新平台」），下方调整为「已连接平台」与「最近调用」双栏面板（`.dock-panes`），实时展示最近 4 条工具执行状态与耗时；
  - 移除概览 Hero 内嵌 Base64 大图背景，页面体积大幅瘦身，桌面端左侧边栏与移动端响应式断点的视觉层次更干净统一。
- **弹簧物理动效引擎（Spring Physics Motion）**：
  - 引入基于半隐式欧拉积分的临界阻尼（ζ ≥ 1，无过冲）弹簧系统，驱动导航指示器四边跟随过渡、控件按压缩放反馈、网关光圈旋转以及抽屉面板胶囊态↔全尺寸平滑变形动画（兼容 `prefers-reduced-motion: reduce`）。

---

## v3.1.1

### 🎨 桌面与安装包图标统一 + 中文桌面快捷方式修复
- **统一桌面快捷方式与应用图标**：将 `agentdock.svg`、`agentdock.png`、`agentdock.ico` 及 `_SVG_ICON` 全部更新为与网页端左上角品牌 Logo / Favicon 完全一致的四色方块深靛圆角图标（去除外圈描边，颜色与比例 1:1 对齐）。
- **修复中文 Linux 桌面快捷方式未创建问题**（`agentdock_desktop/app.py`）：新增 `_linux_desktop_dir()` 解析 `~/.config/user-dirs.dirs`（支持 `~/桌面` 等本地化桌面目录），写入后自动标记 GNOME `metadata::trusted` 并刷新图标与桌面数据库缓存。

---

## v3.1.0

### 🎉 AgentDock Desktop 3.1.0 正式版发布
本次更新带来全新的控制台视觉设计、实时网关流水线与链路诊断能力，并完善了跨平台打包与桌面体验。

### ✨ 核心新特性与体验升级
- **全新前端界面重构（Twilight Coast & Platform Passes）**：
  - 概览 Hero 主卡采用夜色灯塔视觉背景（内嵌离线 WebP）与毛玻璃控制按钮，关键指标（已连接平台、公网延迟、已运行、累计调用）分层排布；
  - 平台连接卡片升级为轻盈渐变通行证卡片（`AWS Quick` / `Gemini` / `ChatGPT` 专属渐变与同心波纹），全面适配桌面端与 390px 移动端布局；
  - 顶部导航与页面标题补齐统一线性图标，日志终端新增 `.console` 实时行数统计与搜索优化，补全键盘 `:focus-visible`、隐藏层焦点隔离与 `prefers-reduced-motion` 支持。
- **实时网关运行动画与条件链路诊断**：
  - 实时展示平台调用闭环动画、当前工具调用摘要与二级「历史工具调用记录」抽屉（含成功率、耗时参考条与参数详情）；
  - 链路异常时自动出现诊断提示与二级诊断页，支持一键恢复或一键复制诊断上下文交给 Agent 排查。
- **跨平台 CUA 与 Ubuntu 22.04 / Windows 打包兼容**：
  - Linux AppImage 切换至 `ubuntu-22.04`（glibc 2.35）构建，兼容 Ubuntu 22.04+ 等主流发行版；
  - 修复 PyInstaller `.exe` / `.AppImage` 启动入口导入、Windows 无控制台空流兜底与 AppImage 开机自启路径问题；
  - 修复 Ubuntu Wayland `cua-driver.service` 环境变量时序，支持嵌套 wlroots 合成器自动探测与 Windows `cua-driver.exe` 静默桥接。
- **文档统一**：[README.md](README.md) 统一推荐 Windows 使用 `AgentDock-Setup-x64.exe`、Linux 使用 `AgentDock-x86_64.AppImage` 进行安装与在线更新管理。

---

## v3.1.0-alpha.5

### 🛠 修复打包启动入口
- **修复 PyInstaller 打包产物启动报错**（`agentdock_desktop/__main__.py`）：将相对导入 `from .app import main` 改为绝对导入 `from agentdock_desktop.app import main`，解决 `.exe` 与 `.AppImage` 启动报 `ImportError: attempted relative import with no known parent package` 的问题；
- **Windows 无控制台模式安全兜底**（`agentdock_desktop/app.py`）：当 `console=False` 下 `sys.stdout` / `sys.stderr` 为 `None` 时自动重定向至 `os.devnull`，避免 `argparse` / `print` 抛出 `NoneType` 写入异常；
- **CI 增加打包产物启动冒烟校验**（`.github/workflows/release.yml`）：构建完 PyInstaller 二进制后直接执行 `--help` 验活。

---

## v3.1.0-alpha.4

### 🛠 修复与文档更新
- **Linux AppImage 兼容性增强**：
  - 将 CI Linux 打包环境切换至 `ubuntu-22.04`（glibc 2.35），修复在 Ubuntu 22.04 等发行版上运行报 `GLIBC_2.38 not found` 的问题；
  - 修复在 AppImage 内开启开机自启时，`autostart` 桌面文件错误写入临时挂载路径（`/tmp/.mount_...`）而非外部 `.AppImage` 真实路径的问题。
- **README 安装指南统一**：
  - 统一推荐 Windows 使用 `AgentDock-Setup-x64.exe`、Linux 使用 `AgentDock-x86_64.AppImage` 进行安装与一键在线更新，便于统一管理。

---

## v3.1.0-alpha.3

### ✨ 前端界面视觉重构与交互细节优化
- **概览 Hero 主卡全面升级（Twilight Coast 视觉主题）**：
  - 全新深蓝夜色灯塔视觉背景（内嵌离线 WebP 资源）与毛玻璃控制按钮，主指标（`已连接平台`、`公网延迟`、`已运行`、`累计调用`）改为清晰分层排布，实时网关流水线条与当前工具卡质感更通透；
  - 新增 `1140px / 940px / 700px / 374px` 多端响应式断点，手机端（390px）网格排版与按键触控面积全面适配。
- **平台连接卡片（Platform Passes）焕新**：
  - 将原先深色方砖替换为轻盈通透的渐变通行证卡片（`AWS Quick` / `Gemini` / `ChatGPT` 专属渐变与同心波纹纹理），右上角悬浮状态胶囊与左下角最近活动一目了然。
- **全局配色、导航与可访问性提升**：
  - 页面底色与卡片对比度调优（`#f6f5fa` 柔光浅底 + 纯白浮起卡片），顶部导航栏与各页面标题加入统一线性图标；
  - 补全键盘 `:focus-visible` 焦点环、隐藏抽屉/菜单 `visibility:hidden` 焦点隔离、`aria-current="page"` 及 `prefers-reduced-motion: reduce` 动效降级支持，并修复移动端 Toast 宽度挤压换行问题。
- **日志终端面板升级 & 代码清理**：
  - 新增 `.console` 顶栏实时展示匹配行数统计，日志搜索框升级为 `type="search"`，优化无结果空状态提示与手机端日志换行排版；
  - 修复原 `<style>` 标签内误嵌重复 JS 代码块的问题，`index.html` 结构更干净轻量。

---

## v3.1.0-alpha.2

### 🛠 修复与跨平台兼容（Ubuntu Wayland & Windows Computer Use）
- **Linux / Ubuntu Wayland `cua-driver.service` 修复**（`deploy/cua-driver.service`）：
  - 移除 `WantedBy` 中的 `default.target`，改为 `After=graphical-session.target`、`PartOf=graphical-session.target`、`WantedBy=graphical-session.target`，修复登录早期服务抢跑导致缺少 `DISPLAY` / `WAYLAND_DISPLAY` / `XAUTHORITY` 图形会话环境变量的问题；
  - 新增可选 `EnvironmentFile=-%h/.config/agentdock/env`，支持统一透传 `CUA_*` 配置。
- **嵌套 wlroots 合成器通用适配**（`scripts/server.py`）：
  - 在 Linux 下自动剥离可能继承自 IDE/Electron 宿主的 `NO_AT_BRIDGE`；
  - 启用 `CUA_WAYLAND_NEST=1` 且未指定合成器时，自动按 `labwc` → `sway` → `cage` 探测可用 wlroots 合成器（适配 Ubuntu 22.04 GNOME 42 等无 `winrects@cua` / `libei` 的 Wayland 环境，主桌面保持 Wayland 不变）；
  - 指定独立 `AGENTDOCK_CUA_SOCKET` 时同样支持后台自动拉起 `cua-driver serve --socket ...`。
- **Windows Computer Use 桥接补齐**（`scripts/server.py` + `tests/test_stage1_config.py`）：
  - 新增跨平台 `_find_cua_driver()`，支持 Windows `cua-driver.exe` 标准安装路径自动发现；
  - 子进程传入 `CREATE_NO_WINDOW`，避免 GUI 模式下弹出控制台黑窗；
  - 守护进程未运行时自动回退至后台静默拉起 `cua-driver serve`（覆盖 Windows、macOS 与无 systemd Linux 环境）。

---

## v3.1.0-alpha.1

### ✨ 预览版新特性：实时网关运行动画与链路诊断
- **概览页实时网关流水线**：
  - 左侧采用竖直堆叠的多平台小方格（`AWS Quick` / `Gemini` / `ChatGPT` / `Claude`），支持多平台并发调用同时亮起。
  - 每次真实 MCP 工具调用触发顺时针往返闭环飞梭动画（平台 → `CF` / `MCP` 上缘 → 工具执行卡 → `MCP` 下缘 → 返回原平台），无调用时保持画面干净零驻留。
- **当前工具调用卡与二级历史面板**：
  - 首页仅保留当前/最近 1 条工具执行摘要，点击即可展开「历史工具调用记录」二级抽屉（含调用次数、近期成功率、耗时参考条、平台筛选与参数详情）。
- **条件链路异常提示与二级诊断页**：
  - 链路健康时不显示任何多余提示；仅当本机 MCP 或 Cloudflare 隧道异常时出现单行通俗提示，可展开二级诊断页查看断点定位与可能原因，并选择「自己一键处理/复制命令」或「一键复制诊断上下文交给 Agent」。
- **后端实时工具遥测 (`server.py` + `supervisor.py`)**：
  - `/clients` 与 `/api/status` 新增 `active_calls` 与 `tool_history`（支持 JSONL 历史兜底与 Secret/敏感参数自动脱敏）。

---

## v3.0.0

### 🎉 AgentDock Desktop 3.0 正式版发布
AgentDock Desktop 专为 **ChatGPT / Claude / Gemini / AWS Quick** 等网页端 AI 提供安全受控的本地工作区、终端执行、记忆引擎与公网隧道控制中心。

### ✨ 核心亮点
- **开箱即用桌面安装包与品牌图标**：
  - **Windows 安装程序 (`AgentDock-Setup-x64.exe`)**：标准图形化安装向导（免管理员权限，无 UAC 弹窗），自动创建**桌面图标**与开始菜单快捷方式，自带卸载程序并兼容在线热更新；同时提供 `AgentDock-windows-x64.zip` 便携版。
  - **Linux AppImage (`AgentDock-x86_64.AppImage`)**：单文件即可运行，自动注册桌面快捷方式并支持 Web 一键整包升级；同时提供 `AgentDock-linux-x86_64.tar.gz` 便携版。
- **Web 控制端一键在线更新（免登录零限流）**：
  - 支持静态清单 `latest.json` 与 `releases.atom` 免登录零限流检测，提供「正式版 / 包含测试版」双通道、可选 GitHub 下载加速镜像与 `SHA256SUMS.txt` 校验，支持预编译包、AppImage、Git 源码与 pip 四种部署形态自动更新重启。
- **聚焦网页端 AI 自定义连接器**：
  - 完善 **ChatGPT**、**Claude**、**Gemini 网页版 (`gemini.google.com`)** 与 **AWS Quick** 自定义连接器分步指南；MCP 默认服务名称标准化为 `AgentDock`。
- **桌面快捷方式一键补建**：打包版首次启动自动生成桌面快捷方式，也可在控制台「配置 → 系统」随时一键重建。

---

## v3.0.0-alpha.6

### ✨ 新增与产品化升级
- **正规桌面安装包与桌面快捷方式**：
  - **Windows 安装包 (`AgentDock-Setup-x64.exe`)**：提供标准图形化安装向导（默认免管理员权限安装至用户目录，不弹 UAC，且完美兼容后续 Web 一键更新），自动创建**桌面快捷方式**与开始菜单图标，附带卸载程序；同时保留 `AgentDock-windows-x64.zip` 便携包。
  - **Linux AppImage (`AgentDock-x86_64.AppImage`)**：新增单文件可执行 AppImage（支持 Web 控制端直接替换整包自更新），同时保留 `AgentDock-linux-x86_64.tar.gz`。
  - **统一品牌应用图标 & 一键补建桌面图标**：为 Windows `.exe` / 桌面快捷方式、Linux `.desktop` 与 AppImage 统一配备 256×256 高清图标；打包版首次启动自动生成桌面图标，亦可在控制台「配置 → 系统」随时一键创建桌面快捷方式。
- **零限流静态更新清单 (`latest.json`)**：Release 构建自动生成 `latest.json` 与 `SHA256SUMS.txt` 并附带完整更新日志，控制台升级弹窗可直接展示产品化更新说明。

### 🛠 优化与修复
- 解决未登录用户 / 共享代理出口调用 GitHub REST API 触发 `HTTP Error 403: rate limit exceeded` 的问题，默认走免登录零限流通道（`latest.json` + `releases.atom` + `expanded_assets`）。

---

## v3.0.0-alpha.5

### ✨ 新增与改进
- **免登录零限流更新查询**：接入 `releases.atom` 与 `expanded_assets` 零配额通道，彻底规避 GitHub API 60 次/小时未登录 IP 限流。
- **Web 控制端一键检查与升级**：增加 5 分钟检查缓存与强制刷新，完善控制台版本更新抽屉展示。

---

## v3.0.0-alpha.4

### ✨ 新增与改进
- **Web 控制端一键更新**：支持预编译包、Git 源码与 pip 安装形态的在线检测、SHA256 校验与平滑重启。
- **聚焦网页端 AI 连接器**：精简并移除本地 CLI / IDE MCP 接入指引，完善 **Gemini 网页版 (`gemini.google.com`)** 自定义连接器教程（`Settings → Connected Apps → Custom apps`）。
- **MCP 服务名标准化**：默认服务端名称由 `AgentDock-Ubuntu` 精简为 `AgentDock`。

---

## v3.0.0-alpha.3

### 🛠 安全与打包加固
- 强化控制面 `Host` / `Origin` / IPv6 `[::1]` / `X-AgentDock-CSRF` 校验与日志 Secret 脱敏。
- 修复 Windows PyInstaller 构建与 wheel 非源码安装 `_server` 打包路径问题。
