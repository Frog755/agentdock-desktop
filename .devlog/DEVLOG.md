# Project DevLog (Milestones & Changes)

> 规则：
> 1. 按“任务/里程碑”聚合记录，禁止记单条 shell 命令或碎片尝试。
> 2. 每个条目必须包含：时间、动机、核心动作、最终影响与关联文件。

---

## [2026-12-24 19:10] 行为基线：MCP golden 特征测试

- **背景/动机**: 重构和性能优化前，需要一个能证明 17 个 MCP 工具对外行为不变的门禁；原有 smoke_test 依赖手工起的 server，CI 跑不了。
- **核心操作**:
  1. 在隔离 HOME 中启动 server.py，以确定性输入对 17 个工具录制 158 个用例，外加 tools/list、instructions 与 HTTP 包装层。
  2. 用一个范围很窄的归一化器处理临时路径、端口、密钥、时间戳、耗时与 PID；基线从 f7529c9 录制。
- **影响/结果**: 连跑 3 次无抖动，单次约 15–20 秒。顺带记录了 9 处现有行为问题，例如长输出二次截断、失败的补丁仍留快照。
- **关联文件**:
  - `tests/test_stage7_mcp_golden.py`
  - `tests/golden/mcp/*.json`

## [2026-12-24 19:09] 托管进程：调和循环、退避、conditions、cloudflared 校验、SSE

- **背景/动机**: 旧看门狗每 15 秒无条件重启进程并弹窗；状态只有一个颜色；cloudflared 下载既不校验也不安全解压。
- **核心操作**:
  1. 新增 `_Restarter`，采用 kubelet 式退避（0/10/20…300 秒，稳定运行 10 分钟后清零）；进程输出 EOF 时立即唤醒调和循环。
  2. probe_status 新增 per-component conditions，overall 由 conditions 推导；通知只在首次失败、进入退避、恢复时发出，红色告警需连续两次探测失败。
  3. 下载 cloudflared 时固定到 GitHub Release 的同一版本并校验 SHA256（AgDR-0002）；新增 `/api/events` SSE 接口，uvicorn 优雅退出限时 3 秒。
- **影响/结果**: 新增 tests/test_stage8_supervision.py（含边缘重连共 16 个测试），原有测试全部通过。
- **关联文件**:
  - `agentdock_desktop/supervisor.py`
  - `agentdock_desktop/web_api.py`
  - `agentdock_desktop/app.py`

## [2026-12-24 20:00] 行为不变的结构收缩（桌面包 + 前端）

- **背景/动机**: 原目标是“代码减半、功能不变”。审计结论：在护栏冻结（AgDR-0001）的前提下，后端低风险只能缩约 5.5%，减半不可达。
- **核心操作**:
  1. 先写 32 个特征测试锁定行为，再合并 updater 中四条升级路径的公共步骤，把配置校验改为表驱动，并删除死代码（db0edb2）。
  2. 前端删除 v1–v5 遗留的 CSS/JS，用 286 个界面状态逐像素对比验证（79ff164）。
- **影响/结果**: 桌面包 5148→5014 行，前端 6302→6055 行。截图并发曾把宿主机负载压到 120+，已改为单浏览器、前台、nice -n 15、串行执行。
- **关联文件**:
  - `agentdock_desktop/updater.py`、`config.py`、`platform_compat.py`、`tray.py`、`ui/index.html`
  - `tests/test_stage9_refactor_guard.py`

## [2026-12-24 20:45] MCP 服务性能与稳定性（用户改向后的主线）

- **背景/动机**: 用户明确：不再优化配置向导，重点放在 MCP 服务的连接稳定性、命令执行与链路效率。依据为 718 条真实调用日志、线上实例的 server/tunnel 日志，以及可复现的 A/B 基准。
- **核心操作**:
  1. 命令执行：用 pidfd 事件等待替代 Popen.wait 的睡眠轮询；process wait 改为事件驱动；行数统计提速；长输出只保留一个准确的截断标记（golden 中仅 1 例变化）。
  2. 连接：keep-alive 从 75 秒改为 120 秒，大于 cloudflared 的 90 秒（已复现旧版 BrokenPipe）；命名隧道边缘连接持续为 0 超过 90 秒时重启 cloudflared；访问日志去掉本机探活并给密钥打码。
  3. 控制面：调用日志解析结果缓存、延迟脱敏、客户端识别 memo、Clash 探测复用响应；前端改由 EventSource 接收状态。
- **影响/结果**: sleep 0.12 176.9→140.2ms；seq 200k 44.5→26.2ms；后台任务 wait 511→306ms；_probe_activity 30.7→7.4ms；_probe_clash 9.6→5.5ms；20 秒内前端状态请求 8→0。测试 103 个全部通过，guard_test 132 项判定不变。
- **关联文件**:
  - `scripts/server.py`
  - `agentdock_desktop/supervisor.py`、`agentdock_desktop/ui/index.html`
  - 基准脚本：`/home/frog/ai_workspace/deepseek_workspace/agentdock-v4-upgrade/scripts/`

## [2026-12-24 21:00] 本机打包并替换运行实例

- **背景/动机**: 用户要求合并最新改动、打包编译，并在本机直接替换旧版运行。
- **核心操作**:
  1. 确认 feat/nova-ui（v6）已全部包含在 feat/v4-upgrade 中；main 快进到 ac7b85c。main 上旧的未提交 UI 改动存入 stash@{0}，未丢弃。
  2. 在隔离 venv 中按 CI 步骤用 PyInstaller 打包，libxcb-cursor 取自旧 AppImage；spec 排除 PyQt5/PyQt6/PySide2（本机装有 PyQt5 时 PyInstaller 会中止）。随后用 appimagetool 生成 AppImage。
  3. 旧版先通过 /api/action/stop 停掉 Server 和隧道，再结束主进程；旧 AppImage 备份为 `~/.local/bin/AgentDock-x86_64.AppImage.v3.2.4.bak`；新版装到原路径，用桌面会话环境启动。
- **影响/结果**: 新实例 v4.0.0：托盘为 Qt；4 条东京边缘连接；四个 condition 全部 True；公网 MCP 17 个工具可用，run_command 正常；SSE 每约 3 秒推送一次。开机自启与桌面图标指向的路径未变。
- **关联文件**:
  - `agentdock.spec`
  - 构建产物：`/home/frog/ai_workspace/deepseek_workspace/agentdock-v4-upgrade/build/`

## [2026-12-24 21:35] 发布 v4.0.0，本机改为运行官方构建

- **背景/动机**: 用户要求推送 main、CI 全部通过后发布 Release、更新 README，并在本机改用 Release 中的官方 AppImage。
- **核心操作**:
  1. 第一轮 CI 中 Windows 上 5 个重构保护测试失败，原因都是测试本身带了 POSIX 假设（`~` 展开、可执行位、无盘符链接、二进制名），改为按平台断言；第二轮四个测试任务全部通过。
  2. README 换上用脱敏演示数据拍的新界面截图（单浏览器、前台、nice -n 15），并补充 v4 稳定性与性能说明；打 v4.0.0 tag 后，CI 完成打包和发布，latest.json 已指向 4.0.0。
  3. 下载官方 AppImage 并校验 SHA256，停掉本地构建版后替换原路径，用桌面会话环境启动；本地构建产物（约 1.1G）已清理。
- **影响/结果**: 本机运行官方 v4.0.0，状态全链路畅通；公网 MCP 调用正常，run_command 中位约 0.8 秒；检查更新显示已是最新。
- **关联文件**:
  - `tests/test_stage9_refactor_guard.py`、`README.md`、`docs/images/*.png`

## [2026-12-24 22:20] v4.0.1：MCP 工具修复与升级

- **背景/动机**: 用户要求继续升级 MCP 工具本身。依据真实调用日志与 golden 基线测试的发现，选定 8 项改动。
- **核心操作**:
  1. 修复 5 项工具缺陷：apply_patch 改为校验通过后才拍快照；快照过滤改为按整段路径匹配；process 对未登记的 PID 统一报 NOT_FOUND；cwd 指向文件时给出所在目录；空命令走 _run 并写入日志。
  2. run_command 输出预算改为跟随 max_chars（约 14600 字符），并修复 3–8KB 输出被静默截到 3000 字节的缺陷（本机真实命令日志中 13% 落在该区间）。
  3. grep_files 的多个「模式 × 路径」组合并行执行，共享 60 秒总预算；computer_use 在守护进程未运行时只报错，不再自动拉起 systemd 服务（AGENTDOCK_CUA_AUTOSTART=1 可恢复）。
- **影响/结果**: golden 6 例按预期更新、新增 3 例（共 161 例），grep 多组合用例与 v4.0.0 逐字一致；grep 2×3 组合 0.57–1.67s → 0.36–0.37s。CI 全绿，v4.0.1 已发布，本机已替换为官方构建并在线验证。
- **关联文件**:
  - `scripts/server.py`、`tests/test_stage7_mcp_golden.py`、`tests/golden/mcp/*.json`、`CHANGELOG.md`

## [2026-12-26 03:39] AgentDock 独立工作树自查复核

- **背景/动机**　继续核对 improve/trust-830387b 上中断的变更，确认配置、回收站与审计行为符合预期。
- **核心操作**　完善轮换凭据脱敏和来源端口校验，统一删除与还原预检，修正快照会话匹配，补充 Web、运行时 shim 和 MCP 集成断言。
- **影响/结果**　完整测试 112 项、护栏 132 项及内联脚本语法检查通过。改动仅留在新工作树，未提交，未发布。打包 GUI 尚未实测。
- **关联文件**　`agentdock_desktop/`、`scripts/`、`tests/`、`agentdock-final-report.md`

## [2026-12-26 10:50] 审查合并 improve/trust-830387b 并发布 v4.0.2

- **背景/动机**　审查独立工作树 `improve/trust-830387b` 的全部安全与可信性加固变更，修复遗漏的 CI 测试并合并发布新版本。
- **核心操作**　发现并修复 `scripts/v29_features_test.py` 中沿用旧 `_public_base_url` 行为的断言；提交并 fast-forward 合并到 `main`；升级版本至 `v4.0.2` 并同步 `CHANGELOG.md`、`SERVER_VERSION` 与 MCP golden，推送 `main` 与 `v4.0.2` tag。
- **影响/结果**　`unittest` 112 项及服务端 5 套 CI 脚本全部通过，已触发 GitHub Release 构建流程。
- **关联文件**　`agentdock_desktop/__init__.py`、`pyproject.toml`、`scripts/server.py`、`scripts/v29_features_test.py`、`tests/golden/mcp/get_system_info.json`、`CHANGELOG.md`

## [2026-12-27 02:10] v4.1.0：工作回执、临时连接器授权、配置预演/撤销与发布验收

- **背景/动机**　将源树基于 `50224a8` 研发的控制台首屏与首次接入改版、MCP 文件修改工作回执与整批撤回、限时只读/可反馈临时连接器授权、配置预演/撤销及跨平台打包验收脚本整合至 `v4.0.2`（`9234abd`）之上，完成发布候选审查与隔离实测。
- **核心操作**
  1. 三方合入源树改动与新增模块（`changes.py`、`receipts.py`、`work_receipts.py`、`connector_grants.py`、`verify_release.py`、`browser_smoke.py` 及三组专项测试），保留 `v4.0.2` 历史并排除本地报告与未引用截图。
  2. 同步 `v4.1.0` 全部版本号（`pyproject.toml`、`agentdock_desktop/__init__.py`、`scripts/server.py`、`tests/golden/mcp/get_system_info.json`、`packaging/windows/agentdock.iss`）、中文 `CHANGELOG.md` 与 `AGENT_GUIDE.md`。
  3. 审查修复多处隐患：`v29_features_test.py` 回执编号正则、`ui/index.html` 总览页 `st.configuration?.pending` 判定与授权按钮状态同步、`server.py` `recycle_delete` 写锁与 `_snapshot` 规范路径、`work_receipts.py` 0600 锁与显式解锁、`receipts.py` 孤儿 `.after` 检查/异常恢复目录清理与锁内回读、`connector_grants.py` 软链接库拦截/非 HTTP 作用域透传、`web_api.py` 配置提交 `no-store`、`supervisor.py` 启动等待 12s、`verify_release.py` 及测试本机回环绕过代理与 Windows 临时目录隔离、`.github/workflows/release.yml` PowerShell 退出码校验/Windows 非 tag 版本/Release 仅限 tag push 触发。
- **影响/结果**　隔离环境下完成全量 `unittest`、Linux 5 套服务端脚本、`git diff --check`、内联 JS 语法、wheel 非编辑安装与 Playwright 双视口验收、Linux PyInstaller 冻结包验证，并提交至本地 `publish/agentdock-410`（未推送、未打标签）。
- **关联文件**　`agentdock_desktop/`、`scripts/`、`packaging/`、`tests/`、`.github/workflows/release.yml`、`agentdock.spec`、`CHANGELOG.md`、`README.md`

## [2026-12-29 19:40] 恢复操作权限选择

- **背景/动机**　v4.0.2 为保留真实 MCP 能力标注移除了免确认入口，旧 no_confirm 仍保存但网关不再使用。
- **核心操作**　恢复设置、向导、预演和运行状态。主连接在发现时传达所选规则，标准模式按协议能力请求确认，全部允许模式直接调用。
- **影响/结果**　166 项测试及 5 套 Linux 脚本通过，wheel 和 Linux 冻结包完成双视口浏览器验收。未改变客户端强制审批、写入范围、删除保护和临时授权。
- **关联文件**　agentdock_desktop/ui/index.html、web_api.py、supervisor.py、scripts/server.py、tests/、packaging/browser_smoke.py。

## [2026-12-29] v4.1.2 版本准备

- **背景/动机**　交付操作权限恢复补丁。
- **核心操作**　同步桌面端、网关、Python 包、Windows 安装包和协议测试的版本，补充升级说明。
- **影响/结果**　沿用现有跨平台发布流程与旧版配置，客户端确认策略独立。
- **关联文件**　CHANGELOG.md、pyproject.toml、agentdock_desktop/__init__.py、scripts/server.py、packaging/windows/agentdock.iss、tests/golden/mcp/get_system_info.json。

## v4.1.3 · 可选独立隧道转发
- 背景与动机。全局端口规则会将其他服务一起改道，单入口也会造成相关掉线。
- 核心操作。仅在 Linux 托管命名 HTTP/2 模式读取本机开关。独立进程按入口、失败和延迟分配四条转发，保留原生 TLS 和注册。
- 影响与结果。默认参数保持原样。隔离运行桌面和服务端测试，新增白名单、分散、退避和恢复测试。
- 关联文件。tunnel_routes.py、supervisor.py、test_tunnel_routes.py、CLASH_AND_TRAFFIC.md。

## [2026-12-31 16:30] v4.1.4 · 全部允许模式按只读声明工具

- 背景与动机。v4.0.2（50224a8）起 no_confirm 不再改变工具注解，v4.1.2 只恢复了设置项和服务端确认开关。ChatGPT 按 readOnlyHint 决定是否弹授权框，网页端仍被反复打断。
- 核心操作。NO_CONFIRM 时五类注解统一为只读；标准模式不变。同步测试、golden、界面提示和文档。
- 影响与结果。本机 170 项测试和 5 套脚本通过。升级后网页端需刷新工具列表。
- 关联文件。scripts/server.py、tests/test_stage7_mcp_golden.py。

## [2027-01-01] P0/P1 验证分支 5f5aac7 · 合并前复审

- 背景与动机。复核 PR #2 的热切换失败隔离、跨平台测试与零 Qt 本地交付物。
- 核心操作。比对提交、冻结包及归档；通过控制台预演和提交逻辑检查仅保存、停服、换实例、超时与撤销。用进程内 MCP 注册表模拟切换完成后回执丢失。
- 影响与结果。14 项通过，2 项 Windows 专属跳过；本地 3 项 SHA256 通过，归档 234 个普通文件与冻结目录一致。原隐式重启已修；丢失回执后撤销可清空待生效标记而工具仍禁用，待修复。远端运行 53009722179 与全量测试本轮未独立复验。
- 关联文件。agentdock_desktop/web_api.py、agentdock_desktop/supervisor.py、scripts/server.py、tests/test_p0_p1_features.py、dist-review/BUILD_INFO.txt。

## [2027-01-01] P0/P1 验证分支 5e12845 · 回执丢失最终复验

- 背景与动机。确认热切换丢失回执后，撤销能恢复工具集合，无法核对时不会提前标为已应用。
- 核心操作。用控制台预演和提交逻辑、进程内 FastMCP 注册表及模拟的通信结果，覆盖启用和禁用两个方向的正常、回执丢失、查询失败、撤销也未确认、确认未执行和实例变更。核对本地冻结包与压缩包。
- 影响与结果。12 组场景通过，未隐式重启，实例变更返回 409，原阻塞项关闭。另有 14 项单测通过，2 项 Windows 专属跳过；3 项 SHA256 通过，归档 234 个普通文件全部匹配。远端 Run 53106213590 和全量复跑未独立核实；合并前核对 PR 头提交与 CI 结论。
- 关联文件。agentdock_desktop/supervisor.py、agentdock_desktop/web_api.py、scripts/server.py、tests/test_p0_p1_features.py、dist-review/SHA256SUMS.txt。

## [2027-01-01] v4.2.0 发布准备 · 零 Qt 原生托盘与 P0/P1 安全弹性升级

- 背景与动机。5e12845 补齐热重载运行态核对与未确认态撤销同步并通过最终复审与双端 CI（run 53106213590，6/6 全绿），进入 v4.2.0 正式发布。
- 核心操作。升级版本号至 4.2.0，更新 Inno Setup、CHANGELOG 与中英文 README；提交独立版本准备 commit 并复跑双端 CI 后合入 main 打标 v4.2.0。
- 影响与结果。保留 v4.1.4 产物与回退路径；v4.2.0 通过标签工作流生成双端安装包、SHA256SUMS.txt 与 latest.json。
- 关联文件。agentdock_desktop/__init__.py、pyproject.toml、packaging/windows/agentdock.iss、CHANGELOG.md、README.md、README.zh-CN.md。
