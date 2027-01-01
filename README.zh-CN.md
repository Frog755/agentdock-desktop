<div align="center">

# AgentDock Desktop

**跨平台本地 MCP 桌面控制中心 · 初次配置向导 · Cloudflare 公网隧道与看门狗**

[English](README.md) | **简体中文**

[![Release](https://img.shields.io/github/v/release/Frog755/agentdock-desktop?include_prereleases&style=flat-square&color=6366f1)](https://github.com/Frog755/agentdock-desktop/releases)
[![Build & Test](https://img.shields.io/github/actions/workflow/status/Frog755/agentdock-desktop/release.yml?style=flat-square&label=CI%20%2F%20Build)](https://github.com/Frog755/agentdock-desktop/actions/workflows/release.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-38bdf8?style=flat-square)](#快速开始统一推荐-exe--appimage-安装)
[![Python](https://img.shields.io/badge/python-3.10%2B-1fa463?style=flat-square)](#%E4%BB%93%E5%BA%93%E7%BB%93%E6%9E%84%E4%B8%8E%E5%BC%80%E5%8F%91%E6%9E%84%E5%BB%BA)
[![License: MIT](https://img.shields.io/badge/license-MIT-black?style=flat-square)](LICENSE)

让 **ChatGPT / Claude / Gemini / AWS Quick** 等网页端 AI，通过统一且安全受控的 **MCP（Model Context Protocol）** 网关直接操控你的 Windows / Linux 开发环境。

[界面预览](#%E7%95%8C%E9%9D%A2%E9%A2%84%E8%A7%88) · [快速开始](#快速开始统一推荐-exe--appimage-安装) · [AI 辅助部署](#ai-%E8%BE%85%E5%8A%A9%E9%83%A8%E7%BD%B2-agentdock-desktop-%E6%8F%90%E7%A4%BA%E8%AF%8D) · [安全机制](#%E6%A0%B8%E5%BF%83%E7%89%B9%E6%80%A7%E4%B8%8E%E5%AE%89%E5%85%A8%E6%8A%A4%E6%A0%8F) · [MCP 工具清单](#%E5%86%85%E7%BD%AE-mcp-%E5%B7%A5%E5%85%B7%E4%B8%80%E8%A7%8818-%E4%B8%AA)

</div>

---

## 架构总览

AgentDock Desktop 采用 **「轻量系统托盘 + 本地 Web 控制面」** 架构：本地控制台严格绑定在 `127.0.0.1:18322` 并校验 `Host` 与 `Origin`，绝不暴露到公网；外部 AI 平台只通过带高强度 `SECRET` 路径隔离的 Cloudflare Tunnel 访问本机 MCP Server。

```mermaid
flowchart LR
  subgraph Cloud["网页端 AI 平台（自定义连接器）"]
    WebAI["ChatGPT · Claude · Gemini · AWS Quick"]
  end

  subgraph Edge["公网加密隧道（可选 Clash 出口切换）"]
    CF["Cloudflare Tunnel<br/>Quick / Named Token / config.yml"]
  end

  subgraph Host["本机 AgentDock Desktop（Windows / Linux）"]
    MCP["FastMCP Server<br/>127.0.0.1:8322/&lt;SECRET&gt;/mcp"]
    Guard["安全护栏 · 回收站 · 写白名单 · 快照回滚"]
    Ctrl["本地控制中心（仅本机）<br/>http://127.0.0.1:18322<br/>支持 Web 一键在线更新"]
    Tray["原生系统托盘（Win32 ctypes / Linux D-Bus SNI · 零 Qt）<br/>绿/黄/红状态灯 · 自愈看门狗"]
  end

  WebAI -->|"HTTPS /<SECRET>/mcp"| CF --> MCP
  MCP --> Guard
  Tray <--> Ctrl
  Ctrl -->|"进程托管 / systemd / 日志 / 节点切换"| MCP
  Ctrl -->|"状态探活 / 重连"| CF
```

---

## 界面预览

> 控制台前端是单个 HTML 文件，字体与矢量图标都已内嵌，离线也能秒开。状态由 `/api/events` 服务器推送实时刷新；首次运行进入 4 步配置向导。以下截图均使用脱敏演示数据。

### 1. 概览仪表盘与 4 步初次配置向导

| 总览（实时渲染的 Dock：AI 平台 / MCP 网关 / 公网隧道 / 安全护栏 · 工具调用动态） | 初次配置向导（环境体检 · Secret · 工作区与护栏 · 公网隧道） |
| :---: | :---: |
| ![AgentDock Overview](docs/images/overview.png) | ![AgentDock Wizard](docs/images/wizard.png) |

### 2. 平台接入、服务网络与分类设置

| 接入管理（公网地址脱敏显隐 · 已连接平台识别 · 4 大网页端 AI 连接器教程） | 服务与网络（MCP 服务 · 隧道边缘连接 · 自愈看门狗 · Clash 节点切换） |
| :---: | :---: |
| ![AgentDock Connect](docs/images/connect.png) | ![AgentDock Network](docs/images/network.png) |

<details>
<summary>展开查看：系统设置（连接与访问 / 安全与权限 / 应用与更新 / 高级与维护，底部统一保存）</summary>

![AgentDock Settings](docs/images/settings.png)

</details>

---

## 网页端 AI 接入说明（自定义连接器）

AgentDock 专为 **网页端 AI** 赋予本机文件、终端与记忆操作能力（本地 CLI / IDE 工具本身已具备本地文件访问能力，无需重复接入）：

- **ChatGPT 网页端**：`Settings → Apps / Connectors → Advanced → Developer Mode` → `Create`，填入公网 MCP URL，Authentication 选 `No authentication`。
- **Claude 网页端（claude.ai）**：`Settings → Connectors → Add custom connector`，填入公网 MCP URL，OAuth 留空保存。
- **Gemini 网页端（gemini.google.com）**：确保已开启 **Gemini 应用活动记录（Keep Activity）** 与公网隧道 → `Settings → Connected Apps → Custom apps → Add a custom app`，填入公网 MCP URL（Streamable HTTP）并保存，对话中输入 `@AgentDock` 即可调用。
- **AWS Quick 网页端**：`Integrations / Connectors` → 新建 `MCP` 自定义连接器，填入公网 MCP URL，鉴权选「无」。

---

### 只邀请对方审阅文件

在桌面进程托管模式下，打开 **系统设置 → 连接器授权 → 创建临时连接器**。每个客户端单独创建一个链接。选择只读或可反馈，再选有效期和 UTF-8 文本。核对文件名后复制地址，关闭对话框后无法再次查看。公网客户端需要已就绪的隧道。

- 一份授权可分享 1–20 份文本副本，合计不超过 512 KiB。对方可列出和分页阅读副本，可反馈模式还可提交 20 条纯文本意见。每个链接最多调用 1000 次。请自行检查文件内容是否含有私密信息。
- 分享后本机文件的后续变化不会同步。打开“刷新授权与反馈”查看调用次数、最近使用时间和意见。撤销后新请求失效，副本和反馈从授权库移除。过期后立即停止访问，下次创建或管理授权时清理过期记录。已读出的内容无法收回。
- 链接本身就是访问凭据。完整地址仍能调用原有工具，适合可信客户端。临时链接独立于完整地址，轮换主密钥时请另行撤销不再需要的临时授权。

### 修改设置与核对运行状态

保存前可核对更改项、应用时机和将随重启一起生效的旧设置。仅保存后可在系统设置里选择“重启并应用”。同一次桌面会话内，下次保存前可以预演并撤销上一次普通设置变更。变更访问密钥、隧道令牌和首次配置不保留可撤销副本。配置版本只在本次桌面进程内有效。控制台端口需要重启桌面应用。

## 快速开始（统一推荐 `.exe` / `.AppImage` 安装）

为了方便版本管理、桌面图标创建以及后续 **Web 控制台一键在线更新**，推荐在 Windows 与 Linux 上统一使用标准安装包 / 单文件镜像（无需配置 Python 环境）：

前往 [Releases 页面](https://github.com/Frog755/agentdock-desktop/releases) 下载对应平台文件：

| 平台 | 推荐统一安装方式 | 说明 |
|---|---|---|
| **Windows (x64)** | **`AgentDock-Setup-x64.exe`** | 标准图形化安装向导（免管理员权限，无 UAC 弹窗），自动创建**桌面图标**、开始菜单快捷方式与卸载程序，支持 Web 一键在线热更新 |
| **Linux (x86_64)** | **`AgentDock-x86_64.AppImage`** | 单文件即可运行：`chmod +x AgentDock-x86_64.AppImage && ./AgentDock-x86_64.AppImage`，首次启动自动注册应用菜单与桌面快捷方式，支持 Web 一键整包升级 |

> **Windows 首次运行提示**：未签名安装包若触发 Windows SmartScreen 拦截，点击「更多信息 → 仍要运行」即可。

<details>
<summary>其他方式：便携压缩包 / 源码开发运行</summary>

* **便携压缩包**：Releases 页面同时提供 `AgentDock-windows-x64.zip` 与 `AgentDock-linux-x86_64.tar.gz`，解压后直接运行其中的 `AgentDock.exe` / `AgentDock` 即可（仅推荐无安装权限或自定义目录调试时使用）。
* **源码运行（二次开发）**：

```bash
git clone https://github.com/Frog755/agentdock-desktop.git
cd agentdock-desktop

python -m venv .venv

# Linux / macOS:
.venv/bin/pip install -e .
.venv/bin/python -m agentdock_desktop

# Windows PowerShell:
# .venv\Scripts\pip install -e .
# .venv\Scripts\python -m agentdock_desktop
```

</details>

#### 常用命令行参数

| 参数 | 说明 |
|---|---|
| `--no-open` | 仅后台启动服务与系统托盘，不自动弹出浏览器窗口 |
| `--no-tray` | 无头模式运行（仅启动 `127.0.0.1:18322` Web 控制台与托管进程） |
| `--install-desktop` | 自动创建桌面与应用菜单快捷方式（Windows 与 Linux 通用） |

---

## AI 辅助部署 AgentDock Desktop 提示词

如果你手头正在使用本地 AI 编程助手，可直接复制下面的提示词，让它自动从 GitHub Releases 下载官方 **`AgentDock-Setup-x64.exe`**（Windows）或 **`AgentDock-x86_64.AppImage`**（Linux）完成统一安装与启动：

```text
请帮我从 GitHub Releases 自动下载并部署最新版 AgentDock Desktop（统一使用官方安装包，不要拉源码跑 venv）：
1. 检查当前操作系统（Windows x64 或 Linux x86_64）。
2. 查询仓库 Frog755/agentdock-desktop 的最新 Release 并校验 SHA256SUMS.txt：
   - Windows x64：下载 `AgentDock-Setup-x64.exe` 并静默安装（`/VERYSILENT /NORESTART` 或引导安装向导）
   - Linux x86_64：下载 `AgentDock-x86_64.AppImage` 到 `~/.local/bin/AgentDock-x86_64.AppImage` 并 `chmod +x`
3. 后台启动 AgentDock（Linux 可加 `--no-open`，首次启动会自动注册桌面快捷方式），等待本地控制面 `http://127.0.0.1:18322/api/health` 返回 `{"ok": true}`。
4. 完成后向我汇报：安装路径、进程启动状态，并提示我打开 http://127.0.0.1:18322/（若尚未初始化可按 4 步向导完成配置）。
```

<details>
<summary>展开查看：开发者源码部署提示词</summary>

```text
请帮我在当前电脑拉取源码并启动 AgentDock Desktop 开发环境：
1. 检查 git、python（要求 >=3.10）和当前操作系统（Windows 或 Linux）。
2. 将仓库 https://github.com/Frog755/agentdock-desktop.git 克隆到工作目录（若已存在则 git pull 更新到最新 main）。
3. 创建虚拟环境 .venv，安装依赖：pip install -e ".[dev]"。
4. 运行单元测试验证环境：python -m unittest discover -v。
5. 后台启动 `python -m agentdock_desktop --no-open`，确认 `http://127.0.0.1:18322/api/health` 返回 `{"ok": true}`。
```

</details>

---

## 核心特性与安全护栏

- **v4 链路稳定性与执行效率**（详见 [CHANGELOG](CHANGELOG.md)）
  - **连接不再意外断开**：服务端空闲连接保持 120 秒，长于 cloudflared 默认 90 秒的源站连接复用时间，避免复用连接时 POST 请求随机返回 502。命名隧道的边缘连接持续 90 秒为 0 时，自动重启 cloudflared。
  - **故障自愈且不打扰**：进程退出后按 0/10/20/40…300 秒指数退避重启；同一次故障只通知首次、进入退避与恢复三次。`/api/status` 新增 `conditions` 字段，逐项给出 Server、隧道、公网、Clash 的状态、原因和开始时间。
  - **命令执行更快、反馈更准**：Linux 下通过 pidfd 事件等待命令结束，`process wait` 在任务退出时立即返回；长输出只保留一个准确的截断说明，标明省略了多少行、多少字节。
  - **控制面更省**：控制台改为 SSE 推送状态；状态探测缓存调用日志，耗时约为原来的四分之一；本机探活不再写访问日志，日志里的密钥一律打码。
- **开箱即用 4 步向导**
  1. **环境体检**：自动识别 Windows / Linux、检测端口占用，支持在面板内**一键下载安装官方 `cloudflared`**。
  2. **Secret 自由选择**：支持一键生成 **28 位高强度随机密钥**，也支持输入**自定义固定密钥**（带实时强度评估与风险提示），方便多平台长期复用固定 URL。
  3. **工作区与审批策略**：可视化设定默认工作区与允许写入根目录（`AGENTDOCK_ROOTS`），在「系统设置 → 安全与权限 → 操作权限」选择「标准分级确认」（默认）或「全部允许（读写）」，保存并重启服务，然后刷新网页端连接器。后者把全部工具按只读声明（`readOnlyHint`），网页端无需逐次授权即可读写、执行命令，仅用于可信连接。两种模式都保留写入目录和删除保护。
  4. **公网隧道与代理容灾**：同时支持零配置 `trycloudflare.com` 临时隧道、Cloudflare `Tunnel Token`、读取已有 `~/.cloudflared/config.yml` 以及仅本机模式；自动探测本地 Clash / Mihomo（HTTP API 或 Linux Unix Socket），支持在线切换出口节点。
- **多层安全防护体系**
  - **控制面隔离**：Web 控制中心固定监听 `127.0.0.1:18322`，经 `LocalhostSecurityMiddleware` 校验 `Host` 与 `Origin`，防 DNS Rebinding 与跨站请求，且不通过隧道暴露。
  - **路径、敏感读保护与双向隐私脱敏**：默认拦截 `.env`、SSH 私钥、`.pem`/`.key` 等敏感凭据文件的读取与检索（保留 `.env.example` 等模板并支持白名单放行）；可选开启双向隐私脱敏，出站自动替换为内存占位符，入站写入安全还原（占位符失效时 fail-closed 中止写入）。所有写/改/删仍严格限制在 `AGENTDOCK_ROOTS` 白名单内，`strict` 模式下拦截硬删除并改走回收站与快照回滚。
  - **工具热切换与跨平台弹性加固**：设置页支持热切换单个 MCP 工具开关（无需重启网关与更换临时隧道域名），内置运行态核对且失败绝不隐式重启；公网探活自动识别 Clash/Mihomo FakeIP（`198.18.0.0/15`）并走 DoH + 直连 TLS SNI 探测；Windows 托管子进程绑定原生 Job Object，父进程退出自动清理孙进程而 `run_background` 后台任务跨重启存活。
  - **可选内核沙箱（Linux）**：支持 `AGENTDOCK_SANDBOX=bwrap`（Bubblewrap）挂载根目录只读、仅允许白名单目录写入。
  - **零 Qt 原生托盘与 Web 一键更新**：Windows 原生 Win32（`ctypes`）与 Linux 原生 D-Bus SNI（`jeepney`）彻底移除 Qt 打包依赖，安装包瘦身过半。Linux 下可自动接管已有 `systemd --user` 单元；控制台支持检查 GitHub Releases、校验 `SHA256SUMS.txt` 并一键在线升级重启（预编译包、AppImage、Git 源码、pip 安装均支持）；`cloudflared` 一键安装同样校验官方 SHA256。

---

## 内置 MCP 工具一览（18 个）

| 分类 | 工具名 | 核心能力 |
|---|---|---|
| **命令与进程** | `run_command` | 跨平台执行命令（Linux Bash / Windows PowerShell），支持批量命令、超长自动转后台、执行槽并发控制与输出头尾截断 |
| | `run_background` | 独立会话启动长任务并落盘后台日志，不阻塞主命令通道 |
| | `process` | 后台进程管理：`list` / `tail` / `wait` / `kill`（跨 Restart 可追踪） |
| | `ssh_x5` | 可选通过环境变量/凭据文件托管密码的受控 SSH 执行通道 |
| **文件与代码** | `read_file` | 流式读取带行号，支持单/多文件批量、行范围分页、大文件大纲及 `.pdf` / `.docx` / `.xlsx` 原生解析 |
| | `write_file` | 新建/覆盖/追加写入，写白名单校验 + 覆盖前自动快照 |
| | `edit_file` | 精确字符串替换与多文件原子批量编辑，失败提示最相似片段 |
| | `apply_patch` | 应用统一 diff 补丁，先校验后写入，拒绝目录逃逸与删除文件补丁 |
| | `list_dir` | 目录列举，支持多目录与递归深度控制 |
| | `search_files` | 按文件名正则快速检索，自动跳过 `.git` / `node_modules` / `.venv` |
| | `grep_files` | 基于 ripgrep 的多模式内容搜索（缺 `rg` 时自动回退纯 Python） |
| | `code_diagnostics` | 只读代码静态诊断（`tsc` / `eslint` / `ruff` / `go vet` / `cargo check`），显式报告失败与缺失检测器 |
| **安全与恢复** | `recycle_delete` | 唯一删除通道（移入系统回收站），并支持 `snapshots` 查看与 `rollback` 批次一键回滚 |
| | `git_restore` | 恢复 Git 已跟踪文件前自动打包备份到 `.agentdock-backup/` |
| **系统与记忆** | `get_system_info` | 一次性返回系统环境、工具版本、白名单、护栏模式与共享记忆索引 |
| | `memory` | 跨平台共享本机记忆引擎（`index` / `get` / `search` / `inbox` / `upsert` / `consolidate` / `archive`），内置明文凭证拦截 |
| | `view_image` | 查看图片（超限自动降采样），Linux 下支持直接采集剪贴板与屏幕截图 |
| | `computer_use` | 受控桌面 GUI 自动化桥接（需显式配置开启） |

---

## 仓库结构与开发构建

```text
agentdock-desktop/
├── agentdock_desktop/
│   ├── __main__.py         # 模块入口（python -m agentdock_desktop）
│   ├── app.py              # 单实例探测、控制面服务器与托盘生命周期编排
│   ├── config.py           # 跨平台配置存储、Secret 强度评估与 cloudflared 配置发现
│   ├── platform_compat.py  # Windows / Linux 进程树、Shell、自启与 cloudflared 下载适配
│   ├── supervisor.py       # 进程托管调和循环（指数退避 · conditions · 边缘断连自愈）、公网探活与 Clash 联动
│   ├── tray.py             # 原生 Win32 ctypes / Linux D-Bus SNI 托盘控制与智能浏览器窗口路由
│   ├── tray_win32.py       # 纯标准库 64 位 Win32 Shell_NotifyIconW 托盘后端
│   ├── tray_linux_sni.py   # 纯 Python jeepney D-Bus StatusNotifierItem (SNI) 托盘后端
│   ├── net_probe.py        # FakeIP 识别、DoH + 直连 TLS SNI 探活与取消风暴检测器
│   ├── updater.py          # 跨平台版本检查、SHA256 校验与一键自更新编排
│   ├── web_api.py          # 本地控制面 Starlette API、/api/events SSE 推送、热重载核对与安全中间件
│   └── ui/index.html       # 单文件 Web 控制台（向导 + 仪表盘 + WebGL Dock，字体与图标内嵌）
├── scripts/
│   ├── server.py           # FastMCP 网关与 18 个核心工具实现
│   ├── agent_rules.py      # MCP initialize 握手自动下发的规范契约
│   ├── code_diag.py        # 只读代码诊断执行与解析器
│   ├── privacy_mask.py     # 双向隐私脱敏引擎（fail-closed 还原）
│   ├── sensitive_paths.py  # 读侧敏感文件/目录规则与白名单
│   ├── memory_store.py     # 跨平台本地共享记忆引擎
│   └── trash_core.py       # 回收站删除目标校验与解析核心
├── tests/                  # 单元测试、集成测试、MCP 行为基线（18 工具）、Windows Job Object 与 Playwright 浏览器 E2E
│   └── golden/mcp/         # MCP 工具行为基线数据（UPDATE_GOLDEN=1 可重新录制）
├── docs/images/            # README 演示界面截图（脱敏 demo 模式渲染）
├── agentdock.spec          # PyInstaller 双端打包配置
├── pyproject.toml
└── .github/workflows/release.yml
```

### 运行测试与本地打包

```bash
# 运行全部单元测试（含 MCP 行为基线；基线用例仅在 Linux 上运行）
pip install -e ".[dev]"
python -m unittest discover -v

# 服务端护栏与工具脚本测试（Linux）
python scripts/guard_test.py && python scripts/exit_and_batch_test.py && python scripts/read_budget_test.py

# 使用 PyInstaller 本地打包（生成 dist/AgentDock/）
pip install -e ".[build]"
pyinstaller --noconfirm agentdock.spec

# Linux 冻结程序。Windows 将可执行路径换为 dist/AgentDock/AgentDock.exe
python packaging/verify_release.py --frozen dist/AgentDock/AgentDock

# 已非编辑安装 wheel 的独立 Python 环境
python packaging/verify_release.py --wheel-python /path/to/venv/bin/python
```

验收脚本在临时用户目录和随机回环端口中启动控制台与真实网关，关闭公网隧道。它检查程序自带的页面、配置预演与应用、受限读取、写入回执、撤销与原生托盘探测（`--probe-tray-backend`）；Linux 还检查回收站代理脚本分发。可附加 `--browser /path/to/python`，该解释器需已安装 Playwright 和 Chromium。Linux 发布流程校验 appimagetool 和运行时的 SHA-256，上游 continuous 资产变化时需要复核并更新两个摘要。

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
