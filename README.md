<div align="center">

# AgentDock Desktop

**跨平台本地 MCP 桌面控制中心 · 初次配置向导 · Cloudflare 公网隧道与看门狗**

[![Release](https://img.shields.io/github/v/release/Frog755/agentdock-desktop?include_prereleases&style=flat-square&color=6366f1)](https://github.com/Frog755/agentdock-desktop/releases)
[![Build & Test](https://img.shields.io/github/actions/workflow/status/Frog755/agentdock-desktop/release.yml?style=flat-square&label=CI%20%2F%20Build)](https://github.com/Frog755/agentdock-desktop/actions/workflows/release.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-38bdf8?style=flat-square)](#%E5%BF%AB%E9%80%9F%E5%BC%80%E5%A7%8B)
[![Python](https://img.shields.io/badge/python-3.10%2B-1fa463?style=flat-square)](#%E6%96%B9%E5%BC%8F%E4%BA%8C%E6%BA%90%E7%A0%81%E8%BF%90%E8%A1%8C)
[![License: MIT](https://img.shields.io/badge/license-MIT-black?style=flat-square)](LICENSE)

让 **ChatGPT / Claude / Gemini / AWS Quick** 等网页端 AI，以及 **Cursor / Windsurf / Antigravity / Claude Code** 等本地 IDE，通过统一且安全受控的 **MCP（Model Context Protocol）** 网关直接操控你的 Windows / Linux 开发环境。

[界面预览](#%E7%95%8C%E9%9D%A2%E9%A2%84%E8%A7%88) · [AI Agent 一键部署提示词](#ai-agent-%E4%B8%80%E9%94%AE%E9%83%A8%E7%BD%B2%E6%8F%90%E7%A4%BA%E8%AF%8D) · [快速开始](#%E5%BF%AB%E9%80%9F%E5%BC%80%E5%A7%8B) · [安全机制](#%E6%A0%B8%E5%BF%83%E7%89%B9%E6%80%A7%E4%B8%8E%E5%AE%89%E5%85%A8%E6%8A%A4%E6%A0%8F) · [MCP 工具清单](#%E5%86%85%E7%BD%AE-mcp-%E5%B7%A5%E5%85%B7%E4%B8%80%E8%A7%8817-%E4%B8%AA)

</div>

---

## 架构总览

AgentDock Desktop 采用 **「轻量系统托盘 + 本地 Web 控制面」** 架构：本地控制台严格绑定在 `127.0.0.1:18322` 并校验 `Host` 与 `Origin`，绝不暴露到公网；外部 AI 平台只通过带高强度 `SECRET` 路径隔离的 Cloudflare Tunnel 访问本机 MCP Server。

```mermaid
flowchart LR
  subgraph Cloud["AI 客户端（网页端 / 本地 IDE）"]
    WebAI["ChatGPT · Claude · Gemini · AWS Quick"]
    LocalIDE["Cursor · Windsurf · Antigravity · Claude Code"]
  end

  subgraph Edge["公网加密隧道（可选 Clash 出口切换）"]
    CF["Cloudflare Tunnel<br/>Quick / Named Token / config.yml"]
  end

  subgraph Host["本机 AgentDock Desktop（Windows / Linux）"]
    MCP["FastMCP Server<br/>127.0.0.1:8322/&lt;SECRET&gt;/mcp"]
    Guard["安全护栏 · 回收站 · 写白名单 · 快照回滚"]
    Ctrl["本地控制中心（仅本机）<br/>http://127.0.0.1:18322"]
    Tray["原生系统托盘（Qt / pystray）<br/>绿/黄/红状态灯 · 自愈看门狗"]
  end

  WebAI -->|"HTTPS /<SECRET>/mcp"| CF --> MCP
  LocalIDE -->|"HTTP /<SECRET>/mcp"| MCP
  MCP --> Guard
  Tray <--> Ctrl
  Ctrl -->|"进程托管 / systemd / 日志 / 节点切换"| MCP
  Ctrl -->|"状态探活 / 重连"| CF
```

---

## 界面预览

> 控制台前端单文件内嵌字体与矢量图标，离线即可秒开；支持首次配置向导与 5 个高频工作区标签页。

### 1. 概览仪表盘与 4 步初次配置向导

| 概览仪表盘（全链路状态 · 已连接平台识别 · 出口延迟） | 初次配置向导（环境体检 · Secret · 工作区 · 公网隧道） |
| :---: | :---: |
| ![AgentDock Overview](docs/images/overview.png) | ![AgentDock Wizard](docs/images/wizard.png) |

### 2. 平台接入指南、服务网络与模块化配置

| 接入管理（公网/本机地址显隐 · 5 大平台分步教程与配置片段） | 服务与网络（隧道边缘连接 · MCP 状态 · Clash 节点一键切换） |
| :---: | :---: |
| ![AgentDock Connect](docs/images/connect.png) | ![AgentDock Network](docs/images/network.png) |

<details>
<summary>展开查看：模块化配置面板（按模块独立编辑，点击即可局部保存与重启）</summary>

![AgentDock Settings](docs/images/settings.png)

</details>

---

## AI Agent 一键部署提示词

如果你正在使用 **Antigravity、Claude Code、Cursor、Windsurf、Codex 或 Gemini CLI**，可以直接复制下面对应的提示词发给 Agent，让它全自动完成拉取、安装、自检与启动。

### 方式 A：源码部署与启动（推荐开发者 · Windows / Linux 通用）

```text
请帮我在当前电脑部署并启动 AgentDock Desktop，严格按以下步骤执行并在最后给我测试结果：
1. 检查 git、python（要求 >=3.10）和当前操作系统（Windows 或 Linux）。
2. 将仓库 https://github.com/Frog755/agentdock-desktop.git 克隆到一个合适的工作目录（若目录已存在则 git pull 更新到最新 main）。
3. 在项目目录下创建虚拟环境 .venv，安装依赖：pip install -e . （以及 httpx 以便运行完整单测）。
4. 运行单元测试验证环境是否正常：python -m unittest discover -s tests -p "test_stage*.py" -v，确认全部通过。
5. 如果是 Linux 桌面环境，顺便执行一次 `.venv/bin/python -m agentdock_desktop --install-desktop` 注册应用菜单图标。
6. 以后台模式启动 AgentDock Desktop（`python -m agentdock_desktop --no-open`），确认本地控制面 http://127.0.0.1:18322/api/health 返回 {"ok": true}。
7. 完成后向我汇报：安装路径、测试结果，并提示我打开 http://127.0.0.1:18322/ 完成 4 步初次配置向导。
```

### 方式 B：直接下载 GitHub Release 预编译包部署（免配置 Python 环境）

```text
请帮我从 GitHub Releases 自动下载并部署最新版 AgentDock Desktop 预编译包：
1. 查询仓库 Frog755/agentdock-desktop 的最新 Release（优先使用 `gh release` 或 GitHub Releases API）：
   - Windows 下载 `AgentDock-windows-x64.zip`
   - Linux x86_64 下载 `AgentDock-linux-x86_64.tar.gz`
2. 解压到用户本地应用目录（例如 Windows 的 `%LOCALAPPDATA%\AgentDock`，Linux 的 `~/.local/share/agentdock-app`）。
3. 后台启动解压后的 `AgentDock` / `AgentDock.exe`，等待本地控制面 `http://127.0.0.1:18322/api/health` 返回 200。
4. 告诉我解压路径、进程启动状态，以及直接在浏览器打开 http://127.0.0.1:18322/ 进行初始化向导。
```

### 方式 C：让本地 Agent 自动把自己接入 AgentDock MCP

```text
我已经在本地运行了 AgentDock Desktop（控制面在 http://127.0.0.1:18322/）。
请帮我把当前 Agent / IDE 的 MCP 配置接入 AgentDock：
1. 通过本机调用 `POST http://127.0.0.1:18322/api/reveal-endpoints` 获取 `local_mcp`（如果尚未完成向导或 Secret 为空，请先提醒我去页面完成向导）。
2. 根据我当前使用的工具写入对应的 MCP 配置：
   - Cursor / Windsurf (`~/.cursor/mcp.json`): `mcpServers.agentdock.url`
   - Antigravity (`mcp_config.json`): `mcpServers.agentdock.serverUrl`
   - Gemini CLI (`~/.gemini/settings.json`): `mcpServers.agentdock.httpUrl`
   - Claude Code CLI: 执行 `claude mcp add --transport http agentdock "<local_mcp>"`
3. 禁止把真实 Secret 打印到公开日志或截图里；完成后验证 MCP 端点可连通。
```

---

## 快速开始

### 方式一：下载预编译 Release 包

前往 [Releases 页面](https://github.com/Frog755/agentdock-desktop/releases) 下载对应平台压缩包并解压运行：

- **Windows (x64)**：`AgentDock-windows-x64.zip` → 解压后双击 `AgentDock.exe`
  > 首次运行未签名的打包程序时，若 Windows SmartScreen 弹出提示，点击「更多信息 → 仍要运行」即可。
- **Linux (x86_64)**：`AgentDock-linux-x86_64.tar.gz` → 解压后运行 `./AgentDock/AgentDock`

### 方式二：源码运行

```bash
git clone https://github.com/Frog755/agentdock-desktop.git
cd agentdock-desktop

# 1. 创建虚拟环境并安装依赖
python -m venv .venv

# Linux / macOS:
.venv/bin/pip install -e .
.venv/bin/python -m agentdock_desktop

# Windows PowerShell:
# .venv\Scripts\pip install -e .
# .venv\Scripts\python -m agentdock_desktop
```

#### 常用命令行参数

| 参数 | 说明 |
|---|---|
| `--no-open` | 仅后台启动服务与系统托盘，不自动弹出浏览器窗口 |
| `--no-tray` | 无头模式运行（仅启动 `127.0.0.1:18322` Web 控制台与托管进程） |
| `--install-desktop` | Linux 专用：将 `AgentDock` 图标与启动器注册到 `~/.local/share/applications/` |

---

## 核心特性与安全护栏

- **开箱即用 4 步向导**
  1. **环境体检**：自动识别 Windows / Linux、检测端口占用，支持在面板内**一键下载安装官方 `cloudflared`**。
  2. **Secret 自由选择**：支持一键生成 **28 位高强度随机密钥**，也支持输入**自定义固定密钥**（带实时强度评估与风险提示），方便多平台长期复用固定 URL。
  3. **工作区与审批策略**：可视化设定默认工作区与允许写入根目录（`AGENTDOCK_ROOTS`），自由切换 **标准分级确认** 与 **免确认极速模式（`NO_CONFIRM`）**。
  4. **公网隧道与代理容灾**：同时支持零配置 `trycloudflare.com` 临时隧道、Cloudflare `Tunnel Token`、读取已有 `~/.cloudflared/config.yml` 以及仅本机模式；自动探测本地 Clash / Mihomo（HTTP API 或 Linux Unix Socket），支持在线切换出口节点。
- **多层安全防护体系**
  - **控制面隔离**：Web 控制中心固定监听 `127.0.0.1:18322`，经 `LocalhostSecurityMiddleware` 校验 `Host` 与 `Origin`，防 DNS Rebinding 与跨站请求，且不通过隧道暴露。
  - **路径与删除护栏**：读操作灵活排查；所有写/改/删操作严格限制在 `AGENTDOCK_ROOTS` 白名单内（基于 `pathlib` 规范化层级判断）。`strict` 模式下拦截硬删除命令，强制改走 `recycle_delete` 移入系统回收站并保留写前快照与一键回滚。
  - **可选内核沙箱（Linux）**：支持 `AGENTDOCK_SANDBOX=bwrap`（Bubblewrap）挂载根目录只读、仅允许白名单目录写入。
  - **桌面托管与断线自愈**：Linux 下可自动接管已有 `systemd --user` 单元；跨平台 Managed 模式下纯 Python 静默守护（Windows 使用 `CREATE_NO_WINDOW` + `pwsh` + `taskkill /T` + `HKCU\...\Run` 开机自启），异常断开时自动拉起并通过系统托盘弹窗通知。

---

## 内置 MCP 工具一览（17 个）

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
│   ├── supervisor.py       # 跨平台进程托管、公网 /<SECRET>/healthz 探活与 Clash API 联动
│   ├── tray.py             # PySide6 / PyQt5 / pystray 系统托盘与智能浏览器窗口路由
│   ├── web_api.py          # 本地控制面 Starlette API 与 Host/Origin 安全中间件
│   └── ui/index.html       # 单文件 Web 控制台（向导 + 仪表盘，字体与图标内嵌）
├── scripts/
│   ├── server.py           # FastMCP 网关与 17 个核心工具实现
│   ├── agent_rules.py      # MCP initialize 握手自动下发的规范契约
│   ├── memory_store.py     # 跨平台本地共享记忆引擎
│   └── trash_core.py       # 回收站删除目标校验与解析核心
├── tests/                  # 阶段 1~4 跨平台生命周期自动化测试
├── docs/images/            # README 演示界面截图（脱敏 demo 模式渲染）
├── agentdock.spec          # PyInstaller 双端打包配置
├── pyproject.toml
└── .github/workflows/release.yml
```

### 运行测试与本地打包

```bash
# 运行全部桌面与服务端生命周期单元测试
pip install httpx
python -m unittest discover -s tests -p "test_stage*.py" -v

# 使用 PyInstaller 本地打包（生成 dist/AgentDock/）
pip install -e ".[build]"
pyinstaller --noconfirm agentdock.spec
```

---

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
