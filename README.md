# AgentDock Desktop

跨平台（**Windows & Linux**）本地 **MCP（Model Context Protocol）桌面控制台 + 首次配置向导 + 公网隧道容灾守护**。

让你在 ChatGPT / Claude / Gemini 网页端，或本地 Cursor / Antigravity 中安全高效地操控本机开发环境，告别黑框终端与手动敲脚本启动。

---

## 核心特性

- **标签页式 Web 控制台 + 系统托盘（Option A）**
  - 概览 / 接入 / 服务与网络 / 日志 / 配置 五个标签页；概览首屏只看整体状态与已连接平台（按平台主题色展示的方形卡片），细节收进二级面板按需展开。
  - 配置按模块分卡片，每张卡片有独立的编辑面板，只提交本模块的改动。
  - 统一字体规范（Space Grotesk 标题与数字 / Inter 正文 / JetBrains Mono 代码与地址，字体内嵌、离线可用）与靛蓝紫渐变配色。
  - 原生跨平台系统托盘（`PySide6` / `PyQt5` / `pystray`），支持绿 / 黄 / 红实时状态灯与系统断线弹窗提醒。
  - 点击「打开控制台」优先在**已开启浏览器的新标签页**中打开；若当前无运行中的浏览器，自动以独立窗口拉起。
- **开箱即用 4 步初次配置向导**
  1. **环境自检**：自动识别 Windows / Linux、端口占用，并内置 **`cloudflared` 一键自动下载安装**。
  2. **Secret 自由选择**：支持一键生成 **28 位高强度随机密钥**，也支持输入**自定义固定密钥**（带实时强度检测与风险提醒），方便多平台复用固定链接。
  3. **工作区与权限策略**：可视化选择允许根目录，自由切换 **标准分级确认** 与 **全免确认极速模式（`AGENTDOCK_NO_CONFIRM`）**，内置防误删护栏（删除进系统回收站）。
  4. **公网隧道接入**：同时支持零配置 `trycloudflare.com` 临时隧道、Cloudflare `Tunnel Token`、已有 `~/.cloudflared/config.yml` 自动识别，以及仅本机模式；可选联动本地 Clash / Mihomo API 在线切节点。
- **双平台底层兼容**
  - **Linux**：自动识别既有的 `systemd --user` 服务或使用独立托管进程；支持一键注册桌面应用图标与开机自启。
  - **Windows**：纯 Python 后台无黑框拉起 `server.py` 与 `cloudflared`（`CREATE_NO_WINDOW` + `pwsh` + `taskkill /T` + `HKCU\...\Run` 开机自启）。
- **跨平台共享记忆工具（`memory`）**
  - 内置主题记忆库与收件箱机制，自动拦截明文密钥与 Token，跨 AI 平台无缝共享本机环境上下文。

---

## 快速开始

### 方式一：源码运行（Windows / Linux）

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

Linux 注册到桌面应用菜单（可在应用启动器中搜索 `AgentDock` 打开）：

```bash
.venv/bin/python -m agentdock_desktop --install-desktop
```

### 方式二：GitHub Releases 打包产物

前往仓库 Releases 页面下载对应平台的构建包（由 `.github/workflows/release.yml` 自动测试并构建）：
- Windows：`AgentDock-windows-x64.zip`
- Linux：`AgentDock-linux-x86_64.tar.gz`

---

## 架构目录

```text
agentdock-desktop/
├── agentdock_desktop/
│   ├── app.py              # 单实例守护、控制面服务启动与托盘编排
│   ├── config.py           # 跨平台配置读写、Secret 校验、cloudflared YAML 自动发现
│   ├── platform_compat.py  # Windows / Linux OS 适配层与开机自启
│   ├── supervisor.py       # 跨平台进程托管、公网 /<SECRET>/healthz 探活与 Clash 联动
│   ├── tray.py             # Qt / pystray 系统托盘、通知与智能浏览器窗口路由
│   ├── web_api.py          # 仅绑定 127.0.0.1 的 Starlette 控制 API（含 Host/Origin 防护）
│   └── ui/index.html       # 单文件 Web 控制台（配置向导 + 标签页仪表盘，字体内嵌）
├── scripts/
│   ├── server.py           # 核心 FastMCP Server（含文件、命令、回收站护栏、memory 等工具）
│   ├── agent_rules.py      # 跨平台 MCP 行为规范注入
│   ├── memory_store.py     # 纯标准库共享记忆引擎与明文凭证拦截
│   └── trash_core.py       # 回收站删除预检护栏
├── tests/                  # Desktop 跨平台全生命周期单测
├── pyproject.toml
├── agentdock.spec          # PyInstaller 双端打包配置
└── .github/workflows/release.yml
```

## 安全说明

- 本地控制中心默认仅监听 `127.0.0.1:18322`，且校验 `Host` 与 `Origin`，绝不通过 Cloudflare 隧道暴露到公网。
- 公网健康探活与 MCP 端点均受 `/<SECRET>/...` 路径隔离保护；UI 默认对 Secret 进行打码脱敏展示。
