# AgentDock Desktop 更新日志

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
