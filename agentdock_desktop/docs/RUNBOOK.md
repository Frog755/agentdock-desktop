# AgentDock Desktop · 运行维护与排障手册

## 1. 日常常用命令

```bash
# 查看当前配置与本机文档路径
AgentDock config show

# 实时查看隧道、MCP 服务与公网连通性
AgentDock status --json

# 修改隧道协议或工作区并立即重启生效
AgentDock config set tunnel_protocol=http2 --restart

# 仅重启隧道或 MCP Server
AgentDock service restart-tunnel
AgentDock service restart-server

# 强制刷新本地说明文档
AgentDock docs --sync
```

---

## 2. Linux（AppImage / systemd）排查

- **菜单栏图标启动没反应 / Web 打不开**：
  - Linux 端使用纯 Python 原生 D-Bus `StatusNotifierItem`（`jeepney`，零 Qt/GTK 依赖），兼容 KDE Plasma、GNOME（AppIndicator 扩展）、Waybar 等 X11/Wayland 桌面；无托盘宿主时自动保活 Web 控制端（`http://127.0.0.1:18322/`）。
  - 可在终端执行诊断：
    ```bash
    AgentDock --probe-tray-backend
    ```
  - 如在无头或精简环境运行，可使用 `AgentDock --no-tray`。
- **查看后台服务与日志（`systemd --user` 模式）**：
  ```bash
  systemctl --user status agentdock-server agentdock-tunnel agentdock-watchdog.timer
  journalctl --user -u agentdock-server -n 50 --no-pager
  curl -s http://127.0.0.1:20241/ready
  ```
- **检查哨兵状态**：
  - `~/.config/agentdock/watchdog.status` 记录最近 20 轮探活心跳与耗时。
  - 若需临时暂停哨兵自愈：`touch ~/.config/agentdock/watchdog.off`（恢复时删除该文件）。

---

## 3. Windows（安装包 / 便携版）排查

- **快捷方式与日志位置**：
  - 配置文件：`%APPDATA%\agentdock\config.json`
  - 日志与数据：`%LOCALAPPDATA%\agentdock\`
- **控制台打不开 / 端口被占用**：
  - 打开 `http://127.0.0.1:18322/`（若被占用会自动顺延到 `18323+`）。
  - 若托盘图标不可见但进程存在，可通过右键托盘或浏览器直接访问控制面板地址管理服务。
