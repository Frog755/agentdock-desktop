# AgentDock Desktop · 本机 Agent 配置与接入指南

> 本文档随 AgentDock Desktop 自动安装到本机配置目录与数据目录，供本机 AI Agent（如 Antigravity、Claude Code、Codex、Cursor 等）与运维脚本安全读取和修改配置。

## 1. 本机文件位置

- **Linux**：
  - 配置文件：`~/.config/agentdock/config.json`
  - 环境变量（systemd 模式）：`~/.config/agentdock/env`
  - 文档目录：`~/.local/share/agentdock/docs/`
  - 本指南镜像：`~/.config/agentdock/AGENT_GUIDE.md`
  - 运行日志：`~/.local/share/agentdock/logs/`（或仓库 `logs/`）
- **Windows**：
  - 配置文件：`%APPDATA%\agentdock\config.json`
  - 文档目录：`%LOCALAPPDATA%\agentdock\docs\`
  - 本指南镜像：`%APPDATA%\agentdock\AGENT_GUIDE.md`

---

## 2. 推荐方式一：直接调用 AgentDock CLI

无论桌面端是否正在运行，均可直接调用可执行文件（或源码 `python -m agentdock_desktop`）：

```bash
# 查看当前配置（默认对 secret / tunnel_token 脱敏）
AgentDock config show --json

# 查询单个配置项
AgentDock config get tunnel_protocol

# 修改配置（走严格校验、原子写盘，并在 systemd 模式下同步 ~/.config/agentdock/env）
AgentDock config set tunnel_protocol=http2 clash_enabled=true --restart

# 查看服务、隧道与公网状态
AgentDock status --json

# 启停或重启服务（start | stop | restart | restart-server | restart-tunnel）
AgentDock service restart-tunnel

# 重新生成/查看本地说明文档路径
AgentDock docs --sync
```

### 常用可配置字段

| 字段 | 类型 / 可选值 | 说明 |
|---|---|---|
| `workspace` | 目录路径 | MCP 默认工作区 |
| `roots` | 逗号/冒号分隔或 JSON 数组 | 允许访问的根目录列表 |
| `port` | `1024..65535`（默认 `8322`） | 本地 MCP Server 监听端口 |
| `tunnel_mode` | `named_config` / `named_token` / `quick` / `off` | 隧道模式 |
| `tunnel_protocol` | `auto` / `http2` / `quic` | 隧道传输协议（代理/TUN 下优先 `http2` 或 `auto`） |
| `public_domain` | 域名 | 具名隧道绑定的公网域名 |
| `clash_enabled` | `true` / `false` | 是否开启 Clash / Mihomo 联动 |
| `clash_api` | URL（默认 `http://127.0.0.1:9097`） | Clash 外部控制 API 地址 |
| `clash_group` | 字符串 | 指定切换节点的目标策略组 |
| `autostart` | `true` / `false` | 是否开机自启 |
| `guard_mode` | `strict` / `compat` | 文件删除与命令护栏模式（建议保持 `strict`） |

---

## 3. 推荐方式二：本机控制面 HTTP API（桌面端运行时）

当 AgentDock Desktop 正在运行时，控制面仅监听本机回环 `http://127.0.0.1:18322`（或 `config.json` 中的 `ctrl_port`）。
非浏览器客户端（如 `curl` / Python 脚本）直接访问本机回环无需浏览器 CSRF Token：

- `GET  /api/health` — 控制面存活检查
- `GET  /api/bootstrap` — 完整引导信息（配置、运行状态、文档路径）
- `GET  /api/status?public=1&clash=1&fresh=1` — 实时状态探测
- `POST /api/config` — 提交部分 JSON 字段更新配置（可带 `"restart_now": true`）
- `POST /api/config/preview` / `POST /api/config/apply` — 预演与应用一次性配置变更计划（需携带 `/api/bootstrap` 返回的 `X-AgentDock-CSRF` 与 `revision`）
- `POST /api/receipts` — 查询工作回执列表、差异详情与整批撤回（需 `X-AgentDock-CSRF`）
- `POST /api/grants` — 管理限时只读 / 可反馈临时连接器授权（需 `X-AgentDock-CSRF`，仅桌面托管模式支持创建）
- `POST /api/clash/switch` — 切换 Clash 节点：`{"group": "...", "node": "..."}`
- `POST /api/action/{start|stop|restart|restart-server|restart-tunnel}` — 启停控制

---

### 操作权限

在「系统设置 → 安全与权限 → 操作权限」中二选一，保存并重启服务后刷新网页连接器。仅保存时，运行中的网关仍沿用原设置。可用 `get_system_info` 核对网关当前的操作权限。

- **标准分级确认**（默认，`no_confirm=false`）按工具能力提示客户端。若客户端支持 MCP 表单确认且协议允许交互（新版请求或旧版有状态连接），网关会在非只读调用前询问，拒绝或取消不会执行。
- **全部允许（读写）**（`no_confirm=true`）把全部工具按只读声明（`readOnlyHint=true`），网页端据此直接调用、不再弹授权框；同时在连接初始化时告知模型当前任务内可直接读写和执行命令，网关不发出上述确认。只把完整接入地址交给可信客户端。
- 旧配置 `AGENTDOCK_NO_CONFIRM=1` 对应全部允许。旧版无状态 HTTP 或客户端不支持表单时，由客户端负责弹窗。写入目录、删除保护、沙箱、工具开关和临时连接器的限制均不变。

## 4. 安全边界（请 Agent 严格遵守）

1. **禁止将 `secret` 或 `tunnel_token` 写入日志、截图或公开输出**。
2. **禁止在未获用户明确要求时降级安全配置**（例如将 `guard_mode` 改为 `compat`、把 `roots` 扩大到 `/`、或替换已有 `secret`）。
3. **本机 Agent 与远端 MCP Agent 区分**：涉及修改 Clash 代理规则、隧道协议、自启或高危权限时，优先由用户在本机主动触发本机 Agent 完成，不要让远端对话静默修改安全边界。
