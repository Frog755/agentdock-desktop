# 0002. cloudflared 下载校验：能取到官方 SHA256 就强制校验，取不到时降级并明示

- **决策标识**: AgDR-0002
- **创建时间**: 2026-12-24T11:20:00Z
- **决策主体**: Agent（lead）
- **决策状态**: accepted

---

## 核心决策断言 (Y-Statement)

> 面对 **旧版 install_cloudflared 不校验下载内容、tar 解压不带 filter（打包用 Python 3.11，默认等同 fully_trusted），而 cloudflared 官方只在 GitHub Release 元数据里提供 SHA256** 的现状，
> 我决定 **先查 GitHub Releases API，把下载固定到同一发布版本并强制校验 SHA256（不一致即失败）；API 不可用时回退 latest 下载、不校验，但在结果提示与日志里写明"未校验"**，
> 为了实现 **在能校验时杜绝被篡改或损坏的二进制落地，同时不让 API 限流或网络受限的用户装不上隧道**，
> 接受 **API 不可用时仍存在未校验安装的窗口**。

---

## 方案选型权衡 (Options Considered)

| 候选方案 | 核心优势 (Pros) | 核心劣势与代价 (Cons / Trade-offs) |
|---|---|---|
| **方案 A: 能校验则强制，否则降级并明示 (选中)** | 大多数情况下完成校验；不阻断安装 | 降级路径未校验 |
| **方案 B: 取不到校验值就拒绝安装** | 安全性最强 | GitHub API 未认证限额 60 次/小时，国内网络常不可达，会让向导第 1 步失败 |
| **方案 C: 在代码里硬编码校验值** | 不依赖 API | 每次 cloudflared 发版都要随 AgentDock 发版，否则装旧版本 |

---

## 决策依据与分析 (Rationale)

API 返回的 `assets[].digest`（新字段）和 release body 里的 `<asset>: <hex>` 列表两处都能取到校验值，代码两者都支持。下载地址取自同一个 release 的 `browser_download_url`，避免"先取校验值、再下载 latest"之间发版造成误判。tgz 包复用 updater.safe_extract_archive（成员路径检查 + `filter="data"`）。

---

## 影响面与后续动作 (Consequences)

- **积极影响**: 下载改为流式写 `.part` 后原子替换，失败不留残件；与 updater 共用一套下载与校验代码。
- **消极影响与补偿机制**: 降级路径在 UI 提示中可见（"未能获取官方 SHA256，未校验"），tests/test_stage8_supervision.py 覆盖校验失败、校验成功、两种校验值来源与 API 不可用。
