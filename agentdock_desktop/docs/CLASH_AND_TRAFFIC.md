# AgentDock · Clash 分流、省流与隧道稳定性指南

> 如果你发现开启 AgentDock 后**后台上传流量异常偏高**、**隧道频繁断开**或 **`cloudflared` 一直显示 QUIC 降级**，90% 是 Clash 规则顺序或节点匹配导致的。

---

## 1. 为什么会白跑大量上传流量？

1. **`DOMAIN-SUFFIX,argotunnel.com,DIRECT` 写在了 `DST-PORT,7844` 前面**
   - `cloudflared` 连接 Cloudflare 边缘节点时会访问 `region1.v2.argotunnel.com:7844` / `region2.v2.argotunnel.com:7844`。
   - Clash 规则按**从上到下**匹配：如果 `argotunnel.com,DIRECT` 在上面，7844 流量会直接命中 `DIRECT`，后面的 `DST-PORT,7844` 规则永远不会生效。
   - 在国内直连网络下，TCP 7844 容易遭遇连接重置或 TLS 拦截（`certificate signed by unknown authority`），`cloudflared` 随后自动回退到 **QUIC（UDP 7844）直连**，而 UDP 7844 丢包又会触发 **24 小时不停的 QUIC 重连握手风暴**，白白产生大量上行与下行重连流量。
2. **`7844` 落入 `1倍` 甚至更高倍率的主节点组**
   - 如果没有把 `DST-PORT,7844` 单独分流到稳定的低倍率（如 `0.1倍`）直连型节点组，所有工具调用与隧道保活流量都会按主节点倍率计费。

---

## 2. 正确的 Clash 规则写法（顺序不能反）

在 Clash Verge Rev 的覆写规则（`rules` prepend）中，**务必保证 `DST-PORT,7844` 在 `DOMAIN-SUFFIX,argotunnel.com,DIRECT` 之前**：

```yaml
prepend:
  # 1) 7844 隧道主连接必须优先走稳定/低倍率策略组（不可被下方 argotunnel.com,DIRECT 抢先命中）
  - 'DST-PORT,7844,🛸 AgentDock隧道'
  # 2) 公网探活域名同走该策略组
  - 'DOMAIN,dock-ubuntu.example.com,🛸 AgentDock隧道'
  # 3) 其他 argotunnel.com 仅在未走 7844 时兜底直连
  - 'DOMAIN-SUFFIX,argotunnel.com,DIRECT'
```

同时建议在 Clash DNS 配置中为 `+.argotunnel.com` 指定国内 DoH，避免 DNS 解析超时导致 `cloudflared` 反复重连：

```yaml
dns:
  fake-ip-filter:
    - '+.argotunnel.com'
  nameserver-policy:
    '+.argotunnel.com':
      - 'https://dns.alidns.com/dns-query'
      - 'https://doh.pub/dns-query'
```

---

## 3. 协议选择与自建省流机制

- **代理 / Clash TUN 环境下优先使用 `http2`（或 `auto`）**：
  ```bash
  AgentDock config set tunnel_protocol=http2 --restart
  ```
  HTTP/2 基于 TCP 7844，经过代理节点比 UDP/QUIC 稳定得多，通常能维持满额 4 条连接且极少重连。
- **桌面端后台探活节流（v3.2.3+ 内置）**：
  - 托盘与状态轮询默认使用 `HEAD` 请求（零响应体）并带 TTL 缓存（托盘 120s 缓存、页面轮询 30s 缓存），不再每秒/每 4 秒高频打公网域名。
  - Linux `systemd` 哨兵优先执行零外网流量的本地 `/healthz` 与 `/ready` 检查，稳态下仅每隔约 2 分钟做一次公网轻量探活。

## Linux 托管命名隧道的可选独立转发

v4.1.3 起，使用 HTTP/2 的 Linux 桌面托管命名隧道可显式设置独立转发。未设置时沿用原路径。需要支持多次 `--edge` 和 `--no-prechecks` 的 cloudflared、Mihomo、Python 3.10+ 和 PyYAML。先在隔离环境用单独的凭据确认注册成功。不要修改共享的 7844 规则。

1. 将源码中的 `agentdock_desktop/tunnel_routes.py` 放在用户私有目录。创建私有 JSON 文件，字段包括 `first_port`（连续四个回环 TCP 端口的首端口）、`proxy_port`（另一段连续端口，每个候选一个）、`nodes`（2 到 12 个明确含 0.1倍 的 Hysteria2 节点全名）、`profile`（可信本地 YAML，需含内联 proxies 及 IP 类型的 server）、`status`（私有可写目录内的状态 JSON 路径）、`interface`（物理网卡名）、`mihomo` 和 `cloudflared`（可信可执行文件）。文件路径都用绝对路径。订阅密码由转发器从本机读取并通过管道传给子进程。
2. 通过 systemd 用户服务运行 `python3 /path/to/tunnel_routes.py /path/to/routes.json`，设置 Restart=always、RestartSec=5、UMask=0077。确认状态中至少两个不同服务器的 ms 为正且 failures 为零后，在 AgentDock 配置目录创建 `tunnel-routes.json`，仅写入与服务一致的首端口，例如 `{"first_port":24000}`。重启托管隧道使设置生效。切换时已有请求可能中断。更换网卡、节点或订阅凭据后同步配置并重启转发服务。
3. 用 cloudflared 的 /ready 核对 readyConnections，用状态文件的 links 核对出口。主 Clash 面板显示系统选择器。转发器只按白名单连接，全部失败时等待恢复。若要回退，将桌面配置中的 tunnel-routes.json 改名备份，重启托管隧道，确认恢复后再停用独立服务。

探测在 TLS 校验后读取 HTTP/2 SETTINGS。每轮后常规等待 30 秒，单次失败或全不可用时等待 10 秒，连续失败两次暂停新分配并退避。连续失败至少三次且另有健康节点时，每轮最多替换一条异常连接。新连接优先分散到不同服务器并参考平滑延迟。四条连接集中在同一入口达两分钟且另一入口连续三次探测成功时，逐次恢复分散，保留其余连接。实际可用性仍需结合注册和业务请求判断。探测、保活和重连本身消耗流量。
