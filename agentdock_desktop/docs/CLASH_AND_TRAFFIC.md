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
