# Current Project State

> ⚠️ Token 预算警戒线：本文件必须保持在 500 Token 以内。严禁追加历史流水账，只记录当下实时现状。

- **Active Goal**: v4 大版本升级（分支 `feat/v4-upgrade`，基线 `feat/nova-ui` v6 f7529c9）。轨道 A 行为不变重构，轨道 B 有意行为改进；命令护栏语义冻结。
- **Current Phase**: 特征测试与基线测量
- **Recent Completed**:
  - [2026-12-24] 范围确认：前端基线 nova-ui；护栏冻结只重构；行为变更直接做、最终报告逐条列出
- **Next Priorities**:
  - [ ] MCP 17 工具 golden 特征测试 + 脚本测试接入 CI
  - [ ] supervisor 调和循环 / conditions / 退避
  - [ ] cloudflared 下载校验与安全解压
  - [ ] SSE 推送、前端冗余收缩、TTFC 对比
- **Blockers / Known Risks**:
  - Windows 行为只能在 CI 验证；本机运行中的 AppImage 实例（18322/8322）不可干扰，测试用独立端口
