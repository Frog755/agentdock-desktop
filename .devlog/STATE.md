# Current Project State

> ⚠️ Token 预算警戒线：本文件必须保持在 500 Token 以内。严禁追加历史流水账，只记录当下实时现状。

- **Active Goal**: v4.0.0（分支 `feat/v4-upgrade`，基线 f7529c9）：MCP 服务连接稳定性、命令执行与链路效率；护栏判定语义冻结。
- **Current Phase**: 已在本机替换运行（AppImage v4.0.0）；未推送、未发布 GitHub Release
- **Recent Completed**:
  - [2026-12-24] keep-alive 120s、边缘断连自动重启、pidfd 等待、准确截断标记、SSE 前后端、状态探测提速
- **Next Priorities**:
  - [ ] 用户验收后决定推送 / 发版；Windows 行为待 CI（windows-latest）验证
  - [ ] 回滚：用 ~/.local/bin/AgentDock-x86_64.AppImage.v3.2.4.bak 覆盖原路径后重启
  - [ ] 候选：server.py 非护栏区低风险收缩约 120 行；golden 发现的 9 处小问题
- **Blockers / Known Risks**:
  - 本机运行中的 AppImage（18322/8322）已是 v4.0.0，测试一律用独立端口
  - 截图类任务：单浏览器、前台、nice -n 15、串行
