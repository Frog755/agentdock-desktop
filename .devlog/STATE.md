# Current Project State

> ⚠️ Token 预算警戒线：本文件必须保持在 500 Token 以内。严禁追加历史流水账，只记录当下实时现状。

- **Active Goal**: v4.0.0 已发布并在本机运行；后续迭代待用户提出。
- **Current Phase**: 已发布（GitHub Release v4.0.0，tag 指向 738fa56）；本机运行的是 Release 官方 AppImage（sha256 9c8cec19…）
- **Recent Completed**:
  - [2026-12-24] CI 四个测试任务全部通过（Ubuntu/Windows × 3.11/3.12），Windows/Linux 打包与发布成功；README 换新截图
  - [2026-12-24] 本机改为运行官方构建，端到端检查全部通过（公网 MCP 17 个工具，四项 condition 均为 True）
- **Next Priorities**:
  - [ ] 候选：server.py 非护栏区低风险收缩约 120 行；golden 测试发现的 9 处小问题
  - [ ] CI 提示 Node 20 被弃用：actions/checkout@v4、setup-python@v5 后续需升级
- **Blockers / Known Risks**:
  - 回滚：用 ~/.local/bin/AgentDock-x86_64.AppImage.v3.2.4.bak 覆盖原路径后重启
  - 截图类任务：单浏览器、前台、nice -n 15、串行
