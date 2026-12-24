# Current Project State

> ⚠️ Token 预算警戒线：本文件必须保持在 500 Token 以内。严禁追加历史流水账，只记录当下实时现状。

- **Active Goal**: v4.0.1 已发布并在本机运行；后续迭代待用户提出。
- **Current Phase**: 已发布（GitHub Release v4.0.1，tag 指向 1f89088）；本机运行的是 Release 官方 AppImage（sha256 9eceaf18…）
- **Recent Completed**:
  - [2026-12-24] v4.0.1：修复 5 项 MCP 工具缺陷；run_command 预算约 14600 字符，并修复 3–8KB 输出被静默截断；grep 并行搜索并共享总预算；computer_use 不再自动拉起服务
  - [2026-12-24] CI 全绿，发布成功；本机已替换为官方构建并在线验证
- **Next Priorities**:
  - [ ] 候选：server.py 非护栏区低风险收缩约 120 行；get_system_info 磁盘占用统计加缓存（约 150ms/次）
  - [ ] CI 提示 Node 20 被弃用：actions/checkout@v4、setup-python@v5 后续需升级
- **Blockers / Known Risks**:
  - 回滚：用 ~/.local/bin/AgentDock-x86_64.AppImage.v3.2.4.bak 覆盖原路径后重启（v4.0.x 可从 Release 重新下载）
  - 截图类任务：单浏览器、前台、nice -n 15、串行
