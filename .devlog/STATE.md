# Current Project State

> ⚠️ Token 预算警戒线：本文件必须保持在 500 Token 以内。严禁追加历史流水账，只记录当下实时现状。

- **当前目标**　improve/trust-830387b 自查复核完成，保留未提交改动。详见 agentdock-final-report.md。
- **发布状态**　GitHub Release v4.0.1（tag 指向 1f89088），本机运行官方 AppImage（sha256 9eceaf18…）。本树变更未发布。
- **验证结果**　完整测试 112 项、护栏 132 项、内联脚本语法及差异检查均通过。
- **下一步**
  - [ ] 在具备构建工具的环境验证打包 GUI 和 shim 分发
  - [ ] 候选：server.py 非护栏区低风险收缩约 120 行；get_system_info 磁盘占用统计加缓存（约 150ms/次）
  - [ ] CI 提示 Node 20 被弃用：actions/checkout@v4、setup-python@v5 后续需升级
- **Blockers / Known Risks**:
  - 回滚：用 ~/.local/bin/AgentDock-x86_64.AppImage.v3.2.4.bak 覆盖原路径后重启（v4.0.x 可从 Release 重新下载）
  - 截图类任务：单浏览器、前台、nice -n 15、串行
