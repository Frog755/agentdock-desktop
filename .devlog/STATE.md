# Current Project State

> ⚠️ Token 预算警戒线：本文件必须保持在 500 Token 以内。严禁追加历史流水账，只记录当下实时现状。

- **当前目标**　v4.0.2 已合并至 main 并推送发布；后续迭代待用户提出。
- **发布状态**　已推送 `main` 与 `v4.0.2` tag（触发 GitHub Release 构建）；本机当前运行 v4.0.1 官方 AppImage（待 v4.0.2 Release 产物就绪后可升级）。
- **验证结果**　`unittest` 112 项 + 服务端 5 套 CI 测试脚本全部通过。
- **下一步**
  - [ ] 在具备构建工具的环境验证打包 GUI 和 shim 分发
  - [ ] 候选：server.py 非护栏区低风险收缩约 120 行；get_system_info 磁盘占用统计加缓存（约 150ms/次）
  - [ ] CI 提示 Node 20 被弃用：actions/checkout@v4、setup-python@v5 后续需升级
- **Blockers / Known Risks**:
  - 回滚：用 ~/.local/bin/AgentDock-x86_64.AppImage.v3.2.4.bak 覆盖原路径后重启（v4.0.x 可从 Release 重新下载）
  - 截图类任务：单浏览器、前台、nice -n 15、串行
