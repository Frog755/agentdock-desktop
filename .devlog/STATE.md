# Current Project State

> ⚠️ Token 预算警戒线：本文件必须保持在 500 Token 以内。严禁追加历史流水账，只记录当下实时现状。

- **当前目标**　`v4.1.0` 发布候选已于独立分支 `publish/agentdock-410` 完成合入、审查修复与隔离验收，待人工审阅决定合并与推送发版。
- **发布状态**　本地候选分支基于 `origin/main`（`9234abd` / `v4.0.2`），未推送、未打标签；本机运行实例未受影响。
- **验证结果**　隔离环境下全量 `unittest`、Linux 5 套服务端脚本、内联 JS、`git diff --check`、wheel 非编辑安装与 Playwright 双视口烟测、Linux PyInstaller 冻结包验证均已执行（详见验收日志）。
- **下一步**
  - [ ] 人工审阅 `publish/agentdock-410` 提交并决定是否合入 `main`、推送与触发 `v4.1.0` Release
  - [ ] 后续 CI 验证 Windows 安装包、Linux `libxcb-cursor0` 打包与 AppImage 封装
  - [ ] 候选优化：升级 GitHub Actions Node 20 依赖（`actions/checkout` / `setup-python`）；跟踪 AppImage `continuous` 上游哈希或切固定版本 tag
- **Blockers / Known Risks**:
  - 回滚：用 `~/.local/bin/AgentDock-x86_64.AppImage.v3.2.4.bak` 覆盖原路径后重启（`v4.0.x` 可从 Release 重新下载）
  - 宿主机缺 `libxcb-cursor0` 与 Windows 环境，完整 AppImage 与 Inno Setup 打包留待 GitHub Actions 验证
