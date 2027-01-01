# Current Project State

- v4.2.0：零 Qt 原生托盘（Win32 ctypes / Linux D-Bus SNI）、敏感路径读保护、双向隐私脱敏、`code_diagnostics`、安全热重载（含回执丢失三态核对）、FakeIP DoH 探活与 Windows Job Object。
- 回退基线：保留 v4.1.4（`e42ea11`）Release 产物与标签回退路径。
- v4.1.4：「全部允许」时全部工具声明只读（用户明确要求，勿再以“注解须如实”为由改回）；「标准分级确认」保持分级。
- 通过版本标签发布。验收检查 GitHub Release 的 SHA256SUMS.txt、本机版本、注册连接和公网 MCP tools/list。
