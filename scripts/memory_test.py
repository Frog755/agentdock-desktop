"""AgentDock 共享本机记忆（memory_store + server 集成）自动化测试。"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import memory_store as ms
from agent_rules import render_rules


def _expect_err(fn, needle: str, label: str) -> None:
    try:
        fn()
    except Exception as e:
        assert needle in str(e), f"[{label}] 报错不匹配: 期望含 {needle!r}，实际 {e!r}"
        return
    raise AssertionError(f"[{label}] 预期抛出异常（含 {needle!r}），但未抛出")


def test_store_lifecycle() -> None:
    with tempfile.TemporaryDirectory(prefix="ad-mem-test-") as td:
        mdir = pathlib.Path(td)
        ms.ensure_store(mdir, init_git=True)
        assert (mdir / ".git").is_dir()

        # 1. 新建必须有 summary
        _expect_err(
            lambda: ms.action_upsert(mdir, "demo_topic", "- fact 1"),
            "summary",
            "missing summary",
        )

        # 2. 新建成功
        r1 = ms.action_upsert(
            mdir, "demo_topic", "- fact 1", summary="演示主题", tags="demo,test", source_client="gemini"
        )
        assert "v1" in r1 and "创建" in r1
        assert (mdir / "INDEX.md").is_file()

        # 3. 覆盖必须带正确 expected_version
        _expect_err(
            lambda: ms.action_upsert(mdir, "demo_topic", "- fact 2", mode="replace"),
            "expected_version=1",
            "missing expected_version",
        )
        _expect_err(
            lambda: ms.action_upsert(mdir, "demo_topic", "- fact 2", expected_version=99, mode="replace"),
            "版本冲突",
            "version conflict",
        )

        # 4. 正确 expected_version 覆盖 + 快照回调验证
        snaps = []
        r2 = ms.action_upsert(
            mdir,
            "demo_topic",
            "- fact 1\n- fact 2",
            expected_version=1,
            mode="replace",
            source_client="chatgpt",
            snapshot_fn=lambda p: (snaps.append(p.name) or "snap-ok"),
        )
        assert "v2" in r2 and snaps == ["demo_topic.md"]

        # 5. append 模式追加
        r3 = ms.action_upsert(
            mdir, "demo_topic", "- fact 3", mode="append", source_client="claude"
        )
        assert "v3" in r3

        # 6. get 批量读取 + 缺失主题提示
        g = ms.action_get(mdir, "demo_topic|not_exists")
        assert "fact 3" in g and "v3" in g and "未找到主题: not_exists" in g

        # 7. inbox + search + consolidate
        inb = ms.action_inbox(mdir, "新发现：Wayland 下剪贴板走 wl-copy", topic_hint="demo_topic", source_client="chatgpt")
        assert "已收入" in inb
        s = ms.action_search(mdir, "wl-copy")
        assert "wl-copy" in s and "[inbox:" in s
        c1 = ms.action_consolidate(mdir)
        assert "待整理收件箱共 1 条" in c1
        c2 = ms.action_consolidate(mdir, mark_done="all", source_client="gemini")
        assert "已标记 1 条" in c2 and "剩余待整理 0 条" in c2

        # 8. 软行数提醒
        big = "\n".join(f"- line {i}" for i in range(ms.SOFT_LINE_LIMIT + 5))
        rbig = ms.action_upsert(mdir, "demo_topic", big, expected_version=3, mode="replace")
        assert "超过软上限" in rbig

        # 9. archive 归档
        ra = ms.action_archive(mdir, "demo_topic", source_client="gemini")
        assert "已归档" in ra and not (mdir / "topics" / "demo_topic.md").exists()
        assert list((mdir / "archive").glob("demo_topic-*.md"))


def test_security_guardrails() -> None:
    with tempfile.TemporaryDirectory(prefix="ad-mem-sec-") as td:
        mdir = pathlib.Path(td)
        # 非法 topic_id（目录穿越）
        for bad_id in ("../etc/passwd", "a/b", "UpperCase", "x", ".hidden"):
            _expect_err(
                lambda b=bad_id: ms.action_upsert(mdir, b, "hi", summary="s"),
                "非法 topic_id",
                f"bad_id={bad_id}",
            )

        # 敏感密钥拦截
        bad_secrets = [
            "key is sk-proj-abcdefghijklmnopqrstuvwxyz123456",
            "token ghp_1234567890abcdefghij1234567890",
            "-----BEGIN RSA PRIVATE KEY-----\nabc",
            "url https://dock-ubuntu.example.com/AbCdEfGhIjKlMnOpQrStUvWxYz1234/mcp",
            "url https://dock-ubuntu.example.com/demoSecret1234/mcp",
            "password=MySuperRealPass123",
        ]
        for sec in bad_secrets:
            _expect_err(
                lambda s=sec: ms.action_inbox(mdir, s),
                "疑似明文凭证",
                f"secret={sec[:24]}",
            )

        # 合法路径指针必须放行
        ok = ms.action_inbox(mdir, "密钥保存在 ~/.config/agentdock/env，password=/path/to/secret_password")
        assert "已收入" in ok


def test_server_integration() -> None:
    # 校验 rules 文本与 token 大小
    rules = render_rules()
    assert "跨平台共享本机记忆" in rules and 'memory(action="inbox"' in rules

    # 校验 server 模块语法、工具注册与 get_system_info 注入
    import server  # type: ignore

    tool_names = set(server.mcp._tool_manager._tools.keys()) if hasattr(server.mcp, "_tool_manager") else set()
    if tool_names:
        assert "memory" in tool_names, f"memory 未注册，当前工具: {sorted(tool_names)}"

    # 在隔离的临时目录上直接调用 server.memory 与 server.get_system_info（不污染真实记忆库）
    old_env = os.environ.get("AGENTDOCK_MEMORY_DIR")
    with tempfile.TemporaryDirectory(prefix="ad-mem-srv-") as td:
        os.environ["AGENTDOCK_MEMORY_DIR"] = td
        try:
            u1 = server.memory(
                action="upsert",
                topic_id="srv_demo",
                content="- line A",
                summary="服务端集成测试主题",
                tags="test,server",
            )
            assert "v1" in u1
            info = server.get_system_info()
            assert "共享本机记忆" in info and "srv_demo" in info
            idx = server.memory(action="index")
            assert "srv_demo" in idx
            got = server.memory(action="get", ids="srv_demo")
            assert "line A" in got
            inb = server.memory(action="inbox", fact="集成测试新增事实", topic_hint="srv_demo")
            assert "已收入" in inb
            srch = server.memory(action="search", query="集成测试新增事实")
            assert "[inbox:" in srch
            u2 = server.memory(
                action="upsert",
                topic_id="srv_demo",
                content="- line A\n- line B",
                expected_version=1,
                mode="replace",
            )
            assert "v2" in u2
            c1 = server.memory(action="consolidate", mark_done="all")
            assert "剩余待整理 0 条" in c1
            ar = server.memory(action="archive", topic_id="srv_demo")
            assert "已归档" in ar
        finally:
            if old_env is None:
                os.environ.pop("AGENTDOCK_MEMORY_DIR", None)
            else:
                os.environ["AGENTDOCK_MEMORY_DIR"] = old_env


if __name__ == "__main__":
    test_store_lifecycle()
    print("PASS test_store_lifecycle")
    test_security_guardrails()
    print("PASS test_security_guardrails")
    test_server_integration()
    print("PASS test_server_integration")
    print("ALL MEMORY TESTS PASSED")
