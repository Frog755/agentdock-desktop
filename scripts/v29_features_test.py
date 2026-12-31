#!/usr/bin/env python3
"""v2.9 三项升级自动化测试：
1. view_image 实时剪贴板/截屏分发与正常图片兼容
2. _snapshot 批次索引 + recycle_delete(action="snapshots"|"rollback") 一键回滚
3. read_file 自动提取 .pdf / .docx / .xlsx 并遵守导航行与预算契约
4. 硬约束校验：工具总数维持 15，不破坏既有接口
"""
import asyncio
import json
import os
import pathlib
import re
import struct
import sys
import tempfile
import unittest.mock as mock
import zipfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))


def _make_min_png(w: int = 2, h: int = 2) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def _make_min_docx(path: pathlib.Path) -> None:
    doc_xml = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>AgentDock 测试文档</w:t></w:r></w:p>
    <w:p><w:r><w:t>第一段正文内容。</w:t></w:r></w:p>
    <w:tbl>
      <w:tr><w:tc><w:p><w:r><w:t>项目</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>状态</w:t></w:r></w:p></w:tc></w:tr>
      <w:tr><w:tc><w:p><w:r><w:t>DOCX</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>通过</w:t></w:r></w:p></w:tc></w:tr>
    </w:tbl>
  </w:body>
</w:document>"""
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("word/document.xml", doc_xml)


def _make_min_xlsx(path: pathlib.Path) -> None:
    wb = """<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="汇总" sheetId="1" r:id="rId1"/></sheets>
</workbook>"""
    rels = """<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"""
    ss = """<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="2" uniqueCount="2">
  <si><t>指标</t></si>
  <si><t>延迟ms</t></si>
</sst>"""
    sheet1 = """<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>备注</t></is></c></row>
    <row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2"><v>6</v></c><c r="C2" t="b"><v>1</v></c></row>
  </sheetData>
</worksheet>"""
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("xl/workbook.xml", wb)
        zf.writestr("xl/_rels/workbook.xml.rels", rels)
        zf.writestr("xl/sharedStrings.xml", ss)
        zf.writestr("xl/worksheets/sheet1.xml", sheet1)


def _make_min_pdf(path: pathlib.Path, text: str = "Hello AgentDock PDF") -> None:
    stream = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode("latin1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("latin1") + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offs = [0]
    for o in objs:
        offs.append(len(out))
        out.extend(o)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("latin1"))
    for off in offs[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin1"))
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin1"))
    path.write_bytes(bytes(out))


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="agentdock-v29-test-") as td:
        tmp = pathlib.Path(td)
        os.environ["AGENTDOCK_ROOTS"] = str(tmp)
        os.environ["AGENTDOCK_WORKSPACE"] = str(tmp)
        os.environ["AGENTDOCK_LOG_DIR"] = str(tmp / "logs")
        os.environ["AGENTDOCK_BACKUP_DIR"] = str(tmp / "backups")

        import server as S

        # 0) 工具总数维持 18（含 computer_use、跨平台共享记忆 memory 与只读诊断 code_diagnostics）
        tools = asyncio.run(S.mcp.list_tools())
        names = {t.name for t in tools}
        assert len(tools) == 18 and {"memory", "code_diagnostics"} <= names, (
            f"工具数应为 18 且含 memory/code_diagnostics，实际 {len(tools)}: {[t.name for t in tools]}"
        )
        print(f"[PASS] 工具总数保持 {len(tools)}（含 memory 与 code_diagnostics）")

        # 1) 写前快照批次索引 + 一键回滚
        f1 = tmp / "a.txt"
        f2 = tmp / "b.txt"
        f1.write_text("alpha-v1\n", encoding="utf-8")
        f2.write_text("beta-v1\n", encoding="utf-8")

        edits = json.dumps([
            {"path": str(f1), "old_string": "alpha-v1", "new_string": "alpha-v2"},
            {"path": str(f2), "old_string": "beta-v1", "new_string": "beta-v2"},
        ])
        res_edit = S.edit_file(edits=edits, session="sess-rb")
        assert "OK 批量替换成功" in res_edit, res_edit
        m = re.search(r"工作回执 ([0-9]{8}-[0-9]{6}-[0-9a-f]{6})", res_edit)
        assert m, f"未在返回中找到工作回执编号: {res_edit}"
        bid = m.group(1)
        assert f1.read_text(encoding="utf-8") == "alpha-v2\n"
        assert f2.read_text(encoding="utf-8") == "beta-v2\n"

        res_snaps = S.recycle_delete(action="snapshots", path="sess-rb", session="sess-rb")
        assert bid in res_snaps and str(f1) in res_snaps and str(f2) in res_snaps, res_snaps

        res_rb = S.recycle_delete(action="rollback", path=bid, session="sess-rb")
        assert "OK 已回滚" in res_rb, res_rb
        assert f1.read_text(encoding="utf-8") == "alpha-v1\n", "f1 未回滚"
        assert f2.read_text(encoding="utf-8") == "beta-v1\n", "f2 未回滚"
        # 验证回滚本身也留下了安全快照（可撤销回滚）
        m2 = re.search(r"安全快照批次 ([0-9]{8}-[0-9]{6}-[0-9a-f]{6})", res_rb)
        assert m2, res_rb
        res_undo_rb = S.recycle_delete(action="rollback", path=m2.group(1), session="sess-rb")
        assert f1.read_text(encoding="utf-8") == "alpha-v2\n", res_undo_rb
        # 验证 path="latest" 自动选中最近非 rollback 批次
        res_latest = S.recycle_delete(action="rollback", path="latest", session="sess-rb")
        assert bid in res_latest and f1.read_text(encoding="utf-8") == "alpha-v1\n", res_latest
        print(f"[PASS] 写前快照批次索引、按 batch_id 回滚、撤销回滚与 latest 回滚全通过")

        # 2) read_file 文档提取：DOCX / XLSX / PDF
        docx_p = tmp / "sample.docx"
        _make_min_docx(docx_p)
        out_docx = S.read_file(path=str(docx_p))
        assert "[DOCX 提取" in out_docx and "# AgentDock 测试文档" in out_docx and "| DOCX | 通过 |" in out_docx, out_docx

        xlsx_p = tmp / "sample.xlsx"
        _make_min_xlsx(xlsx_p)
        out_xlsx = S.read_file(path=str(xlsx_p))
        assert "[XLSX 提取" in out_xlsx and "=== Sheet: 汇总 ===" in out_xlsx and "| 指标 |  | 备注 |" in out_xlsx and "| 延迟ms | 6 | TRUE |" in out_xlsx, out_xlsx

        pdf_p = tmp / "sample.pdf"
        _make_min_pdf(pdf_p, "Hello AgentDock PDF")
        out_pdf = S.read_file(path=str(pdf_p))
        assert "[PDF 提取" in out_pdf and "=== Page 1 ===" in out_pdf and "Hello AgentDock PDF" in out_pdf, out_pdf
        # 分页校验
        out_docx_p2 = S.read_file(path=str(docx_p), offset=2, limit=2)
        assert "本次第 2-3 行" in out_docx_p2 and "下一个 offset=4" in out_docx_p2, out_docx_p2
        print("[PASS] read_file .docx / .xlsx / .pdf 结构化提取与分页全通过")

        # 3) view_image 正常文件 + clipboard / screen 路由 + 临时内联图片直链
        png_p = tmp / "tiny.png"
        png_bytes = _make_min_png(4, 3)
        png_p.write_bytes(png_bytes)
        r_file = S.view_image(path=str(png_p))
        assert "格式 png | 尺寸 4×3" in r_file.content[0].text, r_file
        m_img = re.search(r"临时直链（\d+ 分钟有效）: (https?://\S+/img/[A-Za-z0-9_-]+\.png)", r_file.content[0].text)
        assert m_img, f"未在 view_image 返回中找到临时图片直链: {r_file.content[0].text}"
        img_url = m_img.group(1)

        # 验证 _download_wrap 的 /<SECRET>/img/<tok>.png 返回 inline + image/png + 原始字节
        img_path = "/" + img_url.split("/", 3)[3]
        sent = []
        async def _dummy_app(scope, receive, send):
            raise AssertionError("should be intercepted by _download_wrap")
        async def _recv():
            return {"type": "http.request", "body": b"", "more_body": False}
        async def _send(ev):
            sent.append(ev)
        wrapped = S._download_wrap(_dummy_app)
        asyncio.run(wrapped({"type": "http", "method": "GET", "path": img_path}, _recv, _send))
        assert sent[0]["status"] == 200, sent
        hdrs = {k.lower(): v for k, v in sent[0]["headers"]}
        assert hdrs[b"content-type"] == b"image/png", hdrs
        assert hdrs[b"content-disposition"].startswith(b"inline;"), hdrs
        body_bytes = b"".join(ev.get("body", b"") for ev in sent[1:])
        assert body_bytes == png_bytes, f"body mismatch: {len(body_bytes)} vs {len(png_bytes)}"

        # 验证 _public_base_url：拒绝任意未配置的 Host，允许 trycloudflare.com 与显式 PUBLIC_DOMAIN
        with mock.patch.object(S, "PUBLIC_DOMAIN", ""), \
             mock.patch("fastmcp.server.dependencies.get_http_headers", return_value={"host": "mcp.example.com", "x-forwarded-proto": "https"}):
            assert S._public_base_url() == f"http://127.0.0.1:{S.PORT}"
        with mock.patch.object(S, "PUBLIC_DOMAIN", ""), \
             mock.patch("fastmcp.server.dependencies.get_http_headers", return_value={"host": "demo-tunnel.trycloudflare.com"}):
            assert S._public_base_url() == "https://demo-tunnel.trycloudflare.com"
        with mock.patch.object(S, "PUBLIC_DOMAIN", "mcp.example.com"):
            assert S._public_base_url() == "https://mcp.example.com"

        fake_clip = tmp / "fake-clip.png"
        fake_clip.write_bytes(png_bytes)
        with mock.patch.object(S, "_capture_clipboard_image", return_value=(fake_clip, "剪贴板图片（mock）")):
            r_clip = S.view_image(path="clipboard")
            assert "来源 剪贴板图片（mock）" in r_clip.content[0].text and "尺寸 4×3" in r_clip.content[0].text, r_clip
        with mock.patch.object(S, "_capture_screen_image", return_value=(fake_clip, "实时截屏（mock）")):
            r_scr = S.view_image(path="screen")
            assert "来源 实时截屏（mock）" in r_scr.content[0].text and "尺寸 4×3" in r_scr.content[0].text, r_scr
        print("[PASS] view_image 文件 / clipboard / screen 路由与临时内联图片直链全通过")

    print("ALL v2.9 FEATURE TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
