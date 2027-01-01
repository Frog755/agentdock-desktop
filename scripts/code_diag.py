"""Unified static code diagnostics runner & parsers (tsc, eslint, ruff, go vet, cargo check)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import pathlib
import re
import shutil
import subprocess
import threading
import time
from typing import Callable, Optional

_TSC_LINE_RE = re.compile(
    r"^(?P<file>.+?)\((?P<line>\d+),(?P<col>\d+)\):\s+(?P<sev>error|warning)\s+(?P<code>TS\d+):\s+(?P<msg>.+)$"
)
_ALL_LINTERS = ("tsc", "eslint", "ruff", "govet", "cargo")


@dataclass(frozen=True)
class Diagnostic:
    tool: str
    file: str
    line: int
    col: int
    severity: str  # "error" | "warning" | "info"
    code: str
    message: str


def _rel_file(raw: str, base: pathlib.Path) -> str:
    if not raw:
        return "<unknown>"
    try:
        p = pathlib.Path(raw)
        if p.is_absolute():
            return str(p.resolve().relative_to(base.resolve()))
    except ValueError:
        pass
    return raw


def parse_tsc_output(text: str, base: pathlib.Path) -> list[Diagnostic]:
    items: list[Diagnostic] = []
    for raw in (text or "").splitlines():
        m = _TSC_LINE_RE.match(raw.strip())
        if not m:
            continue
        items.append(Diagnostic(
            tool="tsc",
            file=_rel_file(m.group("file"), base),
            line=int(m.group("line")),
            col=int(m.group("col")),
            severity=m.group("sev").lower(),
            code=m.group("code"),
            message=m.group("msg").strip(),
        ))
    return items


def parse_eslint_json(text: str, base: pathlib.Path) -> list[Diagnostic]:
    raw = (text or "").strip()
    if not raw:
        return []
    start = raw.find("[")
    if start < 0:
        return []
    try:
        payload = json.loads(raw[start:])
    except ValueError:
        return []
    if not isinstance(payload, list):
        return []
    items: list[Diagnostic] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        fpath = _rel_file(str(entry.get("filePath") or ""), base)
        for msg in entry.get("messages") or []:
            if not isinstance(msg, dict):
                continue
            sev_num = msg.get("severity")
            sev = "error" if sev_num == 2 else "warning"
            items.append(Diagnostic(
                tool="eslint",
                file=fpath,
                line=int(msg.get("line") or 0),
                col=int(msg.get("column") or 0),
                severity=sev,
                code=str(msg.get("ruleId") or "eslint"),
                message=str(msg.get("message") or "").strip(),
            ))
    return items


def parse_ruff_json(text: str, base: pathlib.Path) -> list[Diagnostic]:
    raw = (text or "").strip()
    if not raw:
        return []
    start = raw.find("[")
    if start < 0:
        return []
    try:
        payload = json.loads(raw[start:])
    except ValueError:
        return []
    if not isinstance(payload, list):
        return []
    items: list[Diagnostic] = []
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        loc = entry.get("location") or {}
        code = str(entry.get("code") or "ruff")
        sev = "error" if code.startswith(("E9", "F")) else "warning"
        items.append(Diagnostic(
            tool="ruff",
            file=_rel_file(str(entry.get("filename") or ""), base),
            line=int(loc.get("row") or 0),
            col=int(loc.get("column") or 0),
            severity=sev,
            code=code,
            message=str(entry.get("message") or "").strip(),
        ))
    return items


def parse_govet_json(text: str, base: pathlib.Path) -> list[Diagnostic]:
    items: list[Diagnostic] = []
    dec = json.JSONDecoder()
    raw = text or ""
    idx = 0
    n = len(raw)
    while idx < n:
        brace = raw.find("{", idx)
        if brace < 0:
            break
        try:
            obj, end = dec.raw_decode(raw, brace)
            idx = end
        except ValueError:
            idx = brace + 1
            continue
        if not isinstance(obj, dict):
            continue
        for _pkg, analyzers in obj.items():
            if not isinstance(analyzers, dict):
                continue
            for analyzer, diags in analyzers.items():
                if not isinstance(diags, list):
                    continue
                for d in diags:
                    if not isinstance(d, dict):
                        continue
                    posn = str(d.get("posn") or "")
                    fpath, line, col = posn, 0, 0
                    parts = posn.rsplit(":", 2)
                    if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
                        fpath, line, col = parts[0], int(parts[1]), int(parts[2])
                    elif len(parts) >= 2 and parts[-1].isdigit():
                        fpath, line = ":".join(parts[:-1]), int(parts[-1])
                    items.append(Diagnostic(
                        tool="govet",
                        file=_rel_file(fpath, base),
                        line=line,
                        col=col,
                        severity="warning",
                        code=str(analyzer),
                        message=str(d.get("message") or "").strip(),
                    ))
    return items


def parse_cargo_json(text: str, base: pathlib.Path) -> list[Diagnostic]:
    items: list[Diagnostic] = []
    for raw in (text or "").splitlines():
        raw = raw.strip()
        if not raw.startswith("{"):
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if not isinstance(ev, dict) or ev.get("reason") != "compiler-message":
            continue
        msg = ev.get("message")
        if not isinstance(msg, dict):
            continue
        level = str(msg.get("level") or "").lower()
        if level not in ("error", "warning"):
            continue
        spans = msg.get("spans") or []
        primary = next((s for s in spans if isinstance(s, dict) and s.get("is_primary")), None)
        if primary is None and spans and isinstance(spans[0], dict):
            primary = spans[0]
        fpath = _rel_file(str((primary or {}).get("file_name") or ""), base)
        line = int((primary or {}).get("line_start") or 0)
        col = int((primary or {}).get("column_start") or 0)
        code_obj = msg.get("code")
        code = str(code_obj.get("code") if isinstance(code_obj, dict) else (code_obj or "rustc"))
        items.append(Diagnostic(
            tool="cargo",
            file=fpath,
            line=line,
            col=col,
            severity=level,
            code=code,
            message=str(msg.get("message") or "").strip(),
        ))
    return items


def detect_linters(base: pathlib.Path) -> list[str]:
    found: list[str] = []
    if (base / "tsconfig.json").is_file():
        found.append("tsc")
    if any(
        (base / name).is_file()
        for name in (
            "eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts",
            ".eslintrc", ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml",
        )
    ):
        found.append("eslint")
    if (base / "pyproject.toml").is_file() or (base / "ruff.toml").is_file() or any(base.glob("*.py")):
        found.append("ruff")
    if (base / "go.mod").is_file():
        found.append("govet")
    if (base / "Cargo.toml").is_file():
        found.append("cargo")
    return found


_MAX_RAW_BYTES = 2 * 1024 * 1024


def _read_bounded(stream, limit: int) -> tuple[str, bool]:
    buf = bytearray()
    truncated = False
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if len(buf) < limit:
            take = limit - len(buf)
            buf.extend(chunk[:take])
            if len(chunk) > take:
                truncated = True
        else:
            truncated = True
    return buf.decode("utf-8", errors="replace"), truncated


def _run_cmd(
    argv: list[str],
    cwd: pathlib.Path,
    timeout: float,
    env: Optional[dict[str, str]],
    popen_kwargs: Optional[dict],
    kill_fn: Optional[Callable[[int], None]],
) -> tuple[int, str, str, bool, bool]:
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env=env,
        **(popen_kwargs or {}),
    )
    timed_out = threading.Event()

    def _on_timeout() -> None:
        timed_out.set()
        if kill_fn is not None:
            kill_fn(proc.pid)
        else:
            try:
                proc.kill()
            except OSError:
                pass

    out_box: list[tuple[str, bool]] = [("", False)]
    err_box: list[tuple[str, bool]] = [("", False)]

    def _drain(stream, box):
        if stream is not None:
            try:
                box[0] = _read_bounded(stream, _MAX_RAW_BYTES)
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_box), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_box), daemon=True)
    t_out.start()
    t_err.start()

    timer = threading.Timer(max(1.0, float(timeout)), _on_timeout)
    timer.start()
    try:
        proc.wait()
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
    finally:
        timer.cancel()
    return proc.returncode or 0, out_box[0][0], err_box[0][0], timed_out.is_set(), (out_box[0][1] or err_box[0][1])


def select_linters(target_dir: pathlib.Path, linters: str = "auto") -> list[str]:
    req = (linters or "auto").strip().lower()
    if req == "auto":
        return detect_linters(target_dir)
    selected = [x.strip() for x in req.split(",") if x.strip() in _ALL_LINTERS]
    unknown = [x.strip() for x in req.split(",") if x.strip() and x.strip() not in _ALL_LINTERS]
    if unknown:
        raise ValueError(f"不支持的检测器: {', '.join(unknown)}（支持: {', '.join(_ALL_LINTERS)}）")
    return selected


def run_diagnostics(
    base: pathlib.Path,
    linters: str = "auto",
    max_items: int = 50,
    timeout: int = 30,
    *,
    env: Optional[dict[str, str]] = None,
    popen_kwargs: Optional[dict] = None,
    kill_fn: Optional[Callable[[int], None]] = None,
    path_filter: Optional[Callable[[pathlib.Path], bool]] = None,
) -> str:
    """Run detected or requested static analyzers and return a compact, uniform report."""
    if not base.exists():
        raise FileNotFoundError(f"路径不存在: {base}")
    target_dir = base if base.is_dir() else base.parent
    selected = select_linters(target_dir, linters=linters)

    if not selected:
        return f"[code_diagnostics] 目录: {target_dir}\n未检测到受支持的项目配置文件（tsc / eslint / ruff / go vet / cargo）。"

    budget = max(5.0, min(120.0, float(timeout or 30)))
    limit = max(1, min(300, int(max_items or 50)))
    deadline = time.monotonic() + budget
    all_diags: list[Diagnostic] = []
    summaries: list[str] = []
    failures: list[str] = []
    skipped_missing: list[str] = []
    executed_ok = 0

    for name in selected:
        remaining = deadline - time.monotonic()
        if remaining <= 1.0:
            summaries.append(f"{name}(failed: timeout budget exhausted)")
            failures.append(f"{name}: 总超时预算耗尽，未执行")
            continue
        t0 = time.perf_counter()
        argv: Optional[list[str]] = None
        parser: Optional[Callable[[str, pathlib.Path], list[Diagnostic]]] = None
        use_combined = False
        if name == "tsc":
            local_tsc = target_dir / "node_modules" / ".bin" / "tsc"
            exe = str(local_tsc) if local_tsc.is_file() else (shutil.which("tsc") or shutil.which("npx"))
            if exe and pathlib.Path(exe).name.lower().startswith("npx"):
                argv = [exe, "--no-install", "tsc", "--noEmit", "--pretty", "false"]
            elif exe:
                argv = [exe, "--noEmit", "--pretty", "false"]
            parser = parse_tsc_output
            use_combined = True
        elif name == "eslint":
            local_es = target_dir / "node_modules" / ".bin" / "eslint"
            exe = str(local_es) if local_es.is_file() else (shutil.which("eslint") or shutil.which("npx"))
            if exe and pathlib.Path(exe).name.lower().startswith("npx"):
                argv = [exe, "--no-install", "eslint", ".", "--format", "json"]
            elif exe:
                argv = [exe, ".", "--format", "json"]
            parser = parse_eslint_json
        elif name == "ruff":
            exe = shutil.which("ruff")
            if exe:
                argv = [exe, "check", "--output-format", "json", "."]
            parser = parse_ruff_json
        elif name == "govet":
            exe = shutil.which("go")
            if exe:
                argv = [exe, "vet", "-json", "./..."]
            parser = parse_govet_json
            use_combined = True
        elif name == "cargo":
            exe = shutil.which("cargo")
            if exe:
                argv = [exe, "check", "--message-format=json"]
            parser = parse_cargo_json

        if not argv or parser is None:
            summaries.append(f"{name}(skipped: not installed)")
            skipped_missing.append(name)
            continue
        try:
            rc, out, err, timed_out, truncated_raw = _run_cmd(argv, target_dir, remaining, env, popen_kwargs, kill_fn)
        except OSError as exc:
            summaries.append(f"{name}(failed: launch error)")
            failures.append(f"{name}: 启动失败 ({exc})")
            continue
        elapsed = time.perf_counter() - t0
        if timed_out:
            summaries.append(f"{name}(failed: timeout {elapsed:.1f}s)")
            failures.append(f"{name}: 执行超过 {elapsed:.1f}s 被中止")
            continue
        text = f"{out}\n{err}" if use_combined else out
        parsed = parser(text, target_dir)
        if path_filter is not None:
            filtered: list[Diagnostic] = []
            for d in parsed:
                cand = (target_dir / d.file) if not pathlib.Path(d.file).is_absolute() else pathlib.Path(d.file)
                try:
                    if path_filter(cand.resolve()):
                        continue
                except OSError:
                    pass
                filtered.append(d)
            parsed = filtered
        all_diags.extend(parsed)
        if truncated_raw:
            failures.append(f"{name}: 原始输出超过 {_MAX_RAW_BYTES // (1024 * 1024)} MiB 已截断，解析可能不完整")
        if not parsed and rc != 0:
            snippet = (err.strip() or out.strip()).splitlines()
            detail = " | ".join(line.strip() for line in snippet[:3] if line.strip())[:240] or f"exit code {rc}"
            summaries.append(f"{name}(failed: rc={rc}, {elapsed:.1f}s)")
            failures.append(f"{name} (exit {rc}): {detail}")
        else:
            executed_ok += 1
            summaries.append(f"{name}({len(parsed)} items, {elapsed:.1f}s)")

    sev_rank = {"error": 0, "warning": 1, "info": 2}
    all_diags.sort(key=lambda d: (sev_rank.get(d.severity, 3), d.file, d.line, d.col, d.tool))
    err_cnt = sum(1 for d in all_diags if d.severity == "error")
    warn_cnt = sum(1 for d in all_diags if d.severity == "warning")
    shown = all_diags[:limit]

    if executed_ok == 0:
        if skipped_missing and not failures:
            summary_line = (
                f"摘要: 检查未执行（全部 {len(skipped_missing)} 个检测器未安装："
                f"{', '.join(skipped_missing)}；不可作为零错误依据）"
            )
        else:
            summary_line = (
                f"摘要: 检查未完成（未成功运行任何检测器；异常/失败 {len(failures)} 个"
                + (f"，未安装 {len(skipped_missing)} 个" if skipped_missing else "")
                + "）"
            )
    else:
        extras: list[str] = []
        if failures:
            extras.append(f"异常/失败检测器: {len(failures)} 个（结果不完整）")
        if skipped_missing:
            extras.append(f"未安装已跳过: {', '.join(skipped_missing)}")
        extra_note = f" | {' · '.join(extras)}" if extras else ""
        summary_line = f"摘要: {err_cnt} errors, {warn_cnt} warnings（展示 {len(shown)}/{len(all_diags)}）{extra_note}"

    lines = [
        f"[code_diagnostics] 目录: {target_dir} | 检测器: {', '.join(summaries)}",
        summary_line,
    ]
    for fmsg in failures:
        lines.append(f"⚠ 失败详情: {fmsg}")
    for idx, d in enumerate(shown, 1):
        loc = f"{d.file}:{d.line}:{d.col}" if d.line else d.file
        lines.append(f"{idx}. [{d.tool}/{d.code}] {loc} ({d.severity}): {d.message}")
    if len(all_diags) > len(shown):
        lines.append(f"…[其余 {len(all_diags) - len(shown)} 条已省略，可调大 max_items 或指定 linters]…")
    return "\n".join(lines)
