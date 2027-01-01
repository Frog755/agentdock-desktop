<div align="center">

# AgentDock Desktop

**Cross-platform local MCP desktop control center · 4-step setup wizard · Cloudflare Tunnel & watchdog**

**English** | [简体中文](README.zh-CN.md)

[![Release](https://img.shields.io/github/v/release/Frog755/agentdock-desktop?include_prereleases&style=flat-square&color=6366f1)](https://github.com/Frog755/agentdock-desktop/releases)
[![Build & Test](https://img.shields.io/github/actions/workflow/status/Frog755/agentdock-desktop/release.yml?style=flat-square&label=CI%20%2F%20Build)](https://github.com/Frog755/agentdock-desktop/actions/workflows/release.yml)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-38bdf8?style=flat-square)](#quick-start)
[![Python](https://img.shields.io/badge/python-3.10%2B-1fa463?style=flat-square)](#repository-structure-and-development)
[![License: MIT](https://img.shields.io/badge/license-MIT-black?style=flat-square)](LICENSE)

Let web-based AI assistants like **ChatGPT, Claude, Gemini, and AWS Quick** operate your Windows or Linux development environment through a unified, guarded **MCP (Model Context Protocol)** gateway.

[Preview](#preview) · [Quick Start](#quick-start) · [AI-Assisted Deployment](#ai-assisted-deployment-prompt) · [Security Guardrails](#core-features-and-security-guardrails) · [MCP Tools](#built-in-mcp-tools-18)

</div>

---

## Architecture Overview

AgentDock Desktop uses a **"lightweight system tray + local web control plane"** architecture. The local console is strictly bound to `127.0.0.1:18322` with `Host` and `Origin` validation and is never exposed to the public internet. External AI platforms reach the local MCP server only through a Cloudflare Tunnel isolated behind a high-entropy `SECRET` path.

```mermaid
flowchart LR
  subgraph Cloud["Web AI Platforms (Custom Connectors)"]
    WebAI["ChatGPT · Claude · Gemini · AWS Quick"]
  end

  subgraph Edge["Encrypted Public Tunnel (Optional Clash Egress Switching)"]
    CF["Cloudflare Tunnel<br/>Quick / Named Token / config.yml"]
  end

  subgraph Host["Local AgentDock Desktop (Windows / Linux)"]
    MCP["FastMCP Server<br/>127.0.0.1:8322/&lt;SECRET&gt;/mcp"]
    Guard["Security Guardrails · Trash · Write Allowlist · Snapshot Rollback"]
    Ctrl["Local Control Center (localhost only)<br/>http://127.0.0.1:18322<br/>One-click Web Self-Update"]
    Tray["Native System Tray (Win32 ctypes / Linux D-Bus SNI · Zero Qt)<br/>Green/Yellow/Red Status · Self-Healing Watchdog"]
  end

  WebAI -->|"HTTPS /<SECRET>/mcp"| CF --> MCP
  MCP --> Guard
  Tray <--> Ctrl
  Ctrl -->|"Process Supervision / systemd / Logs / Node Switch"| MCP
  Ctrl -->|"Health Probe / Reconnect"| CF
```

---

## Preview

> The control center UI is a single self-contained HTML file with embedded fonts and vector icons so it opens instantly even offline. Status updates stream in real time via Server-Sent Events (`/api/events`). On first launch, a 4-step setup wizard guides you through configuration. Screenshots below use redacted demo data (the desktop UI is currently in Simplified Chinese).

### 1. Overview Dashboard & 4-Step Setup Wizard

| Overview (live Dock: AI platforms / MCP gateway / Tunnel / Guardrails · tool activity) | First-run Setup Wizard (environment check · Secret · workspace & guardrails · tunnel) |
| :---: | :---: |
| ![AgentDock Overview](docs/images/overview.png) | ![AgentDock Wizard](docs/images/wizard.png) |

### 2. Platform Connections, Services & Network, and Settings

| Connect (redacted public URL toggle · detected platforms · connector guides for 4 web AIs) | Services & Network (MCP server · tunnel edge · self-healing watchdog · Clash node switch) |
| :---: | :---: |
| ![AgentDock Connect](docs/images/connect.png) | ![AgentDock Network](docs/images/network.png) |

<details>
<summary>Expand: System Settings (Connection & Access / Security & Permissions / App & Updates / Advanced & Maintenance, unified save bar)</summary>

![AgentDock Settings](docs/images/settings.png)

</details>

---

## Connecting Web AI Platforms (Custom Connectors)

AgentDock is designed to give **web-based AI** assistants controlled access to local files, terminals, and memory. (Local CLI/IDE tools already have direct local access and do not need to go through AgentDock.)

- **ChatGPT Web**: `Settings → Apps / Connectors → Advanced → Developer Mode` → `Create`, paste the public MCP URL, and set Authentication to `No authentication`.
- **Claude Web (claude.ai)**: `Settings → Connectors → Add custom connector`, paste the public MCP URL, and leave OAuth fields empty.
- **Gemini Web (gemini.google.com)**: Make sure **Keep Activity** and the public tunnel are enabled → `Settings → Connected Apps → Custom apps → Add a custom app`, paste the public MCP URL (Streamable HTTP) and save. Mention `@AgentDock` in chat to invoke it.
- **AWS Quick Web**: `Integrations / Connectors` → create a new `MCP` custom connector, paste the public MCP URL, and choose no authentication.

---

### Share Read/Review-Only Copies of Files

In desktop managed mode, open **System Settings → Connector Grants (`连接器授权`) → Create Temporary Connector (`创建临时连接器`)**. Create a separate link for each client. Choose read-only or feedback-enabled mode, pick an expiration window, and select UTF-8 text files. Verify the filenames and copy the URL — it cannot be viewed again after closing the dialog. Public clients require an active tunnel.

- Each grant shares 1–20 text copies totaling no more than 512 KiB. Recipients can list and read copies with pagination; feedback mode also allows up to 20 plain-text comments. Each link allows up to 1,000 calls. Review file contents for secrets before sharing.
- Subsequent local edits are not synced after sharing. Click **Refresh Grants & Feedback (`刷新授权与反馈`)** to inspect call counts, last-used timestamps, and comments. Revoking invalidates new requests and removes the copies and feedback from the grant store. Access stops immediately upon expiration; expired records are cleaned up the next time grants are created or managed. Content already read cannot be recalled.
- The URL itself is the access credential. The full gateway URL retains access to all original tools and is intended for trusted clients. Temporary links are independent from the full URL; when rotating the master secret, revoke any unneeded temporary grants separately.

### Editing Settings and Checking Runtime State

Before saving, you can review pending changes, when each takes effect, and any older settings queued for the next restart. After a save-only update, choose **Restart & Apply (`重启并应用`)** in System Settings. Within the same desktop session, before saving again, you can preview and undo the previous standard setting change. Changes to the access secret, tunnel token, and initial setup do not retain undo snapshots. Configuration revisions are valid only for the current desktop process. Changing the console port requires restarting the desktop app.

## Quick Start

For straightforward version management, desktop shortcuts, and **one-click online updates from the web console**, the standard installer / single-file image is recommended on both Windows and Linux (no Python environment required).

Download the build for your platform from the [Releases page](https://github.com/Frog755/agentdock-desktop/releases):

| Platform | Recommended Package | Notes |
|---|---|---|
| **Windows (x64)** | **`AgentDock-Setup-x64.exe`** | Standard graphical installer (per-user, no admin/UAC required). Creates desktop & Start Menu shortcuts and an uninstaller, and supports one-click in-app updates from the web console. |
| **Linux (x86_64)** | **`AgentDock-x86_64.AppImage`** | Single-file executable: `chmod +x AgentDock-x86_64.AppImage && ./AgentDock-x86_64.AppImage`. Registers desktop & application menu entries on first launch and supports one-click whole-package upgrades. |

> **Windows first-run tip**: If an unsigned installer triggers Windows SmartScreen, click **More info → Run anyway**.

<details>
<summary>Alternatives: portable archives / running from source</summary>

* **Portable archives**: Releases also include `AgentDock-windows-x64.zip` and `AgentDock-linux-x86_64.tar.gz`. Extract and run `AgentDock.exe` / `AgentDock` directly (recommended only when you cannot install or need a custom directory for debugging).
* **Run from source (development)**:

```bash
git clone https://github.com/Frog755/agentdock-desktop.git
cd agentdock-desktop

python -m venv .venv

# Linux / macOS:
.venv/bin/pip install -e .
.venv/bin/python -m agentdock_desktop

# Windows PowerShell:
# .venv\Scripts\pip install -e .
# .venv\Scripts\python -m agentdock_desktop
```

</details>

#### Common CLI Flags

| Flag | Description |
|---|---|
| `--no-open` | Start the service and system tray in the background without opening a browser window |
| `--no-tray` | Headless mode (starts only the `127.0.0.1:18322` web console and managed processes) |
| `--install-desktop` | Create desktop and application menu shortcuts (Windows and Linux) |

---

## AI-Assisted Deployment Prompt

If you are using a local AI coding assistant, copy the prompt below so it automatically downloads, verifies, and launches the official **`AgentDock-Setup-x64.exe`** (Windows) or **`AgentDock-x86_64.AppImage`** (Linux) from GitHub Releases:

```text
Please download and deploy the latest official AgentDock Desktop release from GitHub Releases (use the official installer/AppImage, do not clone source into a venv):
1. Detect the current OS (Windows x64 or Linux x86_64).
2. Query the latest release of Frog755/agentdock-desktop and verify SHA256SUMS.txt:
   - Windows x64: download `AgentDock-Setup-x64.exe` and install silently (`/VERYSILENT /NORESTART` or launch the setup wizard)
   - Linux x86_64: download `AgentDock-x86_64.AppImage` to `~/.local/bin/AgentDock-x86_64.AppImage` and run `chmod +x`
3. Start AgentDock in the background (you may pass `--no-open` on Linux; desktop shortcuts are registered on first run) and wait until `http://127.0.0.1:18322/api/health` returns `{"ok": true}`.
4. Report the install path and process status, and remind me to open http://127.0.0.1:18322/ (if uninitialized, follow the 4-step setup wizard).
```

<details>
<summary>Expand: developer source deployment prompt</summary>

```text
Please clone the source code and start an AgentDock Desktop development environment on this machine:
1. Check git, python (>= 3.10), and the current OS (Windows or Linux).
2. Clone https://github.com/Frog755/agentdock-desktop.git into the working directory (or run `git pull` on `main` if it already exists).
3. Create a `.venv` virtual environment and install dependencies with `pip install -e ".[dev]"`.
4. Run unit tests to verify the environment: `python -m unittest discover -v`.
5. Start `python -m agentdock_desktop --no-open` in the background and confirm `http://127.0.0.1:18322/api/health` returns `{"ok": true}`.
```

</details>

---

## Core Features and Security Guardrails

- **v4 Connection Stability & Efficiency** (see [CHANGELOG.md](CHANGELOG.md), in Chinese)
  - **Fewer unexpected disconnects**: Server keep-alive idle timeout is set to 120 seconds, longer than `cloudflared`'s default 90-second origin connection reuse window, avoiding random 502 errors on reused POST connections. Named tunnels automatically restart `cloudflared` if edge connections stay at `0` for 90 seconds.
  - **Quiet self-healing**: Crashed processes restart with exponential backoff (`0 / 10 / 20 / 40 … 300s`). Each outage triggers only three notifications: initial failure, entering backoff, and recovery. `/api/status` exposes a `conditions` field reporting state, reason, and start time for Server, Tunnel, Public endpoint, and Clash.
  - **Faster commands & clearer output**: On Linux, `pidfd` waits for process exit so `process wait` returns immediately when a task finishes. Long outputs keep a single accurate truncation notice stating how many lines and bytes were omitted.
  - **Lower control-plane overhead**: Console status updates use SSE push. Health probes cache tool call logs (~4× faster). Local health checks skip access logging, and secrets are always redacted from logs.
- **4-Step Out-of-the-Box Setup Wizard**
  1. **Environment check**: Detects Windows / Linux, checks port conflicts, and supports **one-click download and installation of official `cloudflared`** with SHA-256 verification.
  2. **Flexible Secret setup**: Generate a **28-character high-entropy random secret** in one click, or enter a **custom fixed secret** (with live strength meter and risk warnings) to keep a stable URL across platforms.
  3. **Workspace & approval policy**: Visually configure the default workspace and writable root allowlist (`AGENTDOCK_ROOTS`). Under Settings → Security & Permissions → Operation permissions, choose Standard (default) or Allow all (read/write), save and restart the gateway, then refresh the connector. Allow all declares every tool read-only (`readOnlyHint`), so web clients can read, write and run commands without per-call approval; use it for trusted connections only. Both modes keep write limits and deletion protections.
  4. **Public tunnel & proxy failover**: Supports zero-config `trycloudflare.com` quick tunnels, Cloudflare `Tunnel Token`, existing `~/.cloudflared/config.yml`, and localhost-only mode. Automatically detects local Clash / Mihomo (HTTP API or Linux Unix socket) for live egress node switching.
- **Defense-in-Depth Security**
  - **Control-plane isolation**: The web console listens strictly on `127.0.0.1:18322` behind `LocalhostSecurityMiddleware`, validating `Host` and `Origin` against DNS rebinding and CSRF. It is never exposed through the tunnel.
  - **Path, sensitive-read & bidirectional privacy guardrails**: Read-side protection blocks sensitive credential files (`.env`, SSH keys, `.pem`/`.key`, etc., with customizable allowlist) while keeping `.env.example` readable. Optional bidirectional privacy masking redacts secrets/PII into memory-only placeholders on outbound responses and restores them safely (fail-closed) on inbound edits. All writes/edits/deletes remain strictly restricted to `AGENTDOCK_ROOTS`, and `strict` mode redirects hard deletes to `recycle_delete` with pre-write snapshots and batch rollback.
  - **Dynamic tool hot-reload & resilience**: Toggle individual MCP tools live from Settings without restarting the gateway or rotating quick-tunnel URLs, backed by live state reconciliation and zero implicit restarts on failure. Public health probes detect Clash/Mihomo FakeIP (`198.18.0.0/15`) and fall back to DoH + direct-IP TLS SNI checks; Windows managed processes use native Job Objects (`KILL_ON_JOB_CLOSE` + `BREAKAWAY_OK`) so orphans are cleaned up while `run_background` tasks survive server restarts.
  - **Optional kernel sandbox (Linux)**: Set `AGENTDOCK_SANDBOX=bwrap` (Bubblewrap) to mount root read-only and allow writes only inside allowlisted directories.
  - **Zero-Qt native tray & one-click web updates**: Native Win32 (`ctypes`) and Linux D-Bus SNI (`jeepney`) trays eliminate Qt/PySide6 packaging bloat. On Linux, existing `systemd --user` units can be adopted automatically. Check GitHub Releases, verify `SHA256SUMS.txt`, and upgrade/restart directly from the web console (supports frozen bundles, AppImage, Git checkout, and pip installs). One-click `cloudflared` installation also verifies official SHA-256 checksums.

---

## Built-in MCP Tools (18)

| Category | Tool | Capabilities |
|---|---|---|
| **Commands & Processes** | `run_command` | Cross-platform command execution (Linux Bash / Windows PowerShell) with batching, auto-backgrounding for long commands, concurrency slot control, and head/tail truncation |
| | `run_background` | Launch long-running tasks in a detached session with persistent log files without blocking the main command slot |
| | `process` | Background process management: `list` / `tail` / `wait` / `kill` (trackable across restarts) |
| | `ssh_x5` | Controlled SSH execution channel with optional password management via environment variables or credential file |
| **Files & Code** | `read_file` | Streaming reads with line numbers, single/multi-file batching, line-range pagination, large-file outlines, and native `.pdf` / `.docx` / `.xlsx` extraction |
| | `write_file` | Create/overwrite/append with write-allowlist checks and automatic pre-overwrite snapshots |
| | `edit_file` | Exact string replacement and atomic multi-file batch edits; suggests the closest matching snippet on failure |
| | `apply_patch` | Apply unified diff patches (validate before writing; rejects path traversal and file-deletion patches) |
| | `list_dir` | Directory listing with multi-directory support and recursion depth control |
| | `search_files` | Fast regex filename search that automatically skips `.git`, `node_modules`, and `.venv` |
| | `grep_files` | Multi-pattern content search powered by ripgrep (falls back to pure Python when `rg` is missing) |
| | `code_diagnostics` | Read-only project linter/typecheck runner (`tsc` / `eslint` / `ruff` / `go vet` / `cargo check`) with explicit failure and missing-tool reporting |
| **Safety & Recovery** | `recycle_delete` | Sole deletion path (moves to system trash), with `snapshots` inspection and one-click batch `rollback` |
| | `git_restore` | Automatically backs up tracked files to `.agentdock-backup/` before restoring via Git |
| **System & Memory** | `get_system_info` | Returns OS info, tool versions, allowlist roots, guardrail mode, and shared memory index in one call |
| | `memory` | Cross-platform local shared memory engine (`index` / `get` / `search` / `inbox` / `upsert` / `consolidate` / `archive`) with plaintext secret blocking |
| | `view_image` | Inspect images (auto-downsampled when oversized); supports direct clipboard and screenshot capture on Linux |
| | `computer_use` | Controlled desktop GUI automation bridge (requires explicit opt-in configuration) |

---

## Repository Structure and Development

```text
agentdock-desktop/
├── agentdock_desktop/
│   ├── __main__.py         # Module entry point (python -m agentdock_desktop)
│   ├── app.py              # Single-instance check, control-plane server & tray lifecycle
│   ├── config.py           # Cross-platform config storage, secret strength check & cloudflared discovery
│   ├── platform_compat.py  # Windows / Linux process trees, shell, autostart & cloudflared download
│   ├── supervisor.py       # Reconciliation loop (backoff · conditions · edge reconnect), probes & Clash integration
│   ├── tray.py             # Native Win32 ctypes / Linux D-Bus SNI tray controller & smart browser routing
│   ├── tray_win32.py       # Pure-stdlib 64-bit Win32 Shell_NotifyIconW native tray backend
│   ├── tray_linux_sni.py   # Pure-Python jeepney D-Bus StatusNotifierItem (SNI) tray backend
│   ├── net_probe.py        # FakeIP detection, DoH + direct-IP TLS SNI probe & cancel-storm tracker
│   ├── updater.py          # Cross-platform release check, SHA-256 verification & self-update orchestration
│   ├── web_api.py          # Local Starlette API, /api/events SSE stream, hot-reload reconciliation & Host/Origin security
│   └── ui/index.html       # Single-file web console (wizard + dashboard + WebGL Dock, embedded fonts/icons)
├── scripts/
│   ├── server.py           # FastMCP gateway & implementation of all 18 core tools
│   ├── agent_rules.py      # Agent rules contract delivered during MCP initialize handshake
│   ├── code_diag.py        # Read-only code diagnostics runner and output parsers
│   ├── privacy_mask.py     # Bidirectional secret/PII masking engine with fail-closed restore
│   ├── sensitive_paths.py  # Read-side sensitive file/directory matcher and allowlist
│   ├── memory_store.py     # Cross-platform local shared memory engine
│   └── trash_core.py       # Trash deletion target validation and resolution core
├── tests/                  # Unit, integration, MCP golden (18 tools), Windows Job Object & Playwright browser E2E tests
│   └── golden/mcp/         # MCP behavioral golden fixtures (re-record with UPDATE_GOLDEN=1)
├── docs/images/            # README demo screenshots (rendered in redacted demo mode)
├── agentdock.spec          # PyInstaller spec for Windows & Linux builds
├── pyproject.toml
└── .github/workflows/release.yml
```

### Running Tests and Local Builds

```bash
# Run all unit tests (including MCP golden tests; golden cases run on Linux only)
pip install -e ".[dev]"
python -m unittest discover -v

# Server guardrail & tool tests (Linux)
python scripts/guard_test.py && python scripts/exit_and_batch_test.py && python scripts/read_budget_test.py

# Build locally with PyInstaller (outputs dist/AgentDock/)
pip install -e ".[build]"
pyinstaller --noconfirm agentdock.spec

# Linux frozen binary (on Windows, replace path with dist/AgentDock/AgentDock.exe)
python packaging/verify_release.py --frozen dist/AgentDock/AgentDock

# Isolated Python environment with a non-editable wheel installed
python packaging/verify_release.py --wheel-python /path/to/venv/bin/python
```

The verification script launches the console and real gateway in a temporary user directory on random loopback ports with public tunneling disabled. It checks the bundled UI, settings preview & apply, scoped reads, write receipts, undo, and native tray backend probing (`--probe-tray-backend`). On Linux, it also verifies bundled trash shims. You can optionally pass `--browser /path/to/python` pointing to an interpreter with Playwright and Chromium installed. The Linux release workflow verifies SHA-256 checksums for `appimagetool` and its runtime; if upstream continuous assets change, review and update both digests.

---

## License

This project is open source under the [MIT License](LICENSE).
