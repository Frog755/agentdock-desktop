"""Install and refresh bundled AgentDock Desktop documentation on the user's machine."""

from __future__ import annotations

import pathlib
from typing import Dict

from . import __version__
from .platform_compat import get_config_dir, get_data_dir

_DOC_FILES = (
    "AGENT_GUIDE.md",
    "CLASH_AND_TRAFFIC.md",
    "RUNBOOK.md",
)


def _source_docs_dir() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent / "docs"


def installed_docs_paths() -> Dict[str, pathlib.Path]:
    """Return expected installed paths for bundled docs in user data & config dirs."""
    docs_dir = get_data_dir() / "docs"
    cfg_dir = get_config_dir()
    return {
        "docs_dir": docs_dir,
        "agent_guide": cfg_dir / "AGENT_GUIDE.md",
        "docs_agent_guide": docs_dir / "AGENT_GUIDE.md",
        "clash_guide": docs_dir / "CLASH_AND_TRAFFIC.md",
        "runbook": docs_dir / "RUNBOOK.md",
    }


def ensure_installed_docs(force: bool = False) -> Dict[str, pathlib.Path]:
    """Copy/refresh bundled Markdown guides into ~/.local/share/agentdock/docs & config dir."""
    paths = installed_docs_paths()
    docs_dir = paths["docs_dir"]
    src_dir = _source_docs_dir()
    marker = docs_dir / ".docs_version"

    already_current = (
        not force
        and marker.is_file()
        and marker.read_text(encoding="utf-8", errors="ignore").strip() == __version__
        and paths["agent_guide"].is_file()
        and all((docs_dir / name).is_file() for name in _DOC_FILES)
    )
    if already_current:
        return paths

    docs_dir.mkdir(parents=True, exist_ok=True)
    for name in _DOC_FILES:
        src = src_dir / name
        if not src.is_file():
            continue
        content = src.read_text(encoding="utf-8")
        (docs_dir / name).write_text(content, encoding="utf-8")
        if name == "AGENT_GUIDE.md":
            paths["agent_guide"].parent.mkdir(parents=True, exist_ok=True)
            paths["agent_guide"].write_text(content, encoding="utf-8")

    marker.write_text(__version__ + "\n", encoding="utf-8")
    return paths
