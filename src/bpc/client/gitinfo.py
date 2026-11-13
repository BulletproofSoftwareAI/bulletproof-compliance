"""Repository and branch for a working directory, read from .git files (no git subprocess: hooks must be fast)."""

from __future__ import annotations

import re
from pathlib import Path

_GITHUB_RE = re.compile(r"github\.com[:/]([^/\s]+)/([^/\s]+?)(?:\.git)?/?$")


def _git_dir(start: Path) -> Path | None:
    for d in (start, *start.parents):
        dot = d / ".git"
        if dot.is_dir():
            return dot
        if dot.is_file():  # worktree or submodule: "gitdir: <path>"
            text = dot.read_text().strip()
            if text.startswith("gitdir:"):
                target = Path(text[7:].strip())
                return target if target.is_absolute() else (d / target).resolve()
    return None


def _origin_url(config_text: str) -> str:
    """remote.origin.url from a git config file (a minimal reader: configparser is slow to import)."""
    in_origin = False
    for raw in config_text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            head = line[1:line.find("]")] if "]" in line else ""
            name, _, sub = head.strip().partition(" ")
            in_origin = name.lower() == "remote" and sub.strip() == '"origin"'
            continue
        key, sep, value = line.partition("=")
        if in_origin and sep and key.strip().lower() == "url":
            return value.strip().strip('"')
    return ""


def repo_info(cwd: Path | str) -> dict[str, str]:
    """{"repo": "owner/name", "branch": "...", "commit": "<sha>"} with whatever could be read."""
    info: dict[str, str] = {}
    try:
        git = _git_dir(Path(cwd).resolve())
        if git is None:
            return info
        common = git
        if (git / "commondir").is_file():
            common = (git / (git / "commondir").read_text().strip()).resolve()
        head = (git / "HEAD").read_text().strip()
        if head.startswith("ref: refs/heads/"):
            info["branch"] = head[len("ref: refs/heads/"):]
            ref = (common / head[5:]).resolve()
            # A .git that did not come from git can name any file here (".." or a symlinked ref):
            # read the ref only inside the git directory, and report it only if it is a hash.
            if ref.is_relative_to(common.resolve()) and ref.is_file():
                commit = ref.read_text().strip()
                if re.fullmatch(r"[0-9a-f]{40,64}", commit):
                    info["commit"] = commit
        elif re.fullmatch(r"[0-9a-f]{40,64}", head):
            info["commit"] = head
        config = common / "config"
        m = _GITHUB_RE.search(_origin_url(config.read_text()) if config.is_file() else "")
        if m:
            info["repo"] = f"{m.group(1)}/{m.group(2)}"
    except (OSError, UnicodeDecodeError):
        pass
    return info
