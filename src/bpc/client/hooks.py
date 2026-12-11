"""Claude Code hook handler: turn hook events into declared agent records.

    bpc hook session-start | post-tool-use | stop    (hook JSON on stdin)

Rules: never block or fail the agent (always exit 0, swallow errors into a
log), never touch the network on the hot path (spool only; a detached
`bpc flush` sends), and never record content. Never silent about recording
nothing, either: at session start in a directory that is not connected, it
prints a message for the user and the agent (NOT_CONNECTED). Tool calls are recorded by tool
name and file paths; shell commands only as a salted hash, so identical
commands can be matched later without the command text leaving the machine.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

# Hooks start a fresh interpreter per event, so every import is paid on each tool call:
# typing, subprocess and secrets are kept off this path (TYPE_CHECKING idiom as in the stdlib).
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from .config import resolve, state_dir
from .gitinfo import repo_info
from .spool import enqueue

EVENTS = {"session-start", "post-tool-use", "stop"}
_NOT_CONNECTED_TEXT = (
    "bulletproof-compliance: this project is not connected to a compliance server, so this session's tool use "
    "is not recorded. The build's compliance report needs no server: run `bpc report` in the project. To record "
    "sessions as evidence, run `bpc connect <server> --project <id> --repo .`.")
# Claude Code shows systemMessage to the user and adds additionalContext to the agent's context.
NOT_CONNECTED = {"systemMessage": _NOT_CONNECTED_TEXT,
                 "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": _NOT_CONNECTED_TEXT}}
_PATH_KEYS = ("file_path", "path", "notebook_path")
MAX_PATHS = 20


def _salt() -> bytes:
    path = state_dir() / "command-salt"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(os.urandom(32))
        except FileExistsError:
            pass
    return path.read_bytes()


def command_hash(command: str) -> str:
    return hashlib.sha256(b"bpc.command.v1\x00" + _salt() + command.encode("utf-8")).hexdigest()


def _relative(value: str, cwd: str) -> str:
    """Repo-relative path; for files outside the working directory only the name (no home paths)."""
    p = Path(value)
    if not p.is_absolute():
        return value
    try:
        return str(p.resolve().relative_to(Path(cwd).resolve()))
    except (ValueError, OSError):
        return p.name


def _paths(tool_input: dict[str, Any], cwd: str) -> list[str]:
    raw = [tool_input.get(key) for key in _PATH_KEYS]
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        raw += [e.get("file_path") for e in edits if isinstance(e, dict)]
    found: list[str] = []
    for value in raw:
        if isinstance(value, str) and value:
            rel = _relative(value, cwd)
            if rel not in found:
                found.append(rel)
    return found[:MAX_PATHS]


def record_for(event: str, data: dict[str, Any]) -> dict[str, Any] | None:
    cwd = data.get("cwd") or os.getcwd()
    session = str(data.get("session_id", ""))[:128]
    attrs: dict[str, Any] = {"session_id": session, **repo_info(cwd), "agent": "claude-code"}
    if event == "session-start":
        model = data.get("model")
        if isinstance(model, dict):
            model = model.get("id") or model.get("display_name")
        if isinstance(model, str) and model:
            attrs["model"] = model[:100]
        attrs.update(event="start", source=str(data.get("source", ""))[:40])
        return {"type": "agent_session", "attrs": attrs, "idempotency_key": f"cc:{session}:start"}
    if event == "stop":
        attrs["event"] = "stop"
        return {"type": "agent_session", "attrs": attrs, "idempotency_key": f"cc:{session}:stop:{time.time_ns()}"}
    if event == "post-tool-use":
        tool = str(data.get("tool_name", ""))[:100]
        tool_input = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
        attrs["tool"] = tool
        paths = _paths(tool_input, cwd)
        if paths:
            attrs["paths"] = paths
        if tool == "Bash" and isinstance(tool_input.get("command"), str):
            attrs["command_sha256"] = command_hash(tool_input["command"])
        return {"type": "agent_action", "attrs": attrs,
                "idempotency_key": f"cc:{session}:{data.get('tool_use_id') or time.time_ns()}"}
    return None


def _background_flush() -> None:
    import subprocess
    import sys

    try:
        subprocess.Popen([sys.executable, "-m", "bpc.cli", "flush", "--quiet"], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                         close_fds=True)
    except OSError:
        pass


def run(event: str, stdin_text: str, *, flush: bool = True) -> int:
    try:
        if event not in EVENTS:
            raise ValueError(f"unknown hook event {event!r}")
        data = json.loads(stdin_text or "{}")
        conn = resolve(Path(data.get("cwd") or os.getcwd()))
        if conn is None:  # this directory is not connected to a compliance server: say so once, at session start
            if event == "session-start":
                print(json.dumps(NOT_CONNECTED))
            return 0
        body = record_for(event, data)
        if body is not None:
            enqueue(conn, body)
        if flush and event in ("session-start", "stop"):
            _background_flush()
    except Exception as exc:  # never break the agent
        try:
            log = state_dir() / "hooks.log"
            log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with open(log, "a") as fh:
                fh.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {event}: {type(exc).__name__}: {exc}\n")
        except OSError:
            pass
    return 0
