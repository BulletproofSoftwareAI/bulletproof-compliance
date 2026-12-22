"""MCP server (stdio) so any agent can record evidence and ask for human gates.

    bpc mcp     (needs the [mcp] extra)

It uses the same connection as the CLI (`bpc connect`, or `.bpc.json` in the
repo), so everything it writes is `declared` evidence. There is deliberately
no tool to decide a gate: decisions need a person in the portal with a fresh
TOTP code, and the server would refuse one sent with an ingest token anyway.
"""

from __future__ import annotations

import base64
import hashlib
import urllib.parse
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from .client.commands import expiry_date
from .client.config import ClientConfigError, Connection, resolve
from .client.spool import enqueue, flush, send_now
from .client.transport import TransportError, request

MAX_EVIDENCE_BYTES = 5 * 1024 * 1024
INSTRUCTIONS = (
    "Record compliance evidence for this project. Log significant actions with audit_log, attach artefacts with "
    "evidence_add, and call gate_request before risky steps (deploys, data migrations, security changes), then "
    "wait for gate_status to report approved. You cannot approve gates yourself."
)


try:  # the SDK's ToolError is the one whose message reaches the model
    from mcp.server.mcpserver.exceptions import ToolError
except ImportError:  # [mcp] extra not installed; main() explains
    class ToolError(Exception):  # type: ignore[no-redef]
        pass


def server_version() -> str:
    """The installed package version, reported to clients as serverInfo.version."""
    try:
        return version("bulletproof-compliance")
    except PackageNotFoundError:  # pragma: no cover - running from a source tree
        return "0+source"


def _conn(cwd: Path | None) -> Connection:
    try:
        conn = resolve(cwd)
    except ClientConfigError as exc:
        raise ToolError(str(exc)) from exc
    if conn is None:
        raise ToolError("this project is not connected to a compliance server; run `bpc connect` first")
    return conn


def _queue(conn: Connection, body: dict[str, Any]) -> dict[str, Any]:
    key = enqueue(conn, body)
    rep = flush(conn)
    return {"idempotency_key": key, "sent": rep.sent, "waiting": rep.pending,
            "note": f"server unreachable, kept in the local spool: {rep.unreachable}" if rep.unreachable else "stored"}


def _get(conn: Connection, path: str) -> Any:
    try:
        status, out = request("GET", f"{conn.server}/v1/projects/{conn.project}{path}", token=conn.token)
    except TransportError as exc:
        raise ToolError(str(exc)) from exc
    if status != 200:
        raise ToolError(f"server answered {status}: {out.get('error') if isinstance(out, dict) else ''}")
    return out


def build_server(cwd: Path | None = None):  # type: ignore[no-untyped-def]
    from mcp.server.mcpserver import MCPServer

    server = MCPServer("bulletproof-compliance", instructions=INSTRUCTIONS, version=server_version())
    root = (cwd or Path.cwd()).resolve()

    @server.tool(description="Record a significant action or decision in the compliance ledger (declared).")
    def audit_log(message: str, category: str = "general") -> dict[str, Any]:
        return _queue(_conn(root), {"type": "log", "attrs": {"message": message[:2000], "category": category[:60]}})

    @server.tool(description="Attach evidence: a file inside the project (path) or text content (name + text). "
                             "Set expires (YYYY-MM-DD, last valid day) for evidence that lapses, such as a certificate.")
    def evidence_add(name: str, path: str | None = None, text: str | None = None,
                     expires: str | None = None) -> dict[str, Any]:
        if (path is None) == (text is None):
            raise ToolError("give exactly one of path or text")
        try:
            last_day = None if expires is None else expiry_date(expires)
        except ClientConfigError as exc:
            raise ToolError(str(exc)) from exc
        if path is not None:
            target = (root / path).resolve()
            if root not in (target, *target.parents) or not target.is_file():
                raise ToolError("path must be a file inside the project directory")
            data = target.read_bytes()
        else:
            data = text.encode("utf-8")
        if len(data) > MAX_EVIDENCE_BYTES:
            raise ToolError("evidence is over 5 MiB")
        attrs = {"name": name[:200], "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
        if last_day is not None:
            attrs["expires"] = last_day
        return _queue(_conn(root), {"type": "evidence", "attrs": attrs,
                                    "payload_b64": base64.b64encode(data).decode("ascii")})

    @server.tool(description="Report a security or quality incident (declared).")
    def incident_report(summary: str, severity: str = "medium") -> dict[str, Any]:
        if severity not in ("low", "medium", "high", "critical"):
            raise ToolError("severity must be low, medium, high or critical")
        return _queue(_conn(root), {"type": "incident_report",
                                    "attrs": {"summary": summary[:2000], "severity": severity}})

    @server.tool(description="Ask a human to approve a risky step. Returns a gate id; poll gate_status.")
    def gate_request(title: str, reason: str = "", pr: int | None = None) -> dict[str, Any]:
        conn = _conn(root)
        attrs: dict[str, Any] = {"title": title[:200], "reason": reason[:2000]}
        if pr is not None:
            attrs["pr"] = pr
        try:
            status, out = send_now(conn, {"type": "gate_request", "attrs": attrs})
        except TransportError as exc:
            raise ToolError(f"cannot reach the compliance server to open a gate: {exc}") from exc
        if status not in (200, 201):
            raise ToolError(f"gate refused ({status}): {out.get('error') if isinstance(out, dict) else out}")
        return {"gate_id": out["gate_id"], "status": "open"}

    @server.tool(description="Status of a gate: open, approved or rejected.")
    def gate_status(gate_id: str) -> dict[str, Any]:
        out = _get(_conn(root), f"/gates/{gate_id}")
        return {k: out[k] for k in ("id", "title", "status", "decided_ts")}

    @server.tool(description="This project's compliance status: records, checkpoint, open gates, documents.")
    def compliance_status() -> dict[str, Any]:
        return _get(_conn(root), "/status")

    @server.tool(description="Internal control results for this project: satisfied, failing, stale or "
                             "no_population, with what fails and the ledger records each result cites.")
    def controls_status() -> list[dict[str, Any]]:
        return [{k: c[k] for k in ("control", "title", "status", "detail", "failing_count", "failing")}
                for c in _get(_conn(root), "/controls")["controls"]]

    @server.tool(description="Framework requirements and how this project meets them (met, gap, attention, "
                             "no_activity, not_covered). A law such as gdpr-2016-679 has other states "
                             "(evidence_incomplete, no_evidence): they say what evidence there is, not that the "
                             "law is met. Frameworks: nist-ssdf-1.1, nist-ai-rmf-1.0, "
                             "aicpa-tsc-2017, iso-27001-2022-a8, slsa-1.2. Optionally one requirement id, "
                             "or only the requirements that need work.")
    def requirement_status(framework: str, requirement: str | None = None,
                           needs_work: bool = False) -> list[dict[str, Any]]:
        out = _get(_conn(root), f"/controls?framework={urllib.parse.quote(framework, safe='')}")
        reqs = out["frameworks"][framework]["requirements"]
        if requirement is not None:
            reqs = [r for r in reqs if r["requirement"] == requirement]
            if not reqs:
                raise ToolError(f"{framework} has no requirement {requirement!r}")
        if needs_work:
            reqs = [r for r in reqs if r["status"] in ("gap", "attention", "not_covered", "evidence_incomplete", "no_evidence")]
        return reqs

    @server.tool(description="List issued compliance documents for this project.")
    def docs_list() -> list[dict[str, Any]]:
        return _get(_conn(root), "/status")["documents"]

    @server.tool(description="Get an issued document's Markdown by doc_id.")
    def doc_get(doc_id: str) -> str:
        out = _get(_conn(root), f"/documents/{doc_id}/markdown")
        return out.decode("utf-8") if isinstance(out, bytes) else str(out)

    return server


def main() -> None:
    try:
        server = build_server()
    except ImportError as exc:
        raise ClientConfigError("the MCP server needs the [mcp] extra: pip install 'bulletproof-compliance[mcp]'") from exc
    server.run("stdio")
