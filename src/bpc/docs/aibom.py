"""The AI-BOM: which models, agents, tools and MCP servers helped build a project.

The bill of materials is a CycloneDX 1.7 JSON document, with a Markdown and
sealed PDF summary beside it. It is built from the agent records the Claude
Code plugin hooks send (`bpc.client.hooks`):

- `agent_session` (event start or stop): `agent`, `session_id`, `repo`,
  `branch`, `commit`, and on start the `model` the session ran;
- `agent_action` (one per tool call): the same plus `tool`, `paths` and, for
  shell commands, a salted `command_sha256`;
- `model_use`, which an ingest token may also write; its `model` is counted the
  same way the AI provenance record counts it.

Claude Code names MCP tools `mcp__<server>__<tool>`, so MCP servers and their
tools are read from `tool`. Every one of these records comes in with a project
ingest token, so everything here is *declared* by the agent's own tooling:
bpcd did not observe it, and the BOM, its properties and the summary say so.
Records of these types at any other assurance level cannot come from a real
client and are ignored.

The subject is `{"scope": "project"}`: all AI use up to the evidence cut-off,
which is what a BOM of the project's development means. An optional period
(`{"scope": "project", "period": {"start", "end"}}`, by received time, start
inclusive) gives the same view for one review period; like the change pack it
can only be issued once the period has ended, so a period AI-BOM never changes
when later records arrive.

The summary adds how many merged AI-assisted changes had an independent
approval, judged by the AI provenance model exactly as the `only_ai` control
judges it: a merge without a change record cannot be shown to be free of AI,
so it counts as not approved.

The serial number is derived from the document subject and stays the same when
the AI-BOM is reissued; CycloneDX's `version` is the document version, so a
reissue is a new version of the same BOM. The timestamp is the checkpoint time.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core.ledger import Ledger
from ..core.signing import Signer
from . import base, changepack, provenance
from .base import CheckpointRef, DocumentError, json_bytes
from .issue import DocumentKind, IssuedDocument, Seal, generator_version, issue_document

DOC_TYPE = "ai-bom"
SPEC_VERSION = "1.7"
SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.7.schema.json"
AGENT_TYPES = provenance.AGENT_TYPES
DECLARED = "declared"
APPROVAL_CHECK = "independent-approval"
UNNAMED_AGENT = "unidentified agent"
DECLARED_NOTE = (
    "Everything in this AI-BOM is declared: it was reported by the agent's own tooling (Claude Code plugin hooks "
    "or another client holding the project's ingest token), not observed by bpcd. Names are shown exactly as "
    "recorded.")


def check_subject(subject: dict[str, Any]) -> tuple[str, str] | None:
    """The period (start, end) of an AI-BOM subject, or None for the whole project."""
    if not isinstance(subject, dict) or subject.get("scope") != "project" or set(subject) - {"scope", "period"}:
        raise DocumentError('the subject must be {"scope": "project"}, optionally with a period')
    return changepack.check_period(subject) if "period" in subject else None


def stem(subject: dict[str, Any]) -> str:
    p = subject.get("period")
    return f"aibom-{p['start'][:10]}_{p['end'][:10]}" if p else "aibom"


def agent_records(ledger: Ledger, project: str, checkpoint: CheckpointRef,
                  period: tuple[str, str] | None = None) -> list[dict[str, Any]]:
    """Declared agent records inside the checkpoint (and the period, if any), oldest first."""
    out = []
    for r in ledger.records(project):
        if r["seq"] > checkpoint.size:
            break
        if r["type"] in AGENT_TYPES and r["assurance"] == DECLARED and (
                period is None or period[0] <= r["received_ts"] < period[1]):
            out.append(r)
    return out


def text_attr(rec: dict[str, Any], key: str) -> str | None:
    value = rec["attrs"].get(key)
    return value if isinstance(value, str) and value else None


def split_tool(tool: str) -> tuple[str | None, str]:
    """(MCP server, tool) for Claude Code's `mcp__<server>__<tool>` names; (None, tool) otherwise."""
    parts = tool.split("__")
    if len(parts) >= 3 and parts[0] == "mcp" and parts[1] and all(parts[2:]):
        return parts[1], "__".join(parts[2:])
    return None, tool


class Usage:
    """What a set of records says about one model, agent, tool or server."""

    def __init__(self) -> None:
        self.records: list[dict[str, Any]] = []
        self.sessions: set[str] = set()

    def add(self, rec: dict[str, Any]) -> None:
        self.records.append(rec)
        session = text_attr(rec, "session_id")
        if session:
            self.sessions.add(session)

    def row(self, project: str, **extra: Any) -> dict[str, Any]:
        first, last = self.records[0], self.records[-1]
        return {"records": len(self.records), "sessions": len(self.sessions),
                "first_seen": first["received_ts"], "last_seen": last["received_ts"],
                "refs": sorted({base.ref(project, first["seq"], project), base.ref(project, last["seq"], project)},
                               key=lambda s: int(s[1:])),
                "cite": [{"seq": r["seq"], "hash": r["hash"]} for r in self.records], **extra}


def _table(usages: dict[str, Usage], project: str) -> list[dict[str, Any]]:
    return [usages[name].row(project, name=name) for name in sorted(usages)]


def inventory(recs: list[dict[str, Any]], project: str) -> dict[str, Any]:
    """Models, agents, built-in tools and MCP servers (with their tools) seen in the records."""
    models: dict[str, Usage] = {}
    agents: dict[str, Usage] = {}
    tools: dict[str, Usage] = {}
    servers: dict[str, Usage] = {}
    server_tools: dict[str, dict[str, Usage]] = {}
    uses: dict[str, dict[str, set[str]]] = {}
    for r in recs:
        agent = text_attr(r, "agent") or UNNAMED_AGENT
        agents.setdefault(agent, Usage()).add(r)
        links = uses.setdefault(agent, {"models": set(), "tools": set(), "servers": set()})
        model = text_attr(r, "model")
        if model:
            models.setdefault(model, Usage()).add(r)
            links["models"].add(model)
        tool = text_attr(r, "tool") if r["type"] == "agent_action" else None
        if tool:
            server, name = split_tool(tool)
            if server is None:
                tools.setdefault(tool, Usage()).add(r)
                links["tools"].add(tool)
            else:
                servers.setdefault(server, Usage()).add(r)
                server_tools.setdefault(server, {}).setdefault(name, Usage()).add(r)
                links["servers"].add(server)
    agent_rows = []
    for name in sorted(agents):
        actions = sum(1 for r in agents[name].records if r["type"] == "agent_action")
        agent_rows.append(agents[name].row(project, name=name, actions=actions,
                                           models=sorted(uses[name]["models"]), tools=sorted(uses[name]["tools"]),
                                           servers=sorted(uses[name]["servers"])))
    return {
        "models": _table(models, project),
        "agents": agent_rows,
        "tools": _table(tools, project),
        "servers": [servers[s].row(project, name=s, tools=_table(server_tools[s], project)) for s in sorted(servers)],
        "sessions": len({s for u in agents.values() for s in u.sessions}),
        "actions": sum(1 for r in recs if r["type"] == "agent_action"),
    }


def ai_changes(ledger: Ledger, project: str, checkpoint: CheckpointRef, period: tuple[str, str] | None,
               use) -> list[dict[str, Any]]:  # type: ignore[no-untyped-def]
    """Merged changes that were AI-assisted (or cannot be shown not to be), with their independent approval."""
    merges: dict[tuple[str, int], dict[str, Any]] = {}
    by_seq: dict[int, dict[str, Any]] = {}
    for r in ledger.records(project):
        if r["seq"] > checkpoint.size:
            break
        by_seq[r["seq"]] = r
        a = r["attrs"]
        if r["type"] == "merge" and isinstance(a.get("repo"), str) and isinstance(a.get("pr"), int) and (
                period is None or period[0] <= r["received_ts"] < period[1]):
            merges.setdefault((a["repo"], a["pr"]), r)
    rows = []
    for (repo, pr), merge in sorted(merges.items()):
        try:
            m = provenance.build_model(ledger, project=project, repo=repo, pr=pr, checkpoint=checkpoint, org_name="")
        except provenance.ProvenanceError as exc:
            rows.append({"repo": repo, "pr": pr, "title": "", "approved": False, "refs": [use(merge)],
                         "detail": str(exc)})
            continue
        if not m["ai"]["involved"]:
            continue
        check = next(c for c in m["checks"] if c["id"] == APPROVAL_CHECK)
        cited = [merge["seq"], *check["cite"], *m["ai"]["coauthor_cite"], *m["ai"]["cite"]]
        rows.append({"repo": repo, "pr": pr, "title": m["subject"]["title"],
                     "approved": check["state"] == "satisfied",
                     "refs": [use(by_seq[s]) for s in dict.fromkeys(cited) if s in by_seq], "detail": None})
    return rows


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                project_name: str | None = None) -> dict[str, Any]:
    period = check_subject(subject)
    if period and period[1] > checkpoint.time:
        raise DocumentError(f"the period ends {period[1]}, after the evidence cut-off {checkpoint.time}; "
                            "issue the AI-BOM once the period is over")
    recs = agent_records(ledger, project, checkpoint, period)
    evidence = {r["seq"]: base.cite(r) for r in recs}

    def use(rec: dict[str, Any]) -> str:
        evidence[rec["seq"]] = base.cite(rec)
        return base.ref(project, rec["seq"], project)

    inv = inventory(recs, project)
    changes = ai_changes(ledger, project, checkpoint, period, use)
    approved = sum(1 for c in changes if c["approved"])
    tool_count = len(inv["tools"]) + sum(len(s["tools"]) for s in inv["servers"])
    scope = f"{period[0][:10]} to {period[1][:10]}" if period else "whole project"
    return {
        "doc_type": DOC_TYPE,
        "doc_id": base.doc_uuid(ledger.origin, project, DOC_TYPE, subject, version),
        "serial": "urn:uuid:" + base.doc_uuid(ledger.origin, project, DOC_TYPE, subject, 0, "cyclonedx-serial"),
        "version": version,
        "supersedes": supersedes,
        "title": f"AI bill of materials: {project_name or project} ({scope})",
        "org": org_name,
        "origin": ledger.origin,
        "project": project,
        "project_name": project_name or project,
        "generated_at": checkpoint.time,
        "checkpoint": checkpoint.to_dict(),
        "label": base.SELF_ASSESSMENT,
        "declared_note": DECLARED_NOTE,
        "period": {"start": period[0], "end": period[1]} if period else None,
        "spec_version": SPEC_VERSION,
        **inv,
        "tool_count": tool_count,
        "changes": changes,
        "approval": {"approved": approved, "total": len(changes),
                     "unknown": sum(1 for c in changes if c["detail"])},
        "evidence": [evidence[s] for s in sorted(evidence)],
        "checks_summary": {"models": str(len(inv["models"])), "agents": str(len(inv["agents"])),
                           "tools": str(tool_count), "ai_changes_independently_approved": f"{approved}/{len(changes)}"},
    }


# ── renderers ────────────────────────────────────────────────────────────────


def _props(model: dict[str, Any], row: dict[str, Any], **extra: Any) -> list[dict[str, str]]:
    props = [{"name": "bpc:assurance", "value": DECLARED},
             {"name": "bpc:first-seen", "value": row["first_seen"]},
             {"name": "bpc:last-seen", "value": row["last_seen"]},
             {"name": "bpc:sessions", "value": str(row["sessions"])},
             {"name": "bpc:records", "value": str(row["records"])}]
    props += [{"name": f"bpc:{k}", "value": str(v)} for k, v in extra.items()]
    props += [{"name": "bpc:evidence", "value": f"{model['project']}/{c['seq']} sha256:{c['hash']}"}
              for c in row["cite"]]
    return props


def _mcp_tool_ref(server: str, tool: str) -> str:
    # The tool name as Claude Code records it: a server name never contains "__", so this is unique.
    return f"mcp-tool:mcp__{server}__{tool}"


def render_cyclonedx(model: dict[str, Any]) -> dict[str, Any]:
    """The CycloneDX 1.7 BOM: models as components, agents as applications, tools and MCP servers as services."""
    meta_props = [{"name": "bpc:doc-type", "value": DOC_TYPE},
                  {"name": "bpc:doc-id", "value": model["doc_id"]},
                  {"name": "bpc:project", "value": model["project"]},
                  {"name": "bpc:checkpoint-size", "value": str(model["checkpoint"]["size"])},
                  {"name": "bpc:checkpoint-root", "value": model["checkpoint"]["root"]},
                  {"name": "bpc:assurance", "value": DECLARED},
                  {"name": "bpc:declared", "value": DECLARED_NOTE},
                  {"name": "bpc:self-assessment", "value": model["label"]},
                  {"name": "bpc:ai-changes-independently-approved",
                   "value": model["checks_summary"]["ai_changes_independently_approved"]}]
    if model["period"]:
        meta_props += [{"name": "bpc:period-start", "value": model["period"]["start"]},
                       {"name": "bpc:period-end", "value": model["period"]["end"]}]
    if model["supersedes"]:
        meta_props.append({"name": "bpc:supersedes-manifest-sha256", "value": model["supersedes"]})

    components = [{"type": "machine-learning-model", "bom-ref": f"model:{m['name']}", "name": m["name"],
                   "properties": _props(model, m)} for m in model["models"]]
    components += [{"type": "application", "bom-ref": f"agent:{a['name']}", "name": a["name"],
                    "description": "AI coding agent, as named by its own tooling.",
                    "properties": _props(model, a, actions=a["actions"])} for a in model["agents"]]
    services = [{"bom-ref": f"tool:{t['name']}", "name": t["name"],
                 "description": "Tool invoked by an AI coding agent.",
                 "properties": _props(model, t, kind="agent-tool", invocations=t["records"])} for t in model["tools"]]
    for s in model["servers"]:
        services.append({
            "bom-ref": f"mcp-server:{s['name']}", "name": s["name"],
            "description": "MCP server whose tools an AI coding agent invoked.",
            "properties": _props(model, s, kind="mcp-server", invocations=s["records"]),
            "services": [{"bom-ref": _mcp_tool_ref(s["name"], t["name"]), "name": t["name"],
                          "properties": _props(model, t, kind="mcp-tool", **{"mcp-server": s["name"]},
                                               invocations=t["records"])}
                         for t in s["tools"]],
        })
    deps = [{"ref": "project", "dependsOn": [f"agent:{a['name']}" for a in model["agents"]]}]
    for a in model["agents"]:
        on = ([f"model:{n}" for n in a["models"]] + [f"tool:{n}" for n in a["tools"]]
              + [f"mcp-server:{n}" for n in a["servers"]])
        deps.append({"ref": f"agent:{a['name']}", **({"dependsOn": on} if on else {})})
    deps += [{"ref": f"model:{m['name']}"} for m in model["models"]]
    deps += [{"ref": f"tool:{t['name']}"} for t in model["tools"]]
    deps += [{"ref": f"mcp-server:{s['name']}", "dependsOn": [_mcp_tool_ref(s["name"], t["name"]) for t in s["tools"]]}
             for s in model["servers"]]
    deps += [{"ref": _mcp_tool_ref(s["name"], t["name"])} for s in model["servers"] for t in s["tools"]]

    bom: dict[str, Any] = {
        "$schema": SCHEMA_URL,
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": model["serial"],
        "version": model["version"],
        "metadata": {
            "timestamp": model["generated_at"],
            "tools": {"components": [{"type": "application", "name": "bulletproof-compliance",
                                      "version": generator_version()}]},
            "manufacturer": {"name": model["org"]},
            "component": {"type": "application", "bom-ref": "project", "name": model["project_name"],
                          "properties": [{"name": "bpc:project", "value": model["project"]}]},
            "properties": meta_props,
        },
        "components": components,
        "services": services,
        "dependencies": deps,
        # Only what the agents' tooling declared is listed; other AI use may exist.
        "compositions": [{"aggregate": "unknown"}],
    }
    if not services:
        del bom["services"]
    if not components:
        del bom["components"]
    return bom


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("aibom.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("aibom.html.j2", model)


# ── issuing ──────────────────────────────────────────────────────────────────


def ai_bom_kind(*, project_name: str | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return build_model(ledger, project_name=project_name, **kw)

    return DocumentKind(
        DOC_TYPE, build,
        lambda m: {"md": render_markdown(m).encode("utf-8"), "cdx.json": json_bytes(render_cyclonedx(m))},
        render_html, stem,
    )


def issue_ai_bom(
    ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, org_name: str,
    project_name: str | None = None, period: dict[str, str] | None = None, issued_by: str = "bpcd",
) -> IssuedDocument:
    """Issue the project's AI-BOM (CycloneDX 1.7 + summary), for the whole project or one ended period."""
    subject: dict[str, Any] = {"scope": "project", **({"period": period} if period is not None else {})}
    check_subject(subject)
    return issue_document(ledger, ai_bom_kind(project_name=project_name), signer=signer, seal=seal,
                          docs_dir=docs_dir, project=project, subject=subject, org_name=org_name,
                          issued_by=issued_by)
