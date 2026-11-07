"""The agent identity and permission inventory for one project.

Two questions an assessor asks about agentic development: which agents acted
on this project, as whom, with what; and what could they have done? The
inventory answers the first from the ledger and the second from the trust
matrix and the server's credential store.

**Identities (ledger).** Every record an ingest token wrote (actor kind
`agent`, assurance `declared`) up to the evidence cut-off, grouped by the agent
its tooling names (`attrs.agent`, "claude-code" from the plugin hooks) and the
record's actor. The plugin hooks and the MCP server send no actor, so their
records show "not sent"; `bpc log --actor` and other clients may name one. An
actor is resolved through the ledger's erasable actors table at build time, and
shown as "erased" once erasure has removed it. For each identity: sessions,
record types, models, tools, MCP servers, repositories and branches, first and
last seen, each citing its records.

**Permissions (trust matrix).** What each credential class may write and at
which assurance, from `bpc.server.trust.CREDENTIALS` in the generator version
the manifest names. Agents can read their project's ingest token, so that is
the credential they hold, and it can only *declare*.

**Ingest tokens (server store, optional).** When a Store is passed, the
project's ingest tokens: label, created, revoked. Never the token or its hash.
The store is operational state, not ledger evidence, so this section cannot be
regenerated from the ledger. It is snapshotted at issue time into the model and
written as its own output, `store.json`, whose sha256 the signed manifest
records; a regeneration feeds that file back (`load_store_snapshot`) and gets
the same bytes. The section says where it came from.

Byte reproducibility: Markdown and `store.json` regenerate byte for byte from
the same ledger, actors table and snapshot. An actor erasure changes the
regenerated identity to "erased" on purpose: erasure outranks reproducibility.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from ..core.ledger import Ledger
from ..core.signing import Signer
from ..server.trust import CREDENTIALS
from . import base
from .aibom import split_tool, text_attr
from .base import CheckpointRef, DocumentError, json_bytes
from .issue import DocumentKind, IssuedDocument, Seal, issue_document

DOC_TYPE = "agent-inventory"
SUBJECT = {"scope": "project"}
AGENT_KIND, DECLARED, INGEST = "agent", "declared", "ingest"
UNNAMED_AGENT = "unnamed client"
NOT_SENT, ERASED = "not sent", "erased"
STORE_NOTE = ("From the server's credential store at issue time, not ledger evidence: it cannot be regenerated "
              "from the ledger. The snapshot is the store.json output, whose sha256 the signed manifest records.")
CREDENTIAL_TITLES = {
    "ingest": "Project ingest token (Claude Code plugin hooks, MCP server, bpc CLI)",
    "github_oidc": "GitHub Actions OIDC token",
    "github_sync": "bpcd's own GitHub sync",
    "portal_mfa": "Portal session with a fresh TOTP step-up",
    "bpcd": "bpcd itself (no HTTP credential reaches it)",
}


def check_subject(subject: dict[str, Any]) -> None:
    if subject != SUBJECT:
        raise DocumentError('the subject must be {"scope": "project"}')


def stem(subject: dict[str, Any]) -> str:
    return "agent-inventory"


def store_snapshot(store: Any, project: str) -> dict[str, Any]:
    """The project's ingest tokens as the store holds them now: label, created, revoked. No secret material."""
    # Store has no public listing of a project's tokens; select only the three non-secret columns.
    rows = store._q("SELECT label, created_ts, revoked_ts FROM ingest_tokens WHERE project = ? "
                    "ORDER BY created_ts, label", (project,))
    return {"included": True,
            "tokens": [{"label": r["label"], "created": r["created_ts"], "revoked": r["revoked_ts"]} for r in rows]}


NO_STORE: dict[str, Any] = {"included": False, "tokens": []}


def load_store_snapshot(data: bytes) -> dict[str, Any]:
    """Read back the store.json output of an issued inventory, for regeneration."""
    return json.loads(data)


def _store_section(snapshot: dict[str, Any]) -> dict[str, Any]:
    if not snapshot.get("included"):
        return dict(NO_STORE)
    tokens = [{"label": str(t["label"]), "created": str(t["created"]),
               "revoked": None if t.get("revoked") is None else str(t["revoked"])} for t in snapshot["tokens"]]
    return {"included": True, "tokens": tokens}


def _actor(ledger: Ledger, ref: str | None) -> tuple[str, str]:
    """(display, status) for a record's actor_ref."""
    if ref is None:
        return NOT_SENT, "not-sent"
    identity = ledger.actor_identity(ref)
    return (ERASED, "erased") if identity is None else (identity, "named")


def permissions() -> dict[str, Any]:
    rows = [{"credential": name, "title": CREDENTIAL_TITLES.get(name, name), "assurance": c.assurance,
             "actor_kind": c.actor_kind, "record_types": sorted(c.record_types), "agent_held": name == INGEST}
            for name, c in CREDENTIALS.items()]
    held = CREDENTIALS[INGEST].record_types
    others = sorted({t for name, c in CREDENTIALS.items() if name != INGEST for t in c.record_types} - held)
    return {"credentials": rows, "agent_types": sorted(held), "agent_assurance": CREDENTIALS[INGEST].assurance,
            "agent_cannot_write": others}


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                store_snapshot: dict[str, Any] | None = None, project_name: str | None = None) -> dict[str, Any]:
    check_subject(subject)
    groups: dict[tuple[str, str | None], list[dict[str, Any]]] = {}
    for r in ledger.records(project):
        if r["seq"] > checkpoint.size:
            break
        if r["actor_kind"] == AGENT_KIND and r["assurance"] == DECLARED:
            groups.setdefault((text_attr(r, "agent") or UNNAMED_AGENT, r["actor_ref"]), []).append(r)

    evidence: dict[int, dict[str, Any]] = {}
    identities = []
    for (agent, actor_ref), recs in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        for r in recs:
            evidence[r["seq"]] = base.cite(r)
        display, status = _actor(ledger, actor_ref)
        models: Counter[str] = Counter()
        tools: Counter[str] = Counter()
        servers: dict[str, Counter[str]] = {}
        branches: dict[str, set[str]] = {}
        for r in recs:
            if r["type"] in ("agent_session", "agent_action", "model_use") and text_attr(r, "model"):
                models[text_attr(r, "model")] += 1  # type: ignore[index]
            tool = text_attr(r, "tool") if r["type"] == "agent_action" else None
            if tool:
                server, name = split_tool(tool)
                if server is None:
                    tools[tool] += 1
                else:
                    servers.setdefault(server, Counter())[name] += 1
            repo = text_attr(r, "repo")
            if repo:
                branch = text_attr(r, "branch")
                branches.setdefault(repo, set()).update([branch] if branch else [])
        first, last = recs[0], recs[-1]
        identities.append({
            "agent": agent, "actor": display, "actor_status": status, "actor_ref": actor_ref,
            "sessions": len({s for r in recs if (s := text_attr(r, "session_id"))}),
            "records": len(recs),
            "types": sorted(Counter(r["type"] for r in recs).items()),
            "models": sorted(models.items()), "tools": sorted(tools.items()),
            "servers": [{"name": s, "tools": sorted(servers[s].items()), "calls": sum(servers[s].values())}
                        for s in sorted(servers)],
            "repos": [{"repo": repo, "branches": sorted(branches[repo])} for repo in sorted(branches)],
            "first_seen": first["received_ts"], "last_seen": last["received_ts"],
            "refs": [base.ref(project, s, project) for s in sorted({first["seq"], last["seq"]})],
            "cite": [r["seq"] for r in recs],
        })

    store = _store_section(store_snapshot if store_snapshot is not None else NO_STORE)
    active = sum(1 for t in store["tokens"] if t["revoked"] is None)
    return {
        "doc_type": DOC_TYPE,
        "doc_id": base.doc_uuid(ledger.origin, project, DOC_TYPE, subject, version),
        "version": version,
        "supersedes": supersedes,
        "title": f"Agent identity and permission inventory: {project_name or project}",
        "org": org_name,
        "origin": ledger.origin,
        "project": project,
        "project_name": project_name or project,
        "generated_at": checkpoint.time,
        "checkpoint": checkpoint.to_dict(),
        "label": base.SELF_ASSESSMENT,
        "identities": identities,
        "permissions": permissions(),
        "store": store,
        "store_note": STORE_NOTE,
        "active_tokens": active,
        "evidence": [evidence[s] for s in sorted(evidence)],
        "checks_summary": {"agents": str(len(identities)),
                           "active_tokens": str(active) if store["included"] else "not included"},
    }


# ── renderers ────────────────────────────────────────────────────────────────


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("agents.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("agents.html.j2", model)


def render_store(model: dict[str, Any]) -> bytes:
    return json_bytes(model["store"])


# ── issuing ──────────────────────────────────────────────────────────────────


def agent_inventory_kind(*, store_snapshot: dict[str, Any] | None = None,
                         project_name: str | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return build_model(ledger, store_snapshot=store_snapshot, project_name=project_name, **kw)

    return DocumentKind(
        DOC_TYPE, build,
        lambda m: {"md": render_markdown(m).encode("utf-8"), "store.json": render_store(m)},
        render_html, stem,
    )


def issue_agent_inventory(
    ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, org_name: str,
    store: Any = None, project_name: str | None = None, issued_by: str = "bpcd",
) -> IssuedDocument:
    """Issue the agent identity and permission inventory; with a Store, include the project's ingest tokens."""
    snapshot = store_snapshot(store, project) if store is not None else None
    return issue_document(ledger, agent_inventory_kind(store_snapshot=snapshot, project_name=project_name),
                          signer=signer, seal=seal, docs_dir=docs_dir, project=project, subject=dict(SUBJECT),
                          org_name=org_name, issued_by=issued_by)
