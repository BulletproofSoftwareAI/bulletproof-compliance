"""The per-pull-request AI provenance record.

For one PR it answers: what did AI agents contribute, which models and tools
were involved, and what independent human and CI checks did the change pass
before it merged? Every statement cites the ledger record it rests on, and
every record's assurance level is shown, so a reader can tell a GitHub-verified
approval from an agent's own claim.

The model is built only from records inside one signed checkpoint, and every
timestamp and id in it is derived from that checkpoint, so the Markdown and
OSCAL outputs regenerate byte for byte.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from typing import Any

from ..core.ledger import Ledger
from .base import _NS, OSCAL_VERSION, SELF_ASSESSMENT, CheckpointRef, DocumentError, md_escape, oscal_bytes
from . import base
from .base import line as _line

__all__ = ["DOC_TYPE", "OSCAL_VERSION", "SELF_ASSESSMENT", "CheckpointRef", "ProvenanceError", "build_model",
           "md_escape", "oscal_bytes", "render_html", "render_markdown", "render_oscal"]

DOC_TYPE = "ai-provenance-pr"
AGENT_TYPES = frozenset({"agent_session", "agent_action", "model_use"})
CI_TYPES = frozenset({"test_run", "scan", "sbom", "build"})
GATE_TYPES = frozenset({"gate_request", "gate_decision"})


class ProvenanceError(DocumentError):
    pass


def doc_uuid(origin: str, project: str, repo: str, pr: int, version: int, part: str = "doc") -> str:
    return str(uuid.uuid5(_NS, f"{origin}|{project}|{DOC_TYPE}|{repo}#{pr}|v{version}|{part}"))


def _cite(rec: dict[str, Any]) -> dict[str, Any]:
    return {"seq": rec["seq"], "hash": rec["hash"], "type": rec["type"], "assurance": rec["assurance"],
            "received_ts": rec["received_ts"], "client_ts": rec["client_ts"]}


def build_model(ledger: Ledger, *, project: str, repo: str, pr: int, checkpoint: CheckpointRef,
                org_name: str, version: int = 1, supersedes: str | None = None) -> dict[str, Any]:
    recs = [r for r in ledger.records(project) if r["seq"] <= checkpoint.size]
    mine = [r for r in recs if r["attrs"].get("repo") == repo and type(r["attrs"].get("pr")) is int
            and r["attrs"]["pr"] == pr]
    changes = [r for r in mine if r["type"] == "change"]
    if not changes:
        raise ProvenanceError(f"no change records for {repo}#{pr} in checkpoint {checkpoint.size}")
    head = max(changes, key=lambda r: r["seq"])
    merge = max((r for r in mine if r["type"] == "merge"), key=lambda r: r["seq"], default=None)
    final_sha = (merge or head)["attrs"].get("head_sha")

    shas: set[str] = set()
    for c in changes:
        shas.add(c["attrs"]["head_sha"])
        payload = ledger.read_payload(project, c["seq"])
        if payload is not None:
            shas.update(row["sha"] for row in json.loads(payload).get("commits", []))
    if merge and merge["attrs"].get("merge_commit_sha"):
        shas.add(merge["attrs"]["merge_commit_sha"])
    branch = head["attrs"].get("head_ref")

    def agent_related(r: dict[str, Any]) -> bool:
        # Agent records come from an ingest token, so their attrs can hold any JSON. Compare only values
        # of the expected type: a list or object must never reach a set lookup (unhashable, TypeError).
        a = r["attrs"]
        if r["type"] not in AGENT_TYPES or a.get("repo") != repo:
            return False
        commit = a.get("commit")
        return (type(a.get("pr")) is int and a["pr"] == pr) \
            or bool(branch and isinstance(a.get("branch"), str) and a["branch"] == branch) \
            or (isinstance(commit, str) and commit in shas)

    def ci_related(r: dict[str, Any]) -> bool:
        ci = r["attrs"].get("ci")
        return (r["type"] in CI_TYPES and r["assurance"] == "ci_verified" and isinstance(ci, dict)
                and ci.get("repository") == repo and isinstance(ci.get("sha"), str) and ci["sha"] in shas)

    agents = [r for r in recs if agent_related(r)]
    ci = [r for r in recs if ci_related(r)]
    reviews = [r for r in mine if r["type"] in ("review", "approval")]
    gates = [r for r in mine if r["type"] in GATE_TYPES]
    approvals = [r for r in reviews if r["type"] == "approval" and r["assurance"] == "platform_verified"]
    independent = [r for r in approvals if r["attrs"].get("independent") is True]
    on_head = [r for r in independent if r["attrs"].get("commit_id") == final_sha]
    ci_head = [r for r in ci if r["attrs"]["ci"]["sha"] in {final_sha,
               (merge or {}).get("attrs", {}).get("merge_commit_sha")}]
    before_merge = [r for r in on_head if merge and (r["client_ts"] or "") <= (merge["client_ts"] or "")]

    checks = [
        _check("independent-approval", "An approver other than the author approved the change",
               independent, "Independent approvals recorded by the GitHub sync (platform verified).",
               "No platform-verified approval by someone other than the author."),
        _check("approval-covers-final-head", "An independent approval covers the final head commit",
               on_head, f"Approved at the final head commit {final_sha}.",
               f"No independent approval names the final head commit {final_sha}."),
        _check("ci-on-final-head", "CI evidence exists for the final head or merge commit",
               ci_head, "CI results arrived with a GitHub OIDC token for this commit (CI verified).",
               "No CI-verified test, scan, SBOM or build record for the final commit."),
        _check("approved-before-merge", "The change merged only after independent approval",
               before_merge if merge else [], "The approval of the final head precedes the merge.",
               "Not merged yet." if not merge else "The merge is not preceded by an approval of its head."),
    ]

    sessions = [r for r in agents if r["type"] == "agent_session"]
    models = Counter(str(r["attrs"].get("model")) for r in agents if r["attrs"].get("model"))
    tools = Counter(str(r["attrs"].get("tool")) for r in agents if r["type"] == "agent_action"
                    and r["attrs"].get("tool"))
    coauthors = sorted({who for c in changes for who in c["attrs"].get("ai_coauthors", [])})
    cited = sorted({r["seq"]: r for r in [*changes, *reviews, *([merge] if merge else []), *agents, *ci, *gates]}
                   .values(), key=lambda r: r["seq"])

    return {
        "doc_type": DOC_TYPE,
        "doc_id": doc_uuid(ledger.origin, project, repo, pr, version),
        "version": version,
        "supersedes": supersedes,
        "title": f"AI provenance record: {repo}#{pr}",
        "org": org_name,
        "origin": ledger.origin,
        "project": project,
        "generated_at": checkpoint.time,
        "checkpoint": {"size": checkpoint.size, "root": checkpoint.root, "time": checkpoint.time},
        "label": SELF_ASSESSMENT,
        "subject": {
            "repo": repo, "pr": pr, "title": head["attrs"].get("title", ""), "author": head["attrs"].get("author"),
            "url": head["attrs"].get("url", ""), "head_ref": branch, "base_ref": head["attrs"].get("base_ref"),
            "final_sha": final_sha, "merged": merge is not None,
            "merge_commit_sha": merge["attrs"].get("merge_commit_sha") if merge else None,
            "merged_by": merge["attrs"].get("merged_by") if merge else None,
            "merged_at": merge["client_ts"] if merge else None,
            "commit_count": head["attrs"].get("commit_count"), "cite": [head["seq"], *([merge["seq"]] if merge else [])],
        },
        "ai": {
            "declared_coauthors": coauthors,
            "coauthor_cite": [c["seq"] for c in changes if c["attrs"].get("ai_coauthors")],
            "sessions": len(sessions), "actions": sum(1 for r in agents if r["type"] == "agent_action"),
            "models": sorted(models.items()), "tools": sorted(tools.items()),
            "cite": [r["seq"] for r in agents],
            "involved": bool(coauthors or agents),
        },
        "reviews": [{"seq": r["seq"], "type": r["type"], "reviewer": r["attrs"].get("reviewer"),
                     "state": r["attrs"].get("state"), "commit_id": r["attrs"].get("commit_id"),
                     "independent": r["attrs"].get("independent"), "at": r["client_ts"],
                     "assurance": r["assurance"]} for r in reviews],
        "ci": [{"seq": r["seq"], "type": r["type"], "name": str(r["attrs"].get("name", r["type"]))[:120],
                "status": str(r["attrs"].get("status", "recorded"))[:40], "sha": r["attrs"]["ci"].get("sha"),
                "workflow": r["attrs"]["ci"].get("workflow_ref"), "assurance": r["assurance"]} for r in ci],
        "gates": [{"seq": r["seq"], "type": r["type"], "title": str(r["attrs"].get("title", ""))[:200],
                   "decision": r["attrs"].get("decision"), "assurance": r["assurance"]} for r in gates],
        "checks": checks,
        "assurance_counts": sorted(Counter(r["assurance"] for r in cited).items()),
        "evidence": [_cite(r) for r in cited],
    }


def _check(cid: str, title: str, records: list[dict[str, Any]], ok: str, fail: str) -> dict[str, Any]:
    return {"id": cid, "title": title, "state": "satisfied" if records else "not-satisfied",
            "detail": ok if records else fail, "cite": [r["seq"] for r in records]}


# ── renderers ────────────────────────────────────────────────────────────────


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("ai_provenance.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("ai_provenance.html.j2", model)


def render_oscal(model: dict[str, Any]) -> dict[str, Any]:
    o, p, s = model["origin"], model["project"], model["subject"]
    ns = "https://bulletproofsoftware.ai/ns/bpc"

    def uid(part: str) -> str:
        return doc_uuid(o, p, s["repo"], s["pr"], model["version"], part)

    def evidence_href(seq: int) -> str:
        return f"bpc://{o}/project/{p}/record/{seq}"

    by_seq = {e["seq"]: e for e in model["evidence"]}
    observations = []
    for e in model["evidence"]:
        observations.append({
            "uuid": uid(f"obs:{e['seq']}"),
            "title": _line(f"Ledger record {e['seq']}: {e['type']}"),
            "description": _line(f"{e['type']} record, assurance {e['assurance']}, received {e['received_ts']}."),
            "props": [{"name": "assurance", "ns": ns, "value": e["assurance"]},
                      {"name": "record-hash", "ns": ns, "value": e["hash"]}],
            "methods": ["EXAMINE"],
            "relevant-evidence": [{"href": evidence_href(e["seq"]),
                                   "description": _line(f"sha256 {e['hash']}")}],
            "collected": e["received_ts"],
        })
    findings = []
    for c in model["checks"]:
        findings.append({
            "uuid": uid(f"finding:{c['id']}"),
            "title": _line(c["title"]),
            "description": _line(c["detail"]),
            "target": {"type": "objective-id", "target-id": f"bpc-ai-prov-{c['id']}",
                       "status": {"state": c["state"]}},
            **({"related-observations": [{"observation-uuid": uid(f"obs:{seq}")} for seq in c["cite"]
                                         if seq in by_seq]} if c["cite"] else {}),
        })
    plan_uuid = uid("assessment-plan")
    return {"assessment-results": {
        "uuid": model["doc_id"],
        "metadata": {
            "title": _line(model["title"]),
            "last-modified": model["generated_at"],
            "version": str(model["version"]),
            "oscal-version": OSCAL_VERSION,
            "props": [{"name": "doc-type", "ns": ns, "value": DOC_TYPE},
                      {"name": "checkpoint-size", "ns": ns, "value": str(model["checkpoint"]["size"])},
                      {"name": "checkpoint-root", "ns": ns, "value": model["checkpoint"]["root"]},
                      {"name": "self-assessment", "ns": ns, "value": "true"}],
            "remarks": model["label"],
        },
        "import-ap": {"href": f"#{plan_uuid}"},
        "results": [{
            "uuid": uid("result"),
            "title": _line(f"AI provenance checks for {s['repo']}#{s['pr']}"),
            "description": _line(f"Evaluated against ledger checkpoint {model['checkpoint']['size']} "
                                 f"(root {model['checkpoint']['root']})."),
            "start": model["generated_at"],
            "end": model["generated_at"],
            "reviewed-controls": {"control-selections": [{"include-all": {}}]},
            "observations": observations,
            "findings": findings,
        }],
        "back-matter": {"resources": [{
            "uuid": plan_uuid,
            "title": "bpc AI provenance assessment method",
            "description": ("Each check is computed by bpcd from ledger records inside one signed checkpoint. "
                            "Approvals and merges come from bpcd's own GitHub sync; CI results require a GitHub "
                            "OIDC token; agent activity is declared by the agent's tooling."),
        }]},
    }}
