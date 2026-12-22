"""The per-project COMPLIANCE-OVERVIEW: one ledger-backed page on where a project stands.

The structure is seeded from `bulletproof-conductor-dev/templates/COMPLIANCE-OVERVIEW.md`,
keeping the sections a ledger can evidence: document control, an executive
summary, scope, framework posture (template sections 3 and 23), controls and
their owners (4, 10 and 22), open weaknesses and accepted risks (11 and 20), AI
activity (17), release gates (10.2), the documents issued for the project (24)
and the evidence behind it all by assurance level (9.4). Template sections the
ledger cannot evidence (architecture, data inventory, cryptography, continuity,
incident response, vendors, privacy, penetration tests, sign-off) are listed in
the document as not covered, with the reason, rather than filled in.

Every figure is computed at the document's checkpoint. Items (control results,
merges, gates, documents, risk acceptances) cite their ledger records. Counts
over a whole chain (records by assurance level, agent sessions, models seen)
are computed from every record inside the signed checkpoint, whose size and
root the document states, so they are not cited record by record: citing would
also place every agent session under legal hold.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from ..controls.engine import ORG_PROJECT, ControlResult, ControlSet, default_controls, evaluate, requirement_status
from ..controls.frameworks import FRAMEWORKS
from ..controls.laws import STATES as LAW_STATES
from ..core.ledger import Ledger
from ..core.signing import Signer
from . import base, provenance
from .base import CheckpointRef, DocumentError
from .conformance import LAW_STATUS_TEXT, STATUS_TEXT, STATUSES, catalog_sha256
from .conformance import doc_type as conformance_doc_type
from .issue import ISSUED_TYPE, DocumentKind, IssuedDocument, Seal, issue_document
from .poam import DOC_TYPE as POAM_DOC_TYPE
from .poam import item_id

DOC_TYPE = "compliance-overview"
SUBJECT = {"scope": "project"}
TEMPLATE = "bulletproof-conductor-dev/templates/COMPLIANCE-OVERVIEW.md"
AGENT_TYPES = provenance.AGENT_TYPES
ASSURANCE_ORDER = ("platform_verified", "ci_verified", "human_mfa", "system", "declared")

# Template sections this document does not cover, and why.
NOT_COVERED = [
    ("Executive summary narrative, scope and boundaries (template 1 and 2)",
     "What the system does, its users, data categories and environments are not recorded in the ledger. The "
     "summary and scope here are computed from the evidence only."),
    ("Framework applicability and last independent assessment (3)",
     "Whether a framework is required or voluntary is the organisation's decision. The posture table covers every "
     "catalog the controls map to and names the last conformance report issued from the ledger."),
    ("Named roles and RACI (4)",
     "Controls name owner roles; the people in them are not evidence in the ledger."),
    ("Architecture, components and data flows (5)", "Not recorded in the ledger."),
    ("Data classification, inventory and transfers; privacy programme (6 and 16)", "Not recorded in the ledger."),
    ("Identity and access management design (7)",
     "Only the quarterly access review is evidenced, through control BPC-ACC-01."),
    ("Cryptography and key management (8)", "Not recorded in the ledger."),
    ("Business continuity and disaster recovery (13)", "Not recorded in the ledger."),
    ("Incident response plan and notification duties (14)", "Not recorded in the ledger."),
    ("Third-party risk management (15)", "Not recorded in the ledger."),
    ("Penetration tests and bug bounty (18)", "Not recorded in the ledger."),
    ("Training other than secure development training (19)",
     "Only secure development training is evidenced, through control BPC-TRN-01."),
    ("Approvals and signatures (25)",
     "A signed overview needs the sign-off flow for documents a person must sign (a gate, MFA and a named "
     "authorised official). This issued document is sealed by bpcd, not signed by a person."),
]


def check_subject(subject: dict[str, Any]) -> None:
    if subject != SUBJECT:
        raise DocumentError("a compliance overview covers one whole project: the subject must be "
                            "{'scope': 'project'}")


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                controls: ControlSet | None = None, project_name: str | None = None) -> dict[str, Any]:
    check_subject(subject)
    controls = controls or default_controls()
    org_size = org_checkpoint.size if org_checkpoint else 0
    results = evaluate(ledger, project, controls, as_of=checkpoint.time, upto_seq=checkpoint.size,
                       org_upto_seq=org_size)
    by_id = {r.control: r for r in results}
    recs = [r for r in ledger.records(project) if r["seq"] <= checkpoint.size]
    org_recs = [] if project == ORG_PROJECT else [r for r in ledger.records(ORG_PROJECT) if r["seq"] <= org_size]

    evidence: dict[tuple[str, int], dict[str, Any]] = {}

    def use(chain: str, seq: int) -> str:
        rec = ledger.get(chain, seq)
        if rec is None:  # pragma: no cover - every cited sequence comes from a record that exists
            raise DocumentError(f"the overview cites a missing record {chain}/{seq}")
        evidence[(chain, seq)] = base.cite(rec)
        return base.ref(chain, seq, project)

    def result_refs(res: ControlResult) -> list[str]:
        return [use(project, s) for s in res.cite] + [use(ORG_PROJECT, s) for s in res.cite_org]

    issued = [r for r in recs if r["type"] == ISSUED_TYPE and r["assurance"] == "system"]

    def latest_issued(doc_type: str, subj: dict[str, Any]) -> dict[str, Any] | None:
        rec = next((r for r in reversed(issued) if r["attrs"].get("doc_type") == doc_type
                    and r["attrs"].get("subject") == subj), None)
        if rec is None:
            return None
        return {"version": rec["attrs"].get("version"), "date": rec["received_ts"], "ref": use(project, rec["seq"])}

    # Controls (template 4, 10, 22), weaknesses and accepted risks (11, 20).
    control_rows, open_items, accepted = [], [], []
    for c in controls.controls:
        res = by_id[c.id]
        judged = result_refs(res)
        failing = [use(project, f["merge_seq"]) for f in res.failing]  # the changes that fail, by merge record
        row = {"id": c.id, "title": c.title, "owner": c.owner, "frequency": c.frequency, "status": res.status,
               "detail": res.detail, "refs": judged + [r for r in failing if r not in judged]}
        control_rows.append(row)
        if res.status in ("failing", "stale"):
            open_items.append({**row, "item_id": item_id(ledger.origin, project, c.id)})
        elif res.status == "risk_accepted":
            acc_seq = max(s for s in res.cite if (ledger.get(project, s) or {}).get("type") == "risk_acceptance")
            a = ledger.get(project, acc_seq)["attrs"]  # type: ignore[index]
            accepted.append({**row, "acceptance": {"ref": use(project, acc_seq), "approved_by": a.get("approved_by"),
                                                   "owner": a.get("owner"), "expires": a.get("expires")}})
    roles: dict[str, list[str]] = {}
    for c in controls.controls:
        roles.setdefault(c.owner, []).append(c.id)
    status_counts = Counter(r.status for r in results)

    # Framework posture (template 3 and 23).
    posture, laws = [], []
    for fw_id, fw in FRAMEWORKS.items():
        reqs = requirement_status(results, controls, fw_id)
        counts = Counter(r["status"] for r in reqs)
        row = {"id": fw_id, "title": fw.title, "total": len(reqs),
               "report": latest_issued(conformance_doc_type(fw_id), {"framework": fw_id})}
        if fw.law:
            laws.append({**row, "text_version": fw.law.text_version,
                         "counts": [(s, counts.get(s, 0)) for s in LAW_STATES]})
            continue
        posture.append({**row, "counts": [(s, counts.get(s, 0)) for s in STATUSES], "met": counts.get("met", 0),
                        "covered": len(reqs) - counts.get("not_covered", 0)})

    # AI activity (template 17).
    agents = [r for r in recs if r["type"] in AGENT_TYPES]
    models = Counter(str(r["attrs"]["model"]) for r in agents if r["attrs"].get("model"))
    sessions = [r for r in agents if r["type"] == "agent_session"]
    merges: dict[tuple[str, int], dict[str, Any]] = {}
    for r in recs:
        a = r["attrs"]
        if r["type"] == "merge" and r["assurance"] == "platform_verified" and isinstance(a.get("repo"), str) \
                and isinstance(a.get("pr"), int):
            merges.setdefault((a["repo"], a["pr"]), r)
    ai_changes = []
    for (repo, pr), merge in sorted(merges.items()):
        try:
            pm = provenance.build_model(ledger, project=project, repo=repo, pr=pr, checkpoint=checkpoint, org_name="")
        except provenance.ProvenanceError:
            continue  # no change record: the change controls report it; AI involvement cannot be told
        if not pm["ai"]["involved"]:
            continue
        independent = next(c for c in pm["checks"] if c["id"] == "independent-approval")
        ai_changes.append({"key": f"{repo}#{pr}", "ref": use(project, merge["seq"]),
                           "independent": independent["state"] == "satisfied",
                           "approval_refs": [use(project, s) for s in independent["cite"]]})
    ai = {"sessions": len(sessions), "actions": sum(1 for r in agents if r["type"] == "agent_action"),
          "model_use": sum(1 for r in agents if r["type"] == "model_use"), "models": sorted(models.items()),
          "last_session": ({"date": sessions[-1]["received_ts"], "ref": use(project, sessions[-1]["seq"])}
                           if sessions else None),
          "merged": len(merges), "ai_merged": len(ai_changes),
          "independent": sum(1 for c in ai_changes if c["independent"]), "changes": ai_changes}

    # Release gates (template 10.2): a gate_request no human_mfa gate_decision answers is open.
    decisions = [r for r in recs if r["type"] == "gate_decision" and r["assurance"] == "human_mfa"]
    decided = {r["attrs"].get("request_seq") for r in decisions}
    open_gates = [{"title": str(r["attrs"].get("title", ""))[:200], "requested": r["received_ts"],
                   "repo": r["attrs"].get("repo"), "pr": r["attrs"].get("pr"), "ref": use(project, r["seq"])}
                  for r in recs if r["type"] == "gate_request" and r["seq"] not in decided]
    decided_rows = Counter(str(r["attrs"].get("decision")) for r in decisions)
    gates = {"open": open_gates, "decided": sorted(decided_rows.items()),
             "decided_refs": [use(project, r["seq"]) for r in decisions]}

    # Documents issued for the project (template 24).
    documents = [{"type": r["attrs"].get("doc_type"), "title": r["attrs"].get("title") or r["attrs"].get("doc_type"),
                  "version": r["attrs"].get("version"), "date": r["received_ts"], "ref": use(project, r["seq"])}
                 for r in issued]

    def by_assurance(rows: list[dict[str, Any]]) -> list[tuple[str, int]]:
        counts = Counter(r["assurance"] for r in rows)
        return [(a, counts.get(a, 0)) for a in ASSURANCE_ORDER]

    repos = sorted({r["attrs"]["repo"] for r in recs if r["type"] in ("change", "merge")
                    and r["assurance"] == "platform_verified" and isinstance(r["attrs"].get("repo"), str)})
    title = f"Compliance overview: {project_name or project}"
    return {
        "doc_type": DOC_TYPE,
        "doc_id": base.doc_uuid(ledger.origin, project, DOC_TYPE, subject, version),
        "version": version,
        "supersedes": supersedes,
        "title": title,
        "org": org_name,
        "origin": ledger.origin,
        "project": project,
        "project_name": project_name or project,
        "generated_at": checkpoint.time,
        "checkpoint": checkpoint.to_dict(),
        "org_checkpoint": org_checkpoint.to_dict() if org_checkpoint else None,
        "label": base.SELF_ASSESSMENT,
        "template": TEMPLATE,
        "controls_version": controls.version,
        "catalogs": {fw: catalog_sha256(fw) for fw in FRAMEWORKS},
        "scope": {"repos": repos, "records": len(recs), "org_records": len(org_recs),
                  "first": recs[0]["received_ts"] if recs else None},
        "status_counts": [(s, status_counts.get(s, 0))
                          for s in ("satisfied", "failing", "stale", "risk_accepted", "no_population")],
        "posture": posture,
        "laws": laws,
        "law_status_text": LAW_STATUS_TEXT,
        "status_text": STATUS_TEXT,
        "statuses": STATUSES,
        "controls": control_rows,
        "roles": sorted(roles.items()),
        "open_items": open_items,
        "poam": latest_issued(POAM_DOC_TYPE, {"scope": "project"}),
        "accepted": accepted,
        "ai": ai,
        "gates": gates,
        "documents": documents,
        "assurance": {"project": by_assurance(recs), "org": by_assurance(org_recs)},
        "not_covered": NOT_COVERED,
        "evidence": sorted(evidence.values(), key=lambda e: (e["project"] != project, e["project"], e["seq"])),
        "checks_summary": {p["id"]: f"{p['met']}/{p['total']}" for p in posture}
        | {p["id"]: f"{dict(p['counts'])['evidence_shown']}/{p['total']} evidence shown" for p in laws},
    }


# ── renderers ────────────────────────────────────────────────────────────────


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("overview.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("overview.html.j2", model)


# ── issuing ──────────────────────────────────────────────────────────────────


def overview_kind(*, controls: ControlSet | None = None, project_name: str | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return build_model(ledger, controls=controls, project_name=project_name, **kw)

    return DocumentKind(DOC_TYPE, build, lambda m: {"md": render_markdown(m).encode("utf-8")}, render_html,
                        lambda s: "compliance-overview")


def issue_overview(ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, org_name: str,
                   controls: ControlSet | None = None, project_name: str | None = None,
                   issued_by: str = "bpcd") -> IssuedDocument:
    """Issue the project's compliance overview, judged at a fresh checkpoint."""
    return issue_document(ledger, overview_kind(controls=controls, project_name=project_name), signer=signer,
                          seal=seal, docs_dir=docs_dir, project=project, subject=dict(SUBJECT), org_name=org_name,
                          issued_by=issued_by)
