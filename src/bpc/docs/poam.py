"""Plan of action and milestones (POA&M): every weakness the controls find, until it is fixed.

The plan evaluates the internal controls at the document's checkpoint. Each
control that is failing or stale becomes an open item: the weakness (the
engine's finding and the failing items, such as the pull requests that merged
without an independent approval), every framework requirement the control maps
to, when the weakness was first listed and the ledger records it rests on. A
failing or stale control whose risk a second person accepted with MFA is listed
as an accepted risk with its acceptance record, not as an open item. An item an
earlier version listed (open or accepted) whose control no longer fails is
reported once, in the next version, as closed.

Item ids. An item's id is a UUIDv5 of the ledger origin, the project and the
control id, so the same weakness keeps its id across versions; it is also the
OSCAL poam-item uuid.

Owner and due date: the `poam_assignment` contract. The design says a person
sets them, so neither is ever generated. A `poam_assignment` record can only be
written with the portal's MFA credential (`portal_mfa`, assurance human_mfa)
and carries these attrs:

- `item_id`: the item's id exactly as this document prints it;
- `owner`: the person accountable for the remediation (non-empty text);
- `due`: the date it must be remediated by, `YYYY-MM-DD`, a real calendar date;
- `set_by`: the signed-in person who set it (non-empty text).

Per item the model uses the newest valid assignment (the highest sequence
number) in the project's chain inside the checkpoint. A record at any other
assurance level, or with a missing or malformed attribute, is ignored. Without
one, the item reads "owner: unassigned (proposed: <control owner>)" and "due:
not set": the control's owner is only a proposal, never the assigned owner.
"""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from ..controls.engine import ORG_PROJECT, ControlResult, ControlSet, default_controls, evaluate
from ..controls.frameworks import FRAMEWORKS
from ..core.ledger import Ledger
from ..core.signing import Signer
from . import base
from .base import _NS, NS, CheckpointRef, DocumentError, json_bytes, line
from .conformance import catalog_sha256
from .issue import ISSUED_TYPE, DocumentKind, IssuedDocument, Seal, issue_document

DOC_TYPE = "poam"
SUBJECT = {"scope": "project"}
ASSIGNMENT_TYPE = "poam_assignment"
OPEN_STATUSES = ("failing", "stale")
RISK_STATUS = {"open": "open", "accepted": "deviation-approved", "closed": "closed"}
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def item_id(origin: str, project: str, control: str) -> str:
    """The stable id of the POA&M item for one control's weakness in one project."""
    return str(uuid.uuid5(_NS, f"{origin}|{project}|poam-item|{control}"))


def check_subject(subject: dict[str, Any]) -> None:
    if subject != SUBJECT:
        raise DocumentError("a POA&M covers one whole project: the subject must be {'scope': 'project'}")


def _text(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def valid_due(value: Any) -> bool:
    if not isinstance(value, str) or _DATE.fullmatch(value) is None:
        return False
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def assignments(recs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """The newest valid human_mfa poam_assignment per item id."""
    out: dict[str, dict[str, Any]] = {}
    for r in sorted(recs, key=lambda r: r["seq"]):
        a = r["attrs"]
        if r["type"] != ASSIGNMENT_TYPE or r["assurance"] != "human_mfa":
            continue
        if _text(a.get("item_id")) and _text(a.get("owner")) and _text(a.get("set_by")) and valid_due(a.get("due")):
            out[a["item_id"]] = r
    return out


def _affects(mappings: tuple[dict[str, str], ...]) -> list[dict[str, Any]]:
    by_fw: dict[str, set[str]] = {}
    for m in mappings:
        by_fw.setdefault(m["framework"], set()).add(m["requirement"])
    out = []
    for fw in FRAMEWORKS:
        if fw in by_fw:
            law = FRAMEWORKS[fw].law  # a law's entry never stands without its limits and duty
            out.append({"framework": fw, "title": FRAMEWORKS[fw].title, "requirements": sorted(by_fw[fw]),
                        **({"entries": [{"id": e.id, "limits": e.limits, "duty": e.duty} for e in law.entries
                                        if e.id in by_fw[fw]]} if law else {})})
    return out


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                controls: ControlSet | None = None, project_name: str | None = None) -> dict[str, Any]:
    check_subject(subject)
    controls = controls or default_controls()
    results = evaluate(ledger, project, controls, as_of=checkpoint.time, upto_seq=checkpoint.size,
                       org_upto_seq=org_checkpoint.size if org_checkpoint else 0)
    by_id = {r.control: r for r in results}
    recs = [r for r in ledger.records(project) if r["seq"] <= checkpoint.size]
    assigned = assignments(recs)
    prior = [r for r in recs if r["type"] == ISSUED_TYPE and r["assurance"] == "system"
             and r["attrs"].get("doc_type") == DOC_TYPE and r["attrs"].get("subject") == subject]
    previous = prior[-1] if prior else None
    today = checkpoint.time[:10]

    evidence: dict[tuple[str, int], dict[str, Any]] = {}

    def use(chain: str, seq: int) -> str:
        rec = ledger.get(chain, seq)
        if rec is None:  # pragma: no cover - every cited sequence comes from a record that exists
            raise DocumentError(f"the POA&M cites a missing record {chain}/{seq}")
        evidence[(chain, seq)] = base.cite(rec)
        return base.ref(chain, seq, project)

    def result_refs(res: ControlResult) -> list[str]:
        return [use(project, s) for s in res.cite] + [use(ORG_PROJECT, s) for s in res.cite_org]

    def first_listed(iid: str) -> dict[str, Any]:
        rec = next((r for r in prior if r["attrs"].get("checks", {}).get(iid) in ("open", "accepted")), None)
        if rec is None:
            return {"version": version, "date": checkpoint.time, "ref": None}
        return {"version": rec["attrs"].get("version"), "date": rec["received_ts"], "ref": use(project, rec["seq"])}

    items: list[dict[str, Any]] = []
    accepted: list[dict[str, Any]] = []
    for c in controls.controls:
        res = by_id[c.id]
        if res.status not in (*OPEN_STATUSES, "risk_accepted"):
            continue
        iid = item_id(ledger.origin, project, c.id)
        row: dict[str, Any] = {
            "id": iid, "control": c.id, "title": c.title, "control_status": res.status, "detail": res.detail,
            "proposed_owner": c.owner, "affects": _affects(c.mappings), "result_refs": result_refs(res),
            "first_detected": first_listed(iid), "last_evidence": res.last_evidence,
        }
        if res.status == "risk_accepted":
            acc_seq = max(s for s in res.cite if (ledger.get(project, s) or {}).get("type") == "risk_acceptance")
            a = ledger.get(project, acc_seq)["attrs"]  # type: ignore[index]
            row["acceptance"] = {"ref": use(project, acc_seq), "approved_by": a.get("approved_by"),
                                 "requested_by": a.get("requested_by"), "owner": a.get("owner"),
                                 "expires": a.get("expires"), "reason": str(a.get("reason", ""))[:500]}
            row["refs"] = sorted(set(row["result_refs"]) | {row["acceptance"]["ref"]})
            accepted.append(row)
            continue
        failing = [{"repo": f["repo"], "pr": f["pr"], "failed": list(f["failed"]), "detail": f.get("detail"),
                    "merge_seq": f["merge_seq"], "ref": use(project, f["merge_seq"])} for f in res.failing]
        asg = assigned.get(iid)
        assignment = None
        if asg is not None:
            a = asg["attrs"]
            assignment = {"owner": a["owner"].strip()[:200], "due": a["due"], "set_by": a["set_by"].strip()[:200],
                          "ref": use(project, asg["seq"]), "overdue": a["due"] < today}
        row.update(failing=failing, failing_count=res.failing_count, assignment=assignment)
        refs = set(row["result_refs"]) | {f["ref"] for f in failing}
        refs |= {x for x in (row["first_detected"]["ref"], assignment and assignment["ref"]) if x}
        row["refs"] = sorted(refs)
        items.append(row)

    listed = {r["id"] for r in items} | {r["id"] for r in accepted}
    by_item = {item_id(ledger.origin, project, c.id): c for c in controls.controls}
    closed: list[dict[str, Any]] = []
    if previous is not None:
        prev_ref = use(project, previous["seq"])
        for iid, state in sorted(previous["attrs"].get("checks", {}).items()):
            if state not in ("open", "accepted") or iid in listed:
                continue
            c = by_item.get(iid)
            res = by_id[c.id] if c is not None else None
            result_refs_ = result_refs(res) if res is not None else []
            closed.append({
                "id": iid, "control": c.id if c else None, "title": c.title if c else None,
                "control_status": res.status if res else "removed",
                "detail": res.detail if res else f"The control is no longer in controls set {controls.version}.",
                "was": state, "previous_version": previous["attrs"].get("version"), "previous_ref": prev_ref,
                "result_refs": result_refs_, "refs": sorted({prev_ref, *result_refs_}),
            })
        closed.sort(key=lambda r: (r["control"] or "", r["id"]))

    mapped = sorted({m["framework"] for c in controls.controls for m in c.mappings})
    title = f"Plan of action and milestones: {project_name or project}"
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
        "controls_version": controls.version,
        "catalogs": {fw: catalog_sha256(fw) for fw in mapped},
        "open_items": items,
        "accepted": accepted,
        "closed": closed,
        "previous_version": previous["attrs"].get("version") if previous else None,
        "summary": {"open": len(items), "accepted": len(accepted), "closed": len(closed),
                    "unassigned": sum(1 for r in items if r["assignment"] is None),
                    "overdue": sum(1 for r in items if r["assignment"] and r["assignment"]["overdue"])},
        "evidence": sorted(evidence.values(), key=lambda e: (e["project"] != project, e["project"], e["seq"])),
        "checks_summary": {**{r["id"]: "open" for r in items}, **{r["id"]: "accepted" for r in accepted},
                           **{r["id"]: "closed" for r in closed}},
    }


# ── renderers ────────────────────────────────────────────────────────────────


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("poam.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("poam.html.j2", model)


def _weakness(row: dict[str, Any]) -> str:
    text = row["detail"]
    if row.get("failing"):
        text += " Failing: " + "; ".join(f"{f['repo']}#{f['pr']} ({', '.join(f['failed'])})" for f in row["failing"])
        if row["failing_count"] > len(row["failing"]):
            text += f"; {row['failing_count']} in total"
        text += "."
    return text


def render_oscal(model: dict[str, Any]) -> dict[str, Any]:
    def uid(part: str) -> str:
        return base.doc_uuid(model["origin"], model["project"], DOC_TYPE, SUBJECT, model["version"], part)

    obs_of = {base.ref(e["project"], e["seq"], model["project"]): uid(f"obs:{e['project']}:{e['seq']}")
              for e in model["evidence"]}
    risks, poam_items = [], []
    for state, rows in (("open", model["open_items"]), ("accepted", model["accepted"]), ("closed", model["closed"])):
        for row in rows:
            risk_uuid = str(uuid.uuid5(_NS, f"{row['id']}|risk"))
            related = {"related-observations": [{"observation-uuid": obs_of[r]} for r in row["refs"]]} \
                if row["refs"] else {}
            name = f"{row['control']}: {row['title']}" if row["control"] else f"POA&M item {row['id']}"
            affects = "; ".join(f"{f['framework']} {', '.join(f['requirements'])}" + "".join(
                f" ({e['id']} cannot show: {e['limits']} Stays a duty: {e['duty']})" for e in f.get("entries", []))
                for f in row.get("affects", []))
            props = [{"name": "item-status", "ns": NS, "value": state},
                     {"name": "control-status", "ns": NS, "value": row["control_status"]}]
            if row["control"]:
                props.append({"name": "control", "ns": NS, "value": row["control"]})
            risk: dict[str, Any] = {
                "uuid": risk_uuid, "title": line(name),
                "description": line(_weakness(row)),
                "statement": line(f"Affects {affects}." if affects else "The weakness no longer applies."),
                "status": RISK_STATUS[state], "props": list(props), **related,
            }
            item_props = list(props)
            if state == "open":
                item_props.append({"name": "first-detected", "ns": NS, "value": row["first_detected"]["date"]})
                asg = row["assignment"]
                if asg:
                    item_props += [{"name": "owner", "ns": NS, "value": line(asg["owner"])},
                                   {"name": "due-date", "ns": NS, "value": asg["due"]},
                                   {"name": "assigned-by", "ns": NS, "value": line(asg["set_by"])}]
                    risk["deadline"] = f"{asg['due']}T23:59:59Z"
                    risk["remediations"] = [{
                        "uuid": str(uuid.uuid5(_NS, f"{row['id']}|remediation")), "lifecycle": "planned",
                        "title": line(f"Remediate {row['control']}"),
                        "description": line(f"Owner {asg['owner']}, due {asg['due']}, set by {asg['set_by']} "
                                            "in the portal with MFA."),
                    }]
                else:
                    item_props += [{"name": "owner-status", "ns": NS, "value": "unassigned"},
                                   {"name": "proposed-owner", "ns": NS, "value": line(row["proposed_owner"])}]
            elif state == "accepted":
                item_props.append({"name": "accepted-until", "ns": NS, "value": line(row["acceptance"]["expires"])})
            risks.append(risk)
            poam_items.append({
                "uuid": row["id"], "title": line(name),
                "description": line(_weakness(row) if state != "closed"
                                    else f"Closed: listed as {row['was']} in version {row['previous_version']}; "
                                         f"the control is now {row['control_status']}. {row['detail']}"),
                "props": item_props, **related, "related-risks": [{"risk-uuid": risk_uuid}],
            })
    if not poam_items:
        poam_items.append({
            "uuid": str(uuid.uuid5(_NS, f"{model['origin']}|{model['project']}|poam-none")),
            "title": "No weaknesses identified",
            "description": line(f"No control is failing or stale at ledger checkpoint {model['checkpoint']['size']}, "
                                "and no earlier version listed an item."),
            "props": [{"name": "item-status", "ns": NS, "value": "none"}],
        })
    return {"plan-of-action-and-milestones": {
        "uuid": model["doc_id"],
        "metadata": base.oscal_metadata(model, extra_props=[
            {"name": "controls-version", "ns": NS, "value": line(model["controls_version"])}]),
        "system-id": {"identifier-type": NS, "id": model["project"]},
        **({"observations": base.oscal_observations(model, uid)} if model["evidence"] else {}),
        **({"risks": risks} if risks else {}),
        "poam-items": poam_items,
        "back-matter": {"resources": [{
            "uuid": uid("method"), "title": "bpc POA&M method",
            "description": ("bpcd evaluates each internal control from ledger records inside one signed checkpoint. "
                            "Failing or stale controls are open items; risks accepted by a second person with MFA "
                            "are deviations; owners and due dates come only from poam_assignment records written "
                            "in the portal with MFA."),
        }]},
    }}


# ── issuing ──────────────────────────────────────────────────────────────────


def poam_kind(*, controls: ControlSet | None = None, project_name: str | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return build_model(ledger, controls=controls, project_name=project_name, **kw)

    return DocumentKind(
        DOC_TYPE, build,
        lambda m: {"md": render_markdown(m).encode("utf-8"), "oscal.json": json_bytes(render_oscal(m))},
        render_html,
        lambda s: "poam",
    )


def issue_poam(ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, org_name: str,
               controls: ControlSet | None = None, project_name: str | None = None,
               issued_by: str = "bpcd") -> IssuedDocument:
    """Issue the project's POA&M, judged at a fresh checkpoint."""
    return issue_document(ledger, poam_kind(controls=controls, project_name=project_name), signer=signer, seal=seal,
                          docs_dir=docs_dir, project=project, subject=dict(SUBJECT), org_name=org_name,
                          issued_by=issued_by)
