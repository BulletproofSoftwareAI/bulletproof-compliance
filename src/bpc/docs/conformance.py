"""Framework conformance reports: every requirement of one framework, judged from the controls.

The report evaluates the internal controls at the document's checkpoint, rolls
the results up to the framework's requirements through the OSCAL mappings, and
says for each requirement which controls cover it, what they found and which
ledger records that rests on. A requirement no control maps to is reported as
not assessed, never as met: the tool does not know, so it says so.

One builder serves every framework the controls map to (SSDF, SP 800-218A,
AI RMF, AI 600-1, ISO/IEC 27001 Annex A 8.25 to 8.34, ISO/IEC 42001, SOC 2,
SLSA and the regulatory catalogs); the notes below carry what differs.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from typing import Any

from ..controls.engine import ORG_PROJECT, ControlSet, default_controls, evaluate, requirement_status
from ..controls.frameworks import CATALOG_DIR, FRAMEWORKS
from ..controls.laws import NEXT_STEP, SHOWN_MEANS
from ..controls.laws import STATES as LAW_STATES
from ..core.ledger import Ledger
from . import base
from .base import NS, CheckpointRef, DocumentError, line

DOC_PREFIX = "conformance-"
STATUSES = ("met", "accepted", "attention", "gap", "no_activity", "not_covered")
STATUS_TEXT = {
    "met": "Every control mapped to the requirement is satisfied by evidence at the assurance it requires.",
    "accepted": "A mapped control fails or is stale, and a person other than the requester accepted the risk "
                "with MFA, until a date.",
    "attention": "A mapped control's newest evidence is older than its freshness window.",
    "gap": "A mapped control is failing.",
    "no_activity": "The mapped controls had nothing to judge in their window (for example, no merges).",
    "not_covered": "No internal control maps to this requirement. This tool does not assess it; evidence for it "
                   "must come from outside the ledger.",
}

# A law's entries never read as met here: the ledger links no test of a citing requirement to them.
LAW_STATUS_TEXT = {
    "evidence_shown": f"{SHOWN_MEANS} The ledger does not hold that link, so this report never says it; `bpc dossier` does.",
    "evidence_incomplete": "A control that speaks to the entry has evidence, good or bad, but no test of a "
                           "requirement that cites the entry is linked here.",
    "no_evidence": "Nothing in the ledger speaks to the entry.",
}

# What a reader must know about each framework before relying on the report.
NOTES: dict[str, list[str]] = {
    "nist-ssdf-1.1": [
        "NIST does not certify SSDF conformance. This report is the producer's own account of which SSDF tasks "
        "its controls address, with the evidence for each.",
        "SSDF task text is quoted verbatim from NIST SP 800-218 v1.1 (US Government work, public domain).",
    ],
    "nist-sp-800-218a": [
        "SP 800-218A adds tasks for organisations that train, fine-tune or deploy AI models. Tasks about training, "
        "testing and fine-tuning data apply only if the team trains or fine-tunes models; teams that only use "
        "hosted models may record them as not applicable.",
    ],
    "nist-ai-rmf-1.0": ["The AI RMF is voluntary. Subcategory statements are quoted verbatim from NIST AI 100-1."],
    "nist-ai-600-1": ["AI 600-1 suggested actions are voluntary. Action text is quoted verbatim from NIST AI 600-1."],
    "iso-27001-2022-a8": [
        "This is a secure-development statement for Annex A 8.25 to 8.34 only, not a Statement of Applicability: "
        "an SoA must address all 93 Annex A controls.",
        "Control titles and summaries are this tool's own wording; ISO text is not reproduced.",
    ],
    "iso-42001-2023": [
        "Several Annex A controls concern AI system development and data; they apply only if the team develops "
        "or fine-tunes AI systems rather than only using them.",
        "Control summaries are this tool's own wording; ISO text is not reproduced.",
    ],
    "aicpa-tsc-2017": ["Criterion summaries are this tool's own wording; AICPA text is not reproduced. A SOC 2 "
                       "report can only be issued by an independent CPA firm."],
    "eu-ai-act-2024": ["Most obligations bind providers and deployers of high-risk AI systems or general-purpose "
                       "AI models. This report is not legal advice.",
                       "Text used: OJ L, 2024/1689, 12.7.2024, as amended by Regulation (EU) 2026/1744 (OJ L, "
                       "2026/1744, 24.7.2026).",
                       "General dates of application (Article 113 as amended): Articles 4 and 5 since 2 February "
                       "2025; Article 4 in its present wording since 27 July 2026; the prohibitions in Article "
                       "5(1)(ba) and (bb), with paragraphs 1a and 1b, since 2 December 2026. Articles 53 and 55 since "
                       "2 August 2025. Articles 9 to 20 and 26 from 2 December 2027 for high-risk systems under "
                       "Article 6(2) and Annex III, and from 2 August 2028 for those under Article 6(1) and Annex I. "
                       "Article 27 from 2 December 2027; it covers only systems under Article 6(2). Article 50 since "
                       "2 August 2026, high-risk or not. Articles 43, 47, 49, 72 and 73 since 2 August 2026, but the "
                       "rules that class a system as high-risk apply only from the two later dates.",
                       "These dates and duties have exceptions that this report does not work out: Article 111 for "
                       "systems and models that were already on the market or in service; Article 2(2), under which "
                       "none of the 24 articles in this report applies to high-risk systems under Article 6(1) related to "
                       "products under Annex I, Section B; Article 2(13), under which delegated acts, due by 2 August "
                       "2027, may limit specific requirements or obligations of Articles 9 to 15 and 17 to 25 for other "
                       "systems under Article 6(1), where and as far as the product law in Annex I, Section A gives at "
                       "least equivalent protection and the overall level of protection is not reduced; and Article 5, "
                       "which since 2 February 2025 prohibits the use of real-time remote biometric identification "
                       "in publicly accessible spaces for law enforcement, with narrow exceptions; among other conditions, an "
                       "exception already requires the assessment of Article 27 and the registration of Article 49 (in "
                       "duly justified urgent cases the registration, but not the assessment, may follow without undue "
                       "delay)."],
    "nydfs-500-2023": ["Section summaries are this tool's own wording. This report is not legal advice."],
    "naic-668": ["Section summaries are this tool's own wording. State enactments of the model law differ."],
    "sox-itgc": ["SOX does not number IT general controls; these requirements are this tool's own model of the "
                 "domains auditors usually test."],
    "slsa-1.2": ["slsa.dev is normative; requirement summaries here are this tool's own wording."],
}


def doc_type(framework: str) -> str:
    return DOC_PREFIX + framework


def catalog_sha256(framework: str) -> str:
    fw = FRAMEWORKS[framework]
    return fw.sha256 or hashlib.sha256((CATALOG_DIR / fw.file).read_bytes()).hexdigest()


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                controls: ControlSet | None = None, project_name: str | None = None) -> dict[str, Any]:
    framework = subject.get("framework")
    if framework not in FRAMEWORKS:
        raise DocumentError(f"unknown framework {framework!r}")
    controls = controls or default_controls()
    fw = FRAMEWORKS[framework]
    results = evaluate(ledger, project, controls, as_of=checkpoint.time, upto_seq=checkpoint.size,
                       org_upto_seq=org_checkpoint.size if org_checkpoint else 0)
    reqs = requirement_status(results, controls, framework)
    if all(r["status"] == "not_covered" for r in reqs):
        raise DocumentError(f"no control in controls set {controls.version!r} maps to {framework}")
    by_id = {r.control: r for r in results}
    mapped_ids = sorted({row["control"] for r in reqs for row in r["controls"]})

    evidence: dict[tuple[str, int], dict[str, Any]] = {}

    def cited(result_id: str) -> list[str]:
        res = by_id[result_id]
        labels = []
        for chain, seqs in ((project, res.cite), (ORG_PROJECT, res.cite_org)):
            for seq in seqs:
                rec = ledger.get(chain, seq)
                if rec is None:  # pragma: no cover - results only cite records that exist
                    raise DocumentError(f"control {result_id} cites a missing record {chain}/{seq}")
                evidence[(chain, seq)] = base.cite(rec)
                labels.append(base.ref(chain, seq, project))
        return labels

    control_rows = []
    for cid in mapped_ids:
        c, res = controls.get(cid), by_id[cid]
        assert c is not None
        control_rows.append({
            "id": cid, "title": c.title, "owner": c.owner, "frequency": c.frequency, "procedure": c.procedure,
            "status": res.status, "detail": res.detail, "population": res.population,
            "failing_count": res.failing_count, "failing": res.failing, "last_evidence": res.last_evidence,
            "refs": cited(cid),
            "requirements": sorted(m["requirement"] for m in c.mappings if m["framework"] == framework),
        })
    refs_of = {row["id"]: row["refs"] for row in control_rows}

    groups: list[dict[str, Any]] = []
    for r in reqs:
        if not groups or groups[-1]["title"] != r["group"]:
            groups.append({"title": r["group"], "requirements": []})
        groups[-1]["requirements"].append({
            "id": r["requirement"], "title": r["title"], "text": r["text"], "status": r["status"],
            "controls": [{**row, "refs": refs_of[row["control"]]} for row in r["controls"]],
            **({"limits": r["limits"], "duty": r["duty"]} if fw.law else {}),
        })

    counts = Counter(r["status"] for r in reqs)
    title = f"{fw.title}: {'evidence' if fw.law else 'conformance'} report"
    return {
        "doc_type": doc_type(framework),
        "doc_id": base.doc_uuid(ledger.origin, project, doc_type(framework), subject, version),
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
        "framework": {"id": framework, "title": fw.title, "source": fw.source, "rights": fw.rights,
                      "sha256": catalog_sha256(framework),
                      **({"text_version": fw.law.text_version, "checked": fw.law.checked} if fw.law else {})},
        "notes": ([*fw.law.notes, f"{NEXT_STEP} `bpc dossier build --framework` then shows it; this report does not."]
                  if fw.law else NOTES.get(framework, [])),
        "controls_version": controls.version,
        "catalogs": {framework: catalog_sha256(framework)},
        "summary": [(s, counts.get(s, 0)) for s in (LAW_STATES if fw.law else STATUSES)],
        "total": len(reqs),
        "status_text": LAW_STATUS_TEXT if fw.law else STATUS_TEXT,
        "groups": groups,
        "controls": control_rows,
        "not_covered": [r["requirement"] for r in reqs if r["status"] == "not_covered"],
        "evidence": sorted(evidence.values(), key=lambda e: (e["project"] != project, e["project"], e["seq"])),
        "checks_summary": {r["requirement"]: r["status"] for r in reqs},
    }


# ── renderers ────────────────────────────────────────────────────────────────


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("conformance.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("conformance.html.j2", model)


def render_oscal(model: dict[str, Any]) -> dict[str, Any]:
    subject = {"framework": model["framework"]["id"]}
    status_text = model["status_text"]

    def uid(part: str) -> str:
        return base.doc_uuid(model["origin"], model["project"], model["doc_type"], subject, model["version"], part)

    obs_of = {base.ref(e["project"], e["seq"], model["project"]): uid(f"obs:{e['project']}:{e['seq']}")
              for e in model["evidence"]}
    covered, findings, outside, states = [], [], list(model["not_covered"]), []
    for g in model["groups"]:
        for r in g["requirements"]:
            if r["status"] == "not_covered":
                continue
            if "duty" in r and not r["controls"]:
                outside.append(r["id"])
                continue
            covered.append(r["id"])
            refs = sorted({ref for c in r["controls"] for ref in c["refs"]})
            explain = "; ".join(f"{c['control']} {c['status']}" for c in r["controls"]) or "none"
            beside = f" Cannot show: {r['limits']} Stays a duty: {r['duty']}" if "duty" in r else ""
            if "duty" in r:  # a finding must be satisfied or not-satisfied, and for a law this report says neither
                states.append({
                    "uuid": uid(f"finding:{r['id']}"), "title": line(f"{r['id']}: {r['title']}"),
                    "description": line(f"{status_text[r['status']]} Controls: {explain}.{beside}"),
                    "props": [{"name": "rollup-status", "ns": NS, "value": r["status"]}],
                    "methods": ["EXAMINE"], "collected": model["generated_at"]})
                continue
            findings.append({
                "uuid": uid(f"finding:{r['id']}"),
                "title": line(f"{r['id']}: {r['title']}"),
                "description": line(f"{status_text[r['status']]} Controls: {explain}.{beside}"),
                "props": [{"name": "rollup-status", "ns": NS, "value": r["status"]}],
                "target": {"type": "objective-id", "target-id": r["id"],
                           "status": {"state": "satisfied" if r["status"] == "met" else "not-satisfied",
                                      **({"remarks": status_text[r["status"]]} if r["status"] != "met" else {})}},
                **({"related-observations": [{"observation-uuid": obs_of[x]} for x in refs]} if refs else {}),
            })
    selection: dict[str, Any] = {"include-controls": [{"control-id": c} for c in covered]} if covered else {"include-all": {}}
    if outside:
        selection["exclude-controls"] = [{"control-id": c} for c in outside]
        selection["remarks"] = "Excluded requirements have no mapped internal control and were not assessed."
    plan_uuid = uid("assessment-plan")
    fw = model["framework"]
    observations = [*base.oscal_observations(model, uid), *states]
    return {"assessment-results": {
        "uuid": model["doc_id"],
        "metadata": base.oscal_metadata(model, extra_props=[
            {"name": "framework", "ns": NS, "value": fw["id"]},
            {"name": "catalog-sha256", "ns": NS, "value": fw["sha256"]},
            *([{"name": "law-text", "ns": NS, "value": line(fw["text_version"])}] if "text_version" in fw else []),
            {"name": "controls-version", "ns": NS, "value": line(model["controls_version"])}]),
        "import-ap": {"href": f"#{plan_uuid}"},
        "results": [{
            "uuid": uid("result"),
            "title": line(f"{fw['title']} requirements for project {model['project']}"),
            "description": line(f"Controls evaluated at ledger checkpoint {model['checkpoint']['size']} "
                                f"(root {model['checkpoint']['root']}) and rolled up through the control "
                                "mappings."),
            "start": model["generated_at"],
            "end": model["generated_at"],
            "reviewed-controls": {"control-selections": [selection]},
            **({"observations": observations} if observations else {}),
            **({"findings": findings} if findings else {}),
        }],
        "back-matter": {"resources": [
            {"uuid": plan_uuid, "title": "bpc control-mapping assessment method",
             "description": ("bpcd evaluates each internal control from ledger records inside one signed "
                             "checkpoint, accepting only the assurance levels the control's rule names, and rolls "
                             "results up to requirements through OSCAL control mappings.")},
            {"uuid": uid("catalog"), "title": line(fw["title"]),
             "description": line(f"Requirement catalog: {fw['source']}. {fw['rights']}."),
             "props": [{"name": "sha256", "ns": NS, "value": fw["sha256"]}]},
        ]},
    }}
