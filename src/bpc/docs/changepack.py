"""The SOC 2 CC8.1 change-management pack for one period.

An auditor testing CC8.1 asks for the population of changes in the period, how
each was authorised, tested and approved before it reached production, the
exceptions, and how exceptions were handled. The pack answers from the ledger:

- the population is every merge bpcd's GitHub sync recorded with received_ts
  in [start, end), keyed exactly like `bpcd population`, with its sha256, so
  an auditor can match the pack against a population export or a recorded
  sample;
- each change carries the four per-PR checks of the AI provenance record
  (independent approval, approval of the final head, approval before merge, CI
  on the final commit), each citing the records behind it;
- exceptions are listed with the risk acceptances and release gates in effect.

The population is not yet reconciled against GitHub's own list of merged pull
requests; the pack says so.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..controls.engine import ControlSet, default_controls, expired
from ..controls.sampling import SAMPLE_TYPE, population_sha256
from ..core.ledger import Ledger
from ..core.timefmt import check_ts
from . import base, provenance
from .base import NS, CheckpointRef, DocumentError, line

DOC_TYPE = "soc2-cc8.1-change-pack"
FRAMEWORK, REQUIREMENT = "aicpa-tsc-2017", "CC8.1"
CHECK_TITLES = {
    "independent-approval": "Independent approval",
    "approval-covers-final-head": "Approval covers the final head",
    "approved-before-merge": "Approved before merge",
    "ci-on-final-head": "CI on the final commit",
}
CHECKS = tuple(CHECK_TITLES)


def stem(subject: dict[str, Any]) -> str:
    p = subject["period"]
    return f"cc8.1-{p['start'][:10]}_{p['end'][:10]}"


def check_period(subject: dict[str, Any]) -> tuple[str, str]:
    period = subject.get("period")
    if not isinstance(period, dict) or set(period) != {"start", "end"}:
        raise DocumentError("the subject needs period.start and period.end")
    try:
        start, end = check_ts(period["start"], "period.start"), check_ts(period["end"], "period.end")
    except ValueError as exc:
        raise DocumentError(str(exc)) from exc
    if start >= end:
        raise DocumentError("the period must end after it starts")
    return start, end


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                controls: ControlSet | None = None, project_name: str | None = None) -> dict[str, Any]:
    start, end = check_period(subject)
    if end > checkpoint.time:
        raise DocumentError(f"the period ends {end}, after the evidence cut-off {checkpoint.time}; "
                            "issue the pack once the period is over")
    controls = controls or default_controls()
    recs = [r for r in ledger.records(project) if r["seq"] <= checkpoint.size]
    evidence: dict[int, dict[str, Any]] = {}

    def use(rec: dict[str, Any]) -> str:
        evidence[rec["seq"]] = base.cite(rec)
        return base.ref(project, rec["seq"], project)

    by_seq = {r["seq"]: r for r in recs}
    merges: dict[tuple[str, int], dict[str, Any]] = {}
    for r in recs:
        a = r["attrs"]
        if r["type"] == "merge" and start <= r["received_ts"] < end and isinstance(a.get("repo"), str) \
                and isinstance(a.get("pr"), int):
            merges.setdefault((a["repo"], a["pr"]), r)

    changes = []
    for (repo, pr), merge in sorted(merges.items()):
        row: dict[str, Any] = {"key": f"{repo}#{pr}", "repo": repo, "pr": pr, "merge_ref": use(merge),
                               "merged_at": merge["client_ts"], "merged_by": merge["attrs"].get("merged_by"),
                               "received_ts": merge["received_ts"]}
        try:
            m = provenance.build_model(ledger, project=project, repo=repo, pr=pr, checkpoint=checkpoint, org_name="")
        except provenance.ProvenanceError as exc:
            row.update(title="", author=None, ai=False, checks={c: "not-satisfied" for c in CHECKS},
                       refs={c: [] for c in CHECKS}, detail=str(exc))
        else:
            got = {c["id"]: c for c in m["checks"]}
            row.update(title=m["subject"]["title"], author=m["subject"]["author"], ai=m["ai"]["involved"],
                       checks={c: got[c]["state"] for c in CHECKS},
                       refs={c: [use(by_seq[s]) for s in got[c]["cite"] if s in by_seq] for c in CHECKS},
                       detail=None)
        row["exception"] = any(v != "satisfied" for v in row["checks"].values())
        changes.append(row)

    cc81 = [c for c in controls.controls
            if any(m["framework"] == FRAMEWORK and m["requirement"] == REQUIREMENT for m in c.mappings)]
    control_rows = []
    for c in cc81:
        row = {"id": c.id, "title": c.title, "owner": c.owner, "frequency": c.frequency, "procedure": c.procedure,
               "kind": c.rule["kind"]}
        if c.rule["kind"] == "pr_check":
            applies = [ch for ch in changes if ch["ai"] or not c.rule.get("only_ai")]
            failing = [ch["key"] for ch in applies if any(ch["checks"][k] != "satisfied" for k in c.rule["checks"])]
            row.update(checks=list(c.rule["checks"]), population=len(applies), exceptions=failing, refs=[],
                       state="no-population" if not applies else ("satisfied" if not failing else "not-satisfied"))
        else:
            row["checks"] = []
            hits = [r for r in recs if r["type"] in c.rule["types"] and r["assurance"] in c.rule["assurance"]
                    and start <= r["received_ts"] < end
                    and all(r["attrs"].get(k) in v for k, v in c.rule.get("attrs", {}).items())]
            row.update(population=len(hits), exceptions=[], refs=[use(r) for r in hits],
                       state="satisfied" if hits else "not-satisfied")
        control_rows.append(row)

    cc81_ids = {c.id for c in cc81}
    acceptances = [r for r in recs if r["type"] == "risk_acceptance" and r["assurance"] == "human_mfa"
                   and r["attrs"].get("control") in cc81_ids and r["attrs"].get("decision") == "approved"
                   and r["received_ts"] < end and r["attrs"].get("expires") is not None
                   and not expired(r, start)]
    gates = [r for r in recs if r["type"] == "gate_decision" and r["assurance"] == "human_mfa"
             and start <= r["received_ts"] < end]
    samples = [r for r in recs if r["type"] == SAMPLE_TYPE and r["attrs"].get("control") in cc81_ids
               and r["attrs"].get("period_start") == start and r["attrs"].get("period_end") == end]
    pop_sha = population_sha256(sorted(changes, key=lambda c: c["key"]))  # the order `bpcd population` uses

    title = f"SOC 2 CC8.1 change-management pack: {start[:10]} to {end[:10]}"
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
        "label": base.SELF_ASSESSMENT,
        "period": {"start": start, "end": end},
        "controls_version": controls.version,
        "population": {"size": len(changes), "sha256": pop_sha,
                       "ai_assisted": sum(1 for c in changes if c["ai"]),
                       "exceptions": sum(1 for c in changes if c["exception"])},
        "check_titles": CHECK_TITLES,
        "check_failures": sorted(Counter(k for c in changes for k, v in c["checks"].items()
                                         if v != "satisfied").items()),
        "changes": changes,
        "controls": control_rows,
        "acceptances": [{"ref": use(r), "control": r["attrs"].get("control"), "expires": r["attrs"].get("expires"),
                         "approved_by": r["attrs"].get("approved_by"), "requested_by": r["attrs"].get("requested_by"),
                         "reason": str(r["attrs"].get("reason", ""))[:500]} for r in acceptances],
        "gates": [{"ref": use(r), "title": str(r["attrs"].get("title", ""))[:200],
                   "decision": r["attrs"].get("decision"), "decided_at": r["received_ts"]} for r in gates],
        "samples": [{"ref": use(r), "control": r["attrs"]["control"], "size": r["attrs"].get("size"),
                     "seed": r["attrs"].get("seed"), "selected": r["attrs"].get("selected", []),
                     "population_sha256": r["attrs"].get("population_sha256"),
                     "matches": r["attrs"].get("population_sha256") == pop_sha} for r in samples],
        "evidence": [evidence[s] for s in sorted(evidence)],
        "checks_summary": {c["key"]: "exception" if c["exception"] else "pass" for c in changes},
    }


# ── renderers ────────────────────────────────────────────────────────────────


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("changepack.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("changepack.html.j2", model)


def render_oscal(model: dict[str, Any]) -> dict[str, Any]:
    subject = {"period": model["period"]}

    def uid(part: str) -> str:
        return base.doc_uuid(model["origin"], model["project"], DOC_TYPE, subject, model["version"], part)

    obs_of = {base.ref(e["project"], e["seq"], model["project"]): uid(f"obs:{e['project']}:{e['seq']}")
              for e in model["evidence"]}
    by_key = {c["key"]: c for c in model["changes"]}
    findings = []
    for c in model["controls"]:
        if c["kind"] == "pr_check":
            refs = sorted({by_key[key]["merge_ref"] for key in c["exceptions"]})
            detail = (f"{len(c['exceptions'])} of {c['population']} changes are exceptions: "
                      f"{', '.join(c['exceptions'][:20])}." if c["exceptions"]
                      else f"All {c['population']} changes in the period pass." if c["population"]
                      else "No changes merged in the period.")
        else:
            refs = sorted(set(c["refs"]))
            detail = f"{c['population']} matching record(s) in the period."
        findings.append({
            "uuid": uid(f"finding:{c['id']}"),
            "title": line(f"{c['id']}: {c['title']}"),
            "description": line(detail),
            "props": [{"name": "control", "ns": NS, "value": c["id"]},
                      {"name": "population", "ns": NS, "value": str(c["population"])}],
            "target": {"type": "objective-id", "target-id": REQUIREMENT,
                       "status": {"state": "satisfied" if c["state"] == "satisfied" else "not-satisfied",
                                  **({"remarks": "Nothing in the period to test."}
                                     if c["state"] == "no-population" else {})}},
            **({"related-observations": [{"observation-uuid": obs_of[x]} for x in refs]} if refs else {}),
        })
    plan_uuid = uid("assessment-plan")
    p = model["period"]
    return {"assessment-results": {
        "uuid": model["doc_id"],
        "metadata": base.oscal_metadata(model, extra_props=[
            {"name": "period-start", "ns": NS, "value": p["start"]},
            {"name": "period-end", "ns": NS, "value": p["end"]},
            {"name": "population-size", "ns": NS, "value": str(model["population"]["size"])},
            {"name": "population-sha256", "ns": NS, "value": model["population"]["sha256"]}]),
        "import-ap": {"href": f"#{plan_uuid}"},
        "results": [{
            "uuid": uid("result"),
            "title": line(f"CC8.1 change management, {p['start']} to {p['end']}"),
            "description": line(f"Every merge recorded in the period ({model['population']['size']}), judged at "
                                f"ledger checkpoint {model['checkpoint']['size']}."),
            "start": p["start"],
            "end": p["end"],
            "reviewed-controls": {"control-selections": [{"include-controls": [{"control-id": REQUIREMENT}]}]},
            **({"observations": base.oscal_observations(model, uid)} if model["evidence"] else {}),
            **({"findings": findings} if findings else {}),
        }],
        "back-matter": {"resources": [{
            "uuid": plan_uuid, "title": "bpc CC8.1 change-management test method",
            "description": ("The population is every merge bpcd's GitHub sync recorded in the period. Each change "
                            "is tested for independent approval of its final head before merge and for CI on its "
                            "final commit, from platform-verified and CI-verified records only."),
        }]},
    }}
