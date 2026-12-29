"""The POA&M: open items, accepted risks, closed items, human-set owners, stable ids, formats."""

import json
import re
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from bpc.controls.engine import ORG_PROJECT, default_controls, parse_controls
from bpc.core.timefmt import TS_FORMAT
from bpc.docs import conformance, poam
from bpc.docs.base import CheckpointRef, DocumentError
from bpc.docs.pdf import validate_seal
from bpc.server.github import GitHubSync

from ..fake_github import API, FakeGitHub
from ..oscal_schema import errors as oscal_errors
from .test_conformance import model_of as conformance_model
from .test_conformance import populate, put
from .test_provenance import P, REPO, seal  # noqa: F401 - seal is a fixture

FAILING_AFTER_POPULATE = {"BPC-SBOM-01", "BPC-PROV-01", "BPC-REL-01", "BPC-POL-02", "BPC-POL-03", "BPC-TRN-01",
                          "BPC-ACC-01"}


def later(days):
    return (datetime.now(UTC).replace(tzinfo=None) + timedelta(days=days)).strftime(TS_FORMAT)


def iid(ledger, control, project=P):
    return poam.item_id(ledger.origin, project, control)


def model_of(ledger, version=1, at=None, controls=None, checkpoint=None, org_checkpoint=None):
    cp = checkpoint or CheckpointRef.latest(ledger, P)
    if at:
        cp = CheckpointRef(cp.size, cp.root, at)
    return poam.build_model(ledger, project=P, subject={"scope": "project"}, checkpoint=cp,
                            org_checkpoint=org_checkpoint or CheckpointRef.latest_or_none(ledger, ORG_PROJECT),
                            org_name="Acme Ltd",
                            version=version, supersedes=None, controls=controls, project_name="Payments API")


def issue(ledger, signer, seal, tmp_path, **kw):
    return poam.issue_poam(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                           org_name="Acme Ltd", project_name="Payments API", **kw)


def assign(ledger, item, owner="dana@acme.test", due="2026-12-31", set_by="ao@acme.test", assurance="human_mfa"):
    return put(ledger, "poam_assignment", assurance, item_id=item, owner=owner, due=due, set_by=set_by)


def accept(ledger, control="BPC-SBOM-01", approved_by="ao@acme.test", requested_by="dev@acme.test"):
    return put(ledger, "risk_acceptance", "human_mfa", control=control, decision="approved", requested_by=requested_by,
               approved_by=approved_by, owner="sec@acme.test", expires="2999-01-01", reason="SBOM tooling next quarter")


def by_control(rows):
    return {r["control"]: r for r in rows}


def self_approved_pr(ledger):
    from ..controls.test_engine import human_pr
    from ..fake_github import review

    gh = FakeGitHub()
    gh.add(REPO, human_pr(21, [review(5, "carol", "APPROVED", "21" * 20)]))  # approved by its own author
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)


# ── content ──────────────────────────────────────────────────────────────────


def test_items_are_the_failing_and_stale_controls_only(ledger):
    populate(ledger)
    ledger.checkpoint()
    m = model_of(ledger)
    assert set(by_control(m["open_items"])) == FAILING_AFTER_POPULATE
    assert all(r["control_status"] == "failing" for r in m["open_items"])
    assert m["accepted"] == [] and m["closed"] == []
    # Twenty days on, the CI-verified scan (14-day window) is stale; the 30-day agent session is not.
    stale = model_of(ledger, at=later(20))
    rows = by_control(stale["open_items"])
    assert set(rows) == FAILING_AFTER_POPULATE | {"BPC-SCAN-01"}
    assert rows["BPC-SCAN-01"]["control_status"] == "stale" and rows["BPC-SCAN-01"]["last_evidence"]
    assert rows["BPC-SCAN-01"]["result_refs"]  # the stale scan is cited
    assert stale["checks_summary"] == {iid(ledger, c): "open" for c in rows}


def test_the_date_of_late_evidence_is_not_called_its_arrival(ledger):
    """A scan that arrives today says that it was made forty days ago: that date is not when the ledger got it."""
    made = later(-40)
    ledger.append(P, type="scan", actor="ci@acme.test", actor_kind="ci", assurance="ci_verified", client_ts=made,
                  idempotency_key="late", attrs={"name": "semgrep"})
    ledger.checkpoint()
    for md in (poam.render_markdown(model_of(ledger)), conformance.render_markdown(conformance_model(ledger))):
        line = next(x for x in md.splitlines() if made in x)
        assert line.startswith(f"- **Date of the newest evidence:** {made}") and "received" not in line


def test_controls_with_nothing_to_judge_are_not_items(ledger):
    put(ledger, "scan", "ci_verified", name="semgrep")  # no merges at all: the per-change controls are idle
    ledger.checkpoint()
    m = model_of(ledger)
    idle = {"BPC-CHG-01", "BPC-CHG-02", "BPC-CI-01", "BPC-AGT-02"}
    assert not idle & set(by_control(m["open_items"]))
    assert "BPC-SBOM-01" in by_control(m["open_items"]) and "BPC-SCAN-01" not in by_control(m["open_items"])


def test_failing_changes_and_every_affected_requirement_are_listed(ledger, signer, seal, tmp_path):
    populate(ledger)
    self_approved_pr(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    m = model_of(ledger)
    chg = by_control(m["open_items"])["BPC-CHG-01"]
    assert [(f["repo"], f["pr"], f["failed"]) for f in chg["failing"]] == [(REPO, 21, ["independent-approval"])]
    merge_seq = chg["failing"][0]["merge_seq"]
    assert ledger.get(P, merge_seq)["type"] == "merge" and f"r{merge_seq}" in chg["refs"]
    assert f"  - {REPO} #21: independent-approval (merge record `{P}/{merge_seq}`)[^r{merge_seq}]" in md
    assert chg["affects"] == [
        {"framework": "nist-ssdf-1.1", "title": "NIST SP 800-218 Secure Software Development Framework v1.1",
         "requirements": ["PW.7.2"]},
        {"framework": "nist-sp-800-218a", "title": "NIST SP 800-218A SSDF Community Profile for Generative AI and "
         "Dual-Use Foundation Models", "requirements": ["PW.7.2"]},
        {"framework": "aicpa-tsc-2017", "title": "SOC 2 Trust Services Criteria (selected common criteria)",
         "requirements": ["CC8.1"]},
        {"framework": "iso-27001-2022-a8", "title": "ISO/IEC 27001:2022 Annex A 8.25 to 8.34",
         "requirements": ["A.8.32"]},
        {"framework": "slsa-1.2", "title": "SLSA v1.2 Build and Source tracks", "requirements": ["source-l4"]},
        {"framework": "nydfs-500-2023", "title": "NYDFS 23 NYCRR Part 500 (as amended 2023)",
         "requirements": ["sec-500.8"]},
        {"framework": "sox-itgc", "title": "IT general controls for SOX 404 (bulletproof-compliance model)",
         "requirements": ["PC-3", "PC-4"]},
    ]
    assert "1 of 2 merged changes fail: independent-approval." in md


def test_accepted_risks_are_listed_with_their_acceptance_not_as_open_items(ledger):
    populate(ledger)
    acc = accept(ledger)
    accept(ledger, control="BPC-PROV-01", approved_by="dev@acme.test")  # self-approved: not an acceptance
    ledger.checkpoint()
    m = model_of(ledger)
    assert "BPC-SBOM-01" not in by_control(m["open_items"]) and "BPC-PROV-01" in by_control(m["open_items"])
    row = by_control(m["accepted"])["BPC-SBOM-01"]
    assert row["acceptance"]["ref"] == f"r{acc}" and row["acceptance"]["approved_by"] == "ao@acme.test"
    assert row["acceptance"]["expires"] == "2999-01-01" and f"r{acc}" in row["refs"]
    assert m["checks_summary"][iid(ledger, "BPC-SBOM-01")] == "accepted"
    assert m["summary"]["accepted"] == 1
    md = poam.render_markdown(m)
    accepted_section = md.split("## Accepted risks")[1].split("## Closed items")[0]
    assert "BPC-SBOM-01" in accepted_section and f"until 2999-01-01[^r{acc}]" in accepted_section
    assert "BPC-SBOM-01" not in md.split("## Open items")[1].split("## Accepted risks")[0]


def test_item_ids_are_deterministic_and_stable_across_versions(ledger, signer, seal, tmp_path):
    populate(ledger)
    v1 = issue(ledger, signer, seal, tmp_path)
    put(ledger, "scan", "ci_verified", name="semgrep again")
    v2 = issue(ledger, signer, seal, tmp_path)
    assert v1.doc_id != v2.doc_id
    assert v1.manifest["checks"] == v2.manifest["checks"]
    expected = str(uuid.uuid5(uuid.UUID("6f0f0c4e-8d43-5d2a-9b51-3c3b1f0e2a77"),
                              f"{ledger.origin}|{P}|poam-item|BPC-SBOM-01"))
    assert iid(ledger, "BPC-SBOM-01") == expected and expected in v2.manifest["checks"]
    assert len({iid(ledger, c) for c in FAILING_AFTER_POPULATE}) == len(FAILING_AFTER_POPULATE)
    assert poam.item_id("other/origin", P, "BPC-SBOM-01") != expected != poam.item_id(ledger.origin, "web",
                                                                                         "BPC-SBOM-01")
    oscal = json.loads(v2.files["oscal.json"].read_bytes())["plan-of-action-and-milestones"]
    assert expected in {i["uuid"] for i in oscal["poam-items"]}


def test_without_an_assignment_the_owner_is_only_proposed(ledger):
    populate(ledger)
    ledger.checkpoint()
    m = model_of(ledger)
    sbom = by_control(m["open_items"])["BPC-SBOM-01"]
    assert sbom["assignment"] is None and sbom["proposed_owner"] == "security lead"
    md = poam.render_markdown(m)
    assert "- **Owner:** unassigned (proposed: security lead)\n- **Due:** not set" in md
    assert "**Owner:** security lead" not in md and "**Owner:** engineering lead" not in md
    assert m["summary"]["unassigned"] == len(m["open_items"])
    html = poam.render_html(m)
    assert "unassigned (proposed: security lead)" in html and "<dd>not set</dd>" in html
    item = next(i for i in poam.render_oscal(m)["plan-of-action-and-milestones"]["poam-items"]
                if i["uuid"] == sbom["id"])
    props = {p["name"]: p["value"] for p in item["props"]}
    assert props["owner-status"] == "unassigned" and props["proposed-owner"] == "security lead"
    assert "owner" not in props and "due-date" not in props


def test_owner_and_due_come_only_from_a_valid_human_mfa_assignment(ledger):
    populate(ledger)
    item = iid(ledger, "BPC-SBOM-01")
    assign(ledger, item, owner="mallory@agent", assurance="declared")  # an agent's own claim
    assign(ledger, item, owner="eve@acme.test", due="2026-02-30")  # not a calendar date
    assign(ledger, item, owner="eve@acme.test", due="31/12/2026")
    assign(ledger, item, owner="  ", due="2026-12-31")
    assign(ledger, item, owner="eve@acme.test", set_by="")
    assign(ledger, iid(ledger, "BPC-PROV-01"), owner="frank@acme.test")  # another item
    ledger.checkpoint()
    assert by_control(model_of(ledger)["open_items"])["BPC-SBOM-01"]["assignment"] is None
    first = assign(ledger, item, owner="dana@acme.test", due="2026-11-30")
    newest = assign(ledger, item, owner="grace@acme.test", due="2027-01-15", set_by="co@acme.test")
    ledger.checkpoint()
    m = model_of(ledger)
    asg = by_control(m["open_items"])["BPC-SBOM-01"]["assignment"]
    assert asg == {"owner": "grace@acme.test", "due": "2027-01-15", "set_by": "co@acme.test", "ref": f"r{newest}",
                   "overdue": False}
    assert f"r{newest}" in by_control(m["open_items"])["BPC-SBOM-01"]["refs"] and first != newest
    assert by_control(m["open_items"])["BPC-PROV-01"]["assignment"]["owner"] == "frank@acme.test"
    md = poam.render_markdown(m)
    assert f"- **Owner:** grace@acme.test, set by co@acme.test with MFA[^r{newest}]\n- **Due:** 2027-01-15\n" in md
    item_oscal = next(i for i in poam.render_oscal(m)["plan-of-action-and-milestones"]["poam-items"]
                      if i["uuid"] == item)
    props = {p["name"]: p["value"] for p in item_oscal["props"]}
    assert (props["owner"], props["due-date"], props["assigned-by"]) == ("grace@acme.test", "2027-01-15",
                                                                         "co@acme.test")
    risk = next(r for r in poam.render_oscal(m)["plan-of-action-and-milestones"]["risks"]
                if r["uuid"] == item_oscal["related-risks"][0]["risk-uuid"])
    assert risk["deadline"] == "2027-01-15T23:59:59Z" and risk["remediations"][0]["lifecycle"] == "planned"


def test_a_due_date_in_the_past_is_overdue(ledger):
    populate(ledger)
    assign(ledger, iid(ledger, "BPC-SBOM-01"), due="2020-01-01")
    ledger.checkpoint()
    m = model_of(ledger)
    assert by_control(m["open_items"])["BPC-SBOM-01"]["assignment"]["overdue"] is True
    assert m["summary"]["overdue"] == 1
    assert "- **Due:** 2020-01-01 (overdue)" in poam.render_markdown(m)


def test_assignment_validation():
    assert poam.valid_due("2028-02-29") and not poam.valid_due("2027-02-29")
    assert not poam.valid_due("2027-1-05") and not poam.valid_due(20271231) and not poam.valid_due(None)
    assert not poam.valid_due("2027-12-31T00:00:00Z") and not poam.valid_due(" 2027-12-31")


def test_closed_items_are_reported_once_on_the_next_version(ledger, signer, seal, tmp_path):
    populate(ledger)
    v1 = issue(ledger, signer, seal, tmp_path)
    sbom, prov = iid(ledger, "BPC-SBOM-01"), iid(ledger, "BPC-PROV-01")
    assert v1.manifest["checks"][sbom] == "open"
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    v2 = issue(ledger, signer, seal, tmp_path)
    assert v2.manifest["checks"][sbom] == "closed" and v2.manifest["checks"][prov] == "open"
    m2 = model_of(ledger, version=2, checkpoint=CheckpointRef(v2.manifest["checkpoint"]["size"],
                                                              v2.manifest["checkpoint"]["root"],
                                                              v2.manifest["checkpoint"]["time"]))
    closed = by_control(m2["closed"])["BPC-SBOM-01"]
    assert closed["was"] == "open" and closed["previous_version"] == 1 and closed["control_status"] == "satisfied"
    assert closed["previous_ref"] == f"r{v1.record['seq']}" and closed["result_refs"]
    assert by_control(m2["open_items"])["BPC-PROV-01"]["first_detected"] == {
        "version": 1, "date": v1.record["received_ts"], "ref": f"r{v1.record['seq']}"}
    md = v2.files["md"].read_text()
    assert f"Listed as open in version 1[^r{v1.record['seq']}]; the control is now **satisfied**." in md
    v3 = issue(ledger, signer, seal, tmp_path)
    assert sbom not in v3.manifest["checks"]  # reported closed once, against the version that had it open
    assert "No item listed in version 2 has closed." in v3.files["md"].read_text()


def test_an_accepted_risk_that_is_fixed_closes_and_a_new_weakness_is_first_detected_now(ledger, signer, seal,
                                                                                         tmp_path):
    populate(ledger)
    accept(ledger)
    v1 = issue(ledger, signer, seal, tmp_path)
    assert v1.manifest["checks"][iid(ledger, "BPC-SBOM-01")] == "accepted"
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    self_approved_pr(ledger)
    v2 = issue(ledger, signer, seal, tmp_path)
    assert v2.manifest["checks"][iid(ledger, "BPC-SBOM-01")] == "closed"
    ledger.checkpoint()
    m = model_of(ledger, version=3)
    chg = by_control(m["open_items"])["BPC-CHG-01"]
    assert chg["first_detected"]["version"] == 2 and chg["first_detected"]["ref"] == f"r{v2.record['seq']}"
    rel = by_control(m["open_items"])["BPC-REL-01"]
    assert rel["first_detected"]["version"] == 1


def test_a_control_removed_from_the_controls_set_closes_as_removed(ledger, signer, seal, tmp_path):
    populate(ledger)
    issue(ledger, signer, seal, tmp_path)
    only_scan = parse_controls({"version": "t", "controls": [{
        "id": "C1", "title": "t", "owner": "o", "frequency": "f", "procedure": "p",
        "rule": {"kind": "evidence", "types": ["scan"], "assurance": ["ci_verified"], "freshness_days": 30},
        "mappings": [{"framework": "nist-ssdf-1.1", "requirement": "RV.1.2", "relationship": "subset-of"}]}]})
    v2 = issue(ledger, signer, seal, tmp_path, controls=only_scan)
    assert set(v2.manifest["checks"].values()) == {"closed"}
    assert len(v2.manifest["checks"]) == len(FAILING_AFTER_POPULATE)
    assert "the control is now **removed**" in v2.files["md"].read_text()
    oscal = json.loads(v2.files["oscal.json"].read_bytes())
    assert oscal_errors(oscal, "poam") == []


def test_declared_or_late_records_never_change_a_pinned_plan(ledger, signer, seal, tmp_path):
    populate(ledger)
    self_approved_pr(ledger)
    ledger.checkpoint()
    cp, org_cp = CheckpointRef.latest(ledger, P), CheckpointRef.latest(ledger, ORG_PROJECT)
    first = model_of(ledger, checkpoint=cp, org_checkpoint=org_cp)
    # Records after the checkpoints (an assignment, new evidence in both chains, even an issued POA&M)
    # change nothing in a plan regenerated at the same checkpoints.
    assign(ledger, iid(ledger, "BPC-SBOM-01"))
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="ai-use", version="1")
    issue(ledger, signer, seal, tmp_path)
    put(ledger, "sbom", "ci_verified", name="cyclonedx again")
    again = model_of(ledger, checkpoint=cp, org_checkpoint=org_cp)
    assert poam.render_markdown(first) == poam.render_markdown(again)
    assert poam.render_oscal(first) == poam.render_oscal(again)
    assert poam.json_bytes(poam.render_oscal(first)) == poam.json_bytes(poam.render_oscal(again))


# ── formats ──────────────────────────────────────────────────────────────────


def test_oscal_poam_is_schema_valid_with_open_accepted_closed_and_assigned_items(ledger, signer, seal, tmp_path):
    populate(ledger)
    self_approved_pr(ledger)
    issue(ledger, signer, seal, tmp_path)
    accept(ledger, control="BPC-PROV-01")
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    assign(ledger, iid(ledger, "BPC-CHG-01"))
    doc = issue(ledger, signer, seal, tmp_path)
    states = set(doc.manifest["checks"].values())
    assert states == {"open", "accepted", "closed"}
    oscal = json.loads(doc.files["oscal.json"].read_bytes())
    assert oscal_errors(oscal, "poam") == []
    plan = oscal["plan-of-action-and-milestones"]
    status = {r["props"][0]["value"]: r["status"] for r in plan["risks"]}
    assert status == {"open": "open", "accepted": "deviation-approved", "closed": "closed"}
    assert {i["uuid"] for i in plan["poam-items"]} == set(doc.manifest["checks"])
    obs = {o["uuid"] for o in plan["observations"]}
    for i in plan["poam-items"]:
        assert {r["observation-uuid"] for r in i.get("related-observations", [])} <= obs
    assert plan["system-id"]["id"] == P and plan["metadata"]["oscal-version"] == "1.2.3"
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok


def test_a_plan_with_nothing_to_do_is_still_valid_oscal(ledger):
    put(ledger, "scan", "ci_verified", name="semgrep")
    ledger.checkpoint()
    only_scan = parse_controls({"version": "t", "controls": [{
        "id": "C1", "title": "t", "owner": "o", "frequency": "f", "procedure": "p",
        "rule": {"kind": "evidence", "types": ["scan"], "assurance": ["ci_verified"], "freshness_days": 30},
        "mappings": [{"framework": "nist-ssdf-1.1", "requirement": "RV.1.2", "relationship": "subset-of"}]}]})
    m = model_of(ledger, controls=only_scan)
    assert m["open_items"] == [] and m["checks_summary"] == {}
    oscal = poam.render_oscal(m)
    assert oscal_errors(oscal, "poam") == []
    assert [p["value"] for p in oscal["plan-of-action-and-milestones"]["poam-items"][0]["props"]] == ["none"]
    md = poam.render_markdown(m)
    assert "No control is failing or stale at the evidence cut-off." in md
    assert "This is the first version, so no item can have closed." in md


def test_every_footnote_resolves_and_every_cited_hash_matches_the_ledger(ledger, signer, seal, tmp_path):
    populate(ledger)
    self_approved_pr(ledger)
    accept(ledger)
    issue(ledger, signer, seal, tmp_path)
    assign(ledger, iid(ledger, "BPC-CHG-01"))
    org_seq = put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="ai-use", version="1")
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))
    assert used and used == defined
    assert f"org-r{org_seq}" in used  # the AI use policy closed BPC-POL-02 from the organisation chain
    assert {"seq": org_seq, "hash": ledger.get(ORG_PROJECT, org_seq)["hash"], "project": ORG_PROJECT} \
        in doc.manifest["evidence"]
    for e in doc.manifest["evidence"]:
        assert ledger.get(e.get("project", P), e["seq"])["hash"] == e["hash"]
        assert ledger.is_held(e.get("project", P), e["seq"])


def test_issued_files_manifest_and_record(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    assert set(doc.files) == {"md", "oscal.json", "pdf", "manifest"}
    assert doc.record["attrs"]["stem"] == "poam" and doc.record["attrs"]["doc_type"] == "poam"
    assert doc.record["attrs"]["subject"] == {"scope": "project"}
    assert doc.manifest["checks"] == model_of(ledger)["checks_summary"]
    assert doc.manifest["controls_version"] == default_controls().version
    assert doc.manifest["oscal_version"] == "1.2.3" and "nist-ssdf-1.1" in doc.manifest["catalogs"]
    assert doc.files["md"].read_text().startswith("# Plan of action and milestones: Payments API")


def test_the_subject_must_be_the_whole_project(ledger):
    populate(ledger)
    ledger.checkpoint()
    cp = CheckpointRef.latest(ledger, P)
    with pytest.raises(DocumentError, match="whole project"):
        poam.build_model(ledger, project=P, subject={"scope": "repo"}, checkpoint=cp, org_checkpoint=None,
                         org_name="Acme", version=1, supersedes=None)
