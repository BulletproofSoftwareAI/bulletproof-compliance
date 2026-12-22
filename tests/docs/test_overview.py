"""The per-project compliance overview: posture, controls, AI activity, gates, documents, citations."""

import re
from collections import Counter

import pytest

from bpc.controls.engine import ORG_PROJECT, default_controls, evaluate, requirement_status
from bpc.controls.frameworks import FRAMEWORKS
from bpc.docs import overview, poam
from bpc.docs.base import CheckpointRef, DocumentError
from bpc.docs.issue import issue_conformance
from bpc.docs.pdf import validate_seal
from bpc.server.github import GitHubSync

from ..fake_github import API, FakeGitHub, FakePR, commit, review
from .test_conformance import populate, put
from .test_poam import accept, self_approved_pr
from .test_provenance import P, REPO, seal  # noqa: F401 - seal is a fixture

SSDF = "nist-ssdf-1.1"


def model_of(ledger, version=1, checkpoint=None, org_checkpoint=None, controls=None):
    return overview.build_model(ledger, project=P, subject={"scope": "project"},
                                checkpoint=checkpoint or CheckpointRef.latest(ledger, P),
                                org_checkpoint=org_checkpoint or CheckpointRef.latest_or_none(ledger, ORG_PROJECT),
                                org_name="Acme Ltd", version=version, supersedes=None, controls=controls,
                                project_name="Payments API")


def issue(ledger, signer, seal, tmp_path, **kw):
    return overview.issue_overview(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                                   org_name="Acme Ltd", project_name="Payments API", **kw)


def ai_pr_self_approved(ledger, number=22):
    sha = f"{number:02d}" * 20
    gh = FakeGitHub()
    gh.add(REPO, FakePR(number, "Agent refactor", "alice", sha, head_ref=f"agent-{number}",
                        commits=[commit(sha, "refactor\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>")],
                        reviews=[review(40 + number, "alice", "APPROVED", sha)],
                        merged_at="2026-10-24T12:00:00Z", merged_by="alice", merge_commit_sha="9" * 40))
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)


def gate(ledger, title="Deploy payments v2"):
    return put(ledger, "gate_request", "declared", title=title, repo=REPO, pr=7)


def decide(ledger, request_seq, decision="approved", assurance="human_mfa"):
    return put(ledger, "gate_decision", assurance, gate_id=f"g{request_seq}", request_seq=request_seq,
               decision=decision, title="t")


def test_posture_counts_equal_requirement_status_for_every_framework(ledger):
    populate(ledger)
    accept(ledger)
    self_approved_pr(ledger)
    ledger.checkpoint()
    m = model_of(ledger)
    cp, org_cp = CheckpointRef.latest(ledger, P), CheckpointRef.latest(ledger, ORG_PROJECT)
    results = evaluate(ledger, P, as_of=cp.time, upto_seq=cp.size, org_upto_seq=org_cp.size)
    posture = {p["id"]: p for p in m["posture"]}
    laws = {p["id"] for p in m["laws"]}
    assert laws == {f.id for f in FRAMEWORKS.values() if f.law} and set(posture) == set(FRAMEWORKS) - laws
    for fw in posture:
        reqs = requirement_status(results, default_controls(), fw)
        counts = Counter(r["status"] for r in reqs)
        assert dict(posture[fw]["counts"]) == {s: counts.get(s, 0) for s in
                                               ("met", "accepted", "attention", "gap", "no_activity", "not_covered")}
        assert posture[fw]["total"] == len(reqs) and posture[fw]["met"] == counts["met"]
        assert m["checks_summary"][fw] == f"{counts['met']}/{len(reqs)}"
    ssdf = dict(posture[SSDF]["counts"])
    assert ssdf["gap"] > 0 and ssdf["accepted"] > 0 and ssdf["met"] > 0 and ssdf["not_covered"] > 0
    md = overview.render_markdown(m)
    row = f"| {FRAMEWORKS[SSDF].title} (`{SSDF}`) | " + " | ".join(str(n) for _, n in posture[SSDF]["counts"]) + \
        f" | {posture[SSDF]['total']} | none issued |"
    assert row in md


def test_controls_weaknesses_and_accepted_risks(ledger):
    populate(ledger)
    acc = accept(ledger)
    self_approved_pr(ledger)
    ledger.checkpoint()
    m = model_of(ledger)
    merge21 = next(r["seq"] for r in ledger.records(P) if r["type"] == "merge" and r["attrs"]["pr"] == 21)
    chg = next(i for i in m["open_items"] if i["id"] == "BPC-CHG-01")
    assert f"r{merge21}" in chg["refs"]  # the failing change itself is cited, not only the passing ones
    status = {c["id"]: c["status"] for c in m["controls"]}
    assert len(status) == len(default_controls().controls)
    assert status["BPC-SCAN-01"] == "satisfied" and status["BPC-SBOM-01"] == "risk_accepted"
    assert status["BPC-CHG-01"] == "failing"
    assert {i["id"] for i in m["open_items"]} == {c for c, s in status.items() if s in ("failing", "stale")}
    assert all(i["item_id"] == poam.item_id(ledger.origin, P, i["id"]) for i in m["open_items"])
    assert [(a["id"], a["acceptance"]["ref"]) for a in m["accepted"]] == [("BPC-SBOM-01", f"r{acc}")]
    seen = Counter(status.values())
    assert dict(m["status_counts"]) == {s: seen.get(s, 0)
                                        for s in ("satisfied", "failing", "stale", "risk_accepted", "no_population")}
    assert "engineering lead (BPC-CHG-01, BPC-CHG-02, BPC-CI-01" in overview.render_markdown(m)


def test_lists_issued_documents_and_open_gates(ledger, signer, seal, tmp_path):
    populate(ledger)
    open_seq = gate(ledger, "Deploy payments v2")
    decided_seq = gate(ledger, "Deploy payments v1")
    forged_seq = gate(ledger, "Deploy payments v3")
    decision = decide(ledger, decided_seq)
    decide(ledger, forged_seq, assurance="declared")  # an agent claiming a decision does not close a gate
    ssdf_doc = issue_conformance(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                                 framework=SSDF, org_name="Acme Ltd")
    plan = poam.issue_poam(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                           org_name="Acme Ltd")
    first = issue(ledger, signer, seal, tmp_path)
    second = issue(ledger, signer, seal, tmp_path)
    md = second.files["md"].read_text()
    ledger.checkpoint()
    m = model_of(ledger, version=3)
    assert [(d["type"], d["version"], d["ref"]) for d in m["documents"]] == [
        (f"conformance-{SSDF}", 1, f"r{ssdf_doc.record['seq']}"), ("poam", 1, f"r{plan.record['seq']}"),
        ("compliance-overview", 1, f"r{first.record['seq']}"), ("compliance-overview", 2, f"r{second.record['seq']}")]
    assert m["documents"][0]["title"] == ssdf_doc.record["attrs"]["title"]
    assert m["documents"][1]["date"] == plan.record["received_ts"]
    assert [(g["title"], g["ref"]) for g in m["gates"]["open"]] == [("Deploy payments v2", f"r{open_seq}"),
                                                                     ("Deploy payments v3", f"r{forged_seq}")]
    assert m["gates"]["decided"] == [("approved", 1)] and m["gates"]["decided_refs"] == [f"r{decision}"]
    posture = {p["id"]: p for p in m["posture"]}
    assert posture[SSDF]["report"] == {"version": 1, "date": ssdf_doc.record["received_ts"],
                                       "ref": f"r{ssdf_doc.record['seq']}"}
    assert posture["slsa-1.2"]["report"] is None
    assert m["poam"]["ref"] == f"r{plan.record['seq']}"
    assert f"| {ssdf_doc.record['attrs']['title']} | `conformance-{SSDF}` | 1 | {ssdf_doc.record['received_ts']}" \
           f"[^r{ssdf_doc.record['seq']}] |" in md
    assert f"- **Open:** Deploy payments v2 ({REPO} #7), requested " in md
    assert "Deploy payments v1 (" not in md and f"- **Open:** Deploy payments v3 ({REPO} #7)" in md
    assert f"The latest POA&M is version 1, issued {plan.record['received_ts']}[^r{plan.record['seq']}]" in md


def test_posture_names_the_newest_conformance_report(ledger, signer, seal, tmp_path):
    populate(ledger)
    for _ in range(2):
        last = issue_conformance(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                                 framework=SSDF, org_name="Acme Ltd")
    ledger.checkpoint()
    report = {p["id"]: p for p in model_of(ledger)["posture"]}[SSDF]["report"]
    assert report == {"version": 2, "date": last.record["received_ts"], "ref": f"r{last.record['seq']}"}


def test_ai_activity_counts_ai_assisted_changes_and_independent_approval(ledger):
    populate(ledger)  # PR 7: AI-assisted (Co-Authored-By trailer), approved by bob
    self_approved_pr(ledger)  # PR 21: a person's change, self-approved
    ai_pr_self_approved(ledger)  # PR 22: AI-assisted, approved only by its author
    put(ledger, "model_use", "declared", model="claude-opus-5-5", repo=REPO)
    ledger.checkpoint()
    m = model_of(ledger)
    ai = m["ai"]
    assert (ai["merged"], ai["ai_merged"], ai["independent"]) == (3, 2, 1)
    assert (ai["sessions"], ai["model_use"]) == (1, 1)
    assert ai["models"] == [("claude-opus-5-5", 2)]
    assert [(c["key"], c["independent"]) for c in ai["changes"]] == [(f"{REPO}#7", True), (f"{REPO}#22", False)]
    session = max(r["seq"] for r in ledger.records(P) if r["type"] == "agent_session")
    assert ai["last_session"]["ref"] == f"r{session}"
    md = overview.render_markdown(m)
    assert "| AI-assisted merged changes | 2 |\n| ... with an independent approval | 1 |\n| ... without one | 1 |" in md
    assert f"- {REPO}#22[^r" in md and "**no independent approval**" in md


def test_evidence_counts_by_assurance_level(ledger):
    populate(ledger)
    ledger.checkpoint()
    m = model_of(ledger)
    project = Counter(r["assurance"] for r in ledger.records(P))
    org = Counter(r["assurance"] for r in ledger.records(ORG_PROJECT))
    assert dict(m["assurance"]["project"]) == {a: project.get(a, 0) for a in overview.ASSURANCE_ORDER}
    assert dict(m["assurance"]["org"]) == {a: org.get(a, 0) for a in overview.ASSURANCE_ORDER}
    assert m["scope"]["records"] == ledger.size(P) and m["scope"]["repos"] == [REPO]
    assert "| platform_verified | " + str(project["platform_verified"]) + " | 0 |" in overview.render_markdown(m)


def test_every_footnote_resolves_and_every_cited_hash_matches_the_ledger(ledger, signer, seal, tmp_path):
    populate(ledger)
    accept(ledger)
    gate(ledger)
    poam.issue_poam(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P, org_name="Acme Ltd")
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))
    assert used and used == defined
    assert any(u.startswith("org-r") for u in used)
    for e in doc.manifest["evidence"]:
        assert ledger.get(e.get("project", P), e["seq"])["hash"] == e["hash"]
        assert ledger.is_held(e.get("project", P), e["seq"])


def test_markdown_regenerates_byte_for_byte_at_pinned_checkpoints(ledger, signer, seal, tmp_path):
    populate(ledger)
    gate(ledger)
    ledger.checkpoint()
    cp, org_cp = CheckpointRef.latest(ledger, P), CheckpointRef.latest(ledger, ORG_PROJECT)
    first = overview.render_markdown(model_of(ledger, checkpoint=cp, org_checkpoint=org_cp))
    gate(ledger, "later gate")
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="ai-use", version="1")
    issue(ledger, signer, seal, tmp_path)
    again = overview.render_markdown(model_of(ledger, checkpoint=cp, org_checkpoint=org_cp))
    assert first == again


def test_issued_overview_is_sealed_and_names_what_it_does_not_cover(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    assert set(doc.files) == {"md", "pdf", "manifest"} and "oscal_version" not in doc.manifest
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok
    assert doc.record["attrs"]["stem"] == "compliance-overview"
    assert doc.manifest["checks"] == model_of(ledger)["checks_summary"]
    assert set(doc.manifest["catalogs"]) == set(FRAMEWORKS)
    md = doc.files["md"].read_text()
    assert md.startswith("# Compliance overview: Payments API")
    assert "## 11. Not covered by this overview" in md and "| Approvals and signatures (25) |" in md
    assert "seeded from `bulletproof-conductor-dev/templates/COMPLIANCE-OVERVIEW.md`" in md
    html = overview.render_html(model_of(ledger))
    assert "Not covered by this overview" in html and "Framework posture" in html


def test_the_subject_must_be_the_whole_project(ledger):
    populate(ledger)
    ledger.checkpoint()
    with pytest.raises(DocumentError, match="whole project"):
        overview.build_model(ledger, project=P, subject={"framework": SSDF},
                             checkpoint=CheckpointRef.latest(ledger, P), org_checkpoint=None, org_name="Acme",
                             version=1, supersedes=None)
