"""Framework conformance reports: roll-up, honesty about coverage, citations, formats, immutability."""

import json
import re
import uuid

import pytest

from bpc.controls.engine import ORG_PROJECT, default_controls, parse_controls
from bpc.controls.frameworks import FRAMEWORKS, catalog, requirements
from bpc.core.signing import Keyring, dsse_verify
from bpc.docs import conformance
from bpc.docs.base import CheckpointRef, DocumentError
from bpc.docs.issue import MANIFEST_TYPE, issue_conformance
from bpc.docs.pdf import validate_seal
from bpc.server.github import GitHubSync

from ..fake_github import API, FakeGitHub
from ..oscal_schema import errors as oscal_errors
from .test_provenance import P, REPO, agent, ci, make_pr, seal  # noqa: F401 - seal is a fixture

SSDF = "nist-ssdf-1.1"


def put(ledger, rtype, assurance, project=P, **attrs):
    kind = {"declared": "agent", "ci_verified": "ci", "human_mfa": "human"}.get(assurance, "system")
    return ledger.append(project, type=rtype, actor="someone@acme.test", actor_kind=kind, assurance=assurance,
                         idempotency_key=uuid.uuid4().hex, attrs=attrs).record["seq"]


def populate(ledger):
    gh = FakeGitHub()
    gh.add(REPO, make_pr())
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    agent(ledger, "agent_session", branch="feat/rl", model="claude-opus-5-5")
    ci(ledger)
    put(ledger, "scan", "ci_verified", name="semgrep", status="passed")
    put(ledger, "scan", "declared", name="agent says it scanned")  # never counts for a ci_verified control
    return put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="secure-development",
               version="3")


def issue(ledger, signer, seal, tmp_path, framework=SSDF, **kw):
    return issue_conformance(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                             framework=framework, org_name="Acme Ltd", project_name="Payments API", **kw)


def rows(doc_or_model):
    model = doc_or_model
    return {r["id"]: r for g in model["groups"] for r in g["requirements"]}


def model_of(ledger, framework=SSDF, version=1):
    cp = CheckpointRef.latest(ledger, P)
    return conformance.build_model(ledger, project=P, subject={"framework": framework}, checkpoint=cp,
                                   org_checkpoint=CheckpointRef.latest_or_none(ledger, ORG_PROJECT),
                                   org_name="Acme Ltd", version=version, supersedes=None)


def test_ssdf_requirements_roll_up_from_the_controls(ledger):
    populate(ledger)
    ledger.checkpoint()
    m = model_of(ledger)
    r = rows(m)
    assert r["PW.7.2"]["status"] == "met"  # independent approval + CI-verified scan
    assert r["PO.1.1"]["status"] == "met"  # org-wide policy approval
    assert r["PS.3.2"]["status"] == "gap"  # no CI-verified SBOM
    assert r["PO.2.2"]["status"] == "gap"  # no training evidence
    assert r["PO.3.1"]["status"] == "not_covered" and r["PO.3.1"]["controls"] == []
    assert len(r) == m["total"] == 42  # every SSDF v1.1 task appears
    assert dict(m["summary"])["not_covered"] == len(m["not_covered"])
    assert sum(n for _, n in m["summary"]) == m["total"]
    assert m["checks_summary"]["PW.7.2"] == "met" and m["checks_summary"]["PO.3.1"] == "not_covered"


def test_task_text_is_the_nist_wording(ledger):
    populate(ledger)
    ledger.checkpoint()
    text = rows(model_of(ledger))["PO.1.1"]["text"]
    assert text.startswith("Identify and document all security requirements for the organization")


def test_uncovered_requirements_are_never_reported_as_met(ledger):
    populate(ledger)
    ledger.checkpoint()
    for fw in FRAMEWORKS:
        for r in rows(model_of(ledger, fw)).values():
            nothing = "no_evidence" if FRAMEWORKS[fw].law else "not_covered"
            assert (r["status"] == nothing) == (r["controls"] == []), (fw, r["id"])


def test_org_records_are_cited_in_their_own_chain_and_held(ledger, signer, seal, tmp_path):
    org_seq = populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    assert {"seq": org_seq, "hash": ledger.get(ORG_PROJECT, org_seq)["hash"], "project": ORG_PROJECT} \
        in doc.manifest["evidence"]
    assert doc.manifest["org_checkpoint"]["size"] >= org_seq
    assert ledger.is_held(ORG_PROJECT, org_seq)
    for e in doc.manifest["evidence"]:
        assert ledger.is_held(e.get("project", P), e["seq"])
    md = doc.files["md"].read_text()
    assert f"[^org-r{org_seq}]: Ledger record `bpc.org/{org_seq}`" in md


def test_every_footnote_resolves_and_every_cited_hash_matches_the_ledger(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))
    assert used and used <= defined
    for e in doc.manifest["evidence"]:
        assert ledger.get(e.get("project", P), e["seq"])["hash"] == e["hash"]


def test_declared_claims_do_not_satisfy_ci_verified_controls(ledger):
    gh = FakeGitHub()
    gh.add(REPO, make_pr())
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    put(ledger, "scan", "declared", name="agent says it scanned")
    put(ledger, "sbom", "declared", name="agent says it built an SBOM")
    ledger.checkpoint()
    r = rows(model_of(ledger))
    assert r["RV.1.2"]["status"] == "gap" and r["PS.3.2"]["status"] == "gap"


def test_formats_validate_and_the_pdf_is_sealed(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    oscal = json.loads(doc.files["oscal.json"].read_bytes())
    assert oscal_errors(oscal, "assessment-results") == []
    sel = oscal["assessment-results"]["results"][0]["reviewed-controls"]["control-selections"][0]
    assert {"control-id": "PO.3.1"} in sel["exclude-controls"]
    assert {"control-id": "PW.7.2"} in sel["include-controls"]
    findings = {f["target"]["target-id"]: f for f in oscal["assessment-results"]["results"][0]["findings"]}
    assert "PO.3.1" not in findings  # not assessed, so no finding claims anything about it
    assert findings["PW.7.2"]["target"]["status"]["state"] == "satisfied"
    assert findings["PS.3.2"]["target"]["status"]["state"] == "not-satisfied"
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok


@pytest.mark.parametrize("framework", sorted(FRAMEWORKS))
def test_every_framework_produces_a_valid_report(ledger, framework):
    populate(ledger)
    ledger.checkpoint()
    m = model_of(ledger, framework)
    assert oscal_errors(conformance.render_oscal(m), "assessment-results") == []
    assert conformance.render_markdown(m).startswith(f"# {FRAMEWORKS[framework].title}")
    assert m["total"] == len(m["checks_summary"]) > 0


def test_manifest_is_signed_and_binds_outputs_catalog_and_controls(ledger, signer, seal, tmp_path):
    import hashlib

    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    ring = Keyring()
    ring.add_anchor(signer.public_key, not_before="2000-01-01T00:00:00.000000Z")
    ptype, payload = dsse_verify(doc.envelope, ring, at=doc.record["received_ts"])
    manifest = json.loads(payload)
    assert ptype == MANIFEST_TYPE
    assert manifest == doc.manifest
    for name, path in doc.files.items():
        if name != "manifest":
            assert manifest["outputs"][name] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert manifest["catalogs"] == {SSDF: FRAMEWORKS[SSDF].sha256}
    assert manifest["controls_version"] == default_controls().version
    assert doc.record["attrs"]["stem"] == f"{SSDF}-conformance"


def test_markdown_and_oscal_regenerate_byte_for_byte_despite_later_records(ledger, signer, seal, tmp_path):
    populate(ledger)
    ledger.checkpoint()
    first = model_of(ledger)
    # Records after the checkpoint, in both chains, must not change a regenerated report.
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="vulnerability-disclosure", version="1")
    again = model_of(ledger)
    assert conformance.render_markdown(first) == conformance.render_markdown(again)
    assert conformance.render_oscal(first) == conformance.render_oscal(again)


def test_reissue_supersedes_and_reflects_new_evidence(ledger, signer, seal, tmp_path):
    populate(ledger)
    v1 = issue(ledger, signer, seal, tmp_path)
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    v2 = issue(ledger, signer, seal, tmp_path)
    assert (v1.version, v2.version) == (1, 2) and v1.doc_id != v2.doc_id
    assert v2.manifest["supersedes"] == v1.record["attrs"]["manifest_sha256"]
    assert v1.manifest["checks"]["PS.3.2"] == "gap" and v2.manifest["checks"]["PS.3.2"] == "met"


def test_unknown_or_unmapped_frameworks_are_refused(ledger, signer, seal, tmp_path):
    populate(ledger)
    with pytest.raises(DocumentError, match="unknown framework"):
        issue(ledger, signer, seal, tmp_path, framework="iso-9001")
    only_ssdf = parse_controls({"version": "t", "controls": [{
        "id": "C1", "title": "t", "owner": "o", "frequency": "f", "procedure": "p",
        "rule": {"kind": "evidence", "types": ["scan"], "assurance": ["ci_verified"], "freshness_days": 30},
        "mappings": [{"framework": SSDF, "requirement": "RV.1.2", "relationship": "subset-of"}]}]})
    with pytest.raises(DocumentError, match="no control"):
        issue(ledger, signer, seal, tmp_path, framework="iso-42001-2023", controls=only_ssdf)
    doc = issue(ledger, signer, seal, tmp_path, controls=only_ssdf)
    assert doc.manifest["checks"]["RV.1.2"] == "met" and doc.manifest["controls_version"] == "t"


def test_framework_notes_are_shown(ledger):
    populate(ledger)
    ledger.checkpoint()
    md = conformance.render_markdown(model_of(ledger, "iso-27001-2022-a8"))
    assert "not a Statement of Applicability" in md
    md = conformance.render_markdown(model_of(ledger, "nist-sp-800-218a"))
    assert "apply only if the team trains or fine-tunes models" in md


def test_the_eu_ai_act_report_uses_the_amended_text_and_its_dates(ledger):
    """Regulation (EU) 2026/1744 replaced Article 4 and moved the high-risk requirements to later dates."""
    populate(ledger)
    ledger.checkpoint()
    md = conformance.render_markdown(model_of(ledger, "eu-ai-act-2024"))
    version = catalog("eu-ai-act-2024")["metadata"]["version"]
    assert "2026/1744" in version and version in md
    for said in ("Articles 4 and 5 since 2 February 2025", "4 in its present wording since 27 July 2026",
                 "(ba) and (bb), with paragraphs 1a and 1b, since 2 December 2026",
                 "Articles 53 and 55 since 2 August 2025",
                 "Articles 9 to 20 and 26 from 2 December 2027 for high-risk systems under Article 6(2) and Annex III",
                 "from 2 August 2028 for those under Article 6(1) and Annex I.",
                 "Article 27 from 2 December 2027; it covers only systems under Article 6(2)",
                 "Article 50 since 2 August 2026, high-risk or not",
                 "Articles 43, 47, 49, 72 and 73 since 2 August 2026",
                 "exceptions that this report does not work out: Article 111 for systems and models",
                 "Article 2(2), under which none of the 24 articles in this report applies to high-risk systems under Article "
                 "6(1) related to products under Annex I, Section B",
                 "Article 2(13), under which delegated acts, due by 2 August 2027, may limit specific requirements or obligations "
                 "of Articles 9 to 15 and 17 to 25 for other systems under Article 6(1), where and as far as the product law "
                 "in Annex I, Section A gives at least equivalent protection and the overall level of protection is not "
                 "reduced",
                 "Article 5, which since 2 February 2025 prohibits the use of real-time remote biometric identification in "
                 "publicly accessible spaces for law enforcement, with narrow exceptions; among other conditions, an exception "
                 "already requires the assessment of Article 27 and the registration of Article 49 (in duly justified urgent "
                 "cases the registration, but not the assessment, may follow without undue delay)",
                 "but the rules that class a system as high-risk apply only from the two later dates",
                 "that were already on the market or in service"):
        assert said in md, said
    reqs = requirements("eu-ai-act-2024")
    for art, said in {"Art.4": "no set level per person is required", "Art.5": "for each one whether",
                      "Art.11": "or put into service", "Art.20": "or have reason to consider",
                      "Art.49": "critical infrastructure systems are registered at national level",
                      "Art.50": "machine-readable", "Art.53": "unless they have systemic risk",
                      "Art.72": "the nature of the AI technologies", "Art.73": "the AI Office"}.items():
        assert said in reqs[art].text, art
    text = requirements("eu-ai-act-2024")["Art.4"].text
    assert text in md and "support" in text and "sufficient" not in text
    # OSCAL: a changed document gets a new uuid; this is the one of the catalog up to v0.2.0
    assert catalog("eu-ai-act-2024")["uuid"] != "e18f1cd2-791d-56c1-b426-250d9aff892a"


def test_failing_changes_are_listed_under_their_control(ledger, signer, seal, tmp_path):
    from ..controls.test_engine import human_pr
    from ..fake_github import review

    populate(ledger)
    gh = FakeGitHub()
    gh.add(REPO, human_pr(21, [review(5, "carol", "APPROVED", "21" * 20)]))  # approved by its own author
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    put(ledger, "merge", "platform_verified", repo=REPO, pr=99, head_sha="9" * 40)  # no change record
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    assert f"  - {REPO} #21: independent-approval (merge record" in md
    assert f"  - {REPO} #99: change-record (merge record" in md and "no change records" in md
    assert doc.manifest["checks"]["PW.7.2"] == "gap"


def test_the_checkpoints_bound_the_evidence_in_both_chains(ledger):
    """A document pinned to checkpoints never uses a record past them, whatever its timestamp."""
    put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="secure-development", version="1")
    put(ledger, "scan", "ci_verified", name="semgrep")
    ledger.checkpoint()
    org_cp, cp = CheckpointRef.latest(ledger, ORG_PROJECT), CheckpointRef.latest(ledger, P)
    put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="vulnerability-disclosure", version="1")
    put(ledger, "sbom", "ci_verified", name="cyclonedx")
    ledger.checkpoint()
    late = CheckpointRef.latest(ledger, P).time  # a cut-off time after both later records
    pinned = conformance.build_model(ledger, project=P, subject={"framework": SSDF},
                                     checkpoint=CheckpointRef(cp.size, cp.root, late), org_checkpoint=org_cp,
                                     org_name="Acme", version=1, supersedes=None)
    r = rows(pinned)
    assert r["RV.1.3"]["status"] == "gap"  # the org policy after org checkpoint 1 is not used
    assert r["PS.3.2"]["status"] == "gap"  # the SBOM after project checkpoint cp is not used
    assert r["PO.1.1"]["status"] == "met" and r["RV.1.2"]["status"] == "met"


def test_only_met_requirements_are_satisfied_in_oscal(ledger):
    put(ledger, "risk_acceptance", "human_mfa", control="BPC-SBOM-01", decision="approved", requested_by="dev@acme",
        approved_by="ao@acme", expires="2999-01-01", reason="SBOM tooling arrives next quarter")
    put(ledger, "scan", "ci_verified", name="semgrep")
    ledger.checkpoint()
    m = model_of(ledger)
    r = rows(m)
    assert (r["PS.3.2"]["status"], r["PW.8.2"]["status"], r["RV.1.2"]["status"]) == \
        ("accepted", "no_activity", "met")
    findings = {f["target"]["target-id"]: f["target"]["status"]
                for f in conformance.render_oscal(m)["assessment-results"]["results"][0]["findings"]}
    assert findings["RV.1.2"] == {"state": "satisfied"}
    for req in ("PS.3.2", "PW.8.2"):
        assert findings[req]["state"] == "not-satisfied" and findings[req]["remarks"] == \
            conformance.STATUS_TEXT[r[req]["status"]]
