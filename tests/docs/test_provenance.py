"""The per-PR AI provenance record: content, formats, signatures, immutability."""

import hashlib
import json
import re
import uuid

import pytest

from bpc.core.bundle import export_bundle
from bpc.core.signing import Keyring, dsse_verify
from bpc.core.verify import verify_bundle
from bpc.docs import provenance
from bpc.docs.issue import MANIFEST_TYPE, Seal, issue_ai_provenance
from bpc.docs.pdf import validate_seal
from bpc.docs.seal import create_seal
from bpc.server.github import GitHubSync

from ..fake_github import API, FakeGitHub, FakePR, commit, review
from ..oscal_schema import errors as oscal_errors

REPO = "acme/api"
P = "api"
HEAD = "c2" * 20


def make_pr(title="Add rate limiter", reviews=None, merged=True):
    return FakePR(
        7, title, "alice", HEAD, head_ref="feat/rl",
        commits=[commit("c1" * 20, "feat\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"),
                 commit(HEAD, "tests", date="2026-10-24T09:10:00Z")],
        reviews=reviews if reviews is not None else [review(2, "bob", "APPROVED", HEAD)],
        merged_at="2026-10-24T10:00:00Z" if merged else None, merged_by="bob" if merged else None,
        merge_commit_sha="m1" * 20 if merged else None)


def agent(ledger, rtype, **attrs):
    return ledger.append(P, type=rtype, actor="alice@acme.test", actor_kind="agent", assurance="declared",
                         idempotency_key=uuid.uuid4().hex, attrs={"repo": REPO, **attrs})


def ci(ledger, sha=HEAD, status="passed"):
    return ledger.append(P, type="test_run", actor="github-actions", actor_kind="ci", assurance="ci_verified",
                         idempotency_key=uuid.uuid4().hex,
                         attrs={"name": "pytest", "status": status,
                                "ci": {"repository": REPO, "sha": sha, "workflow_ref": f"{REPO}/ci.yml@main"}})


@pytest.fixture
def seal(tmp_path):
    s = Seal(tmp_path / "keys" / "seal-key", tmp_path / "keys" / "seal.crt")
    create_seal(s.key_path, s.cert_path, org_name="Acme Ltd")
    return s


def populate(ledger, pr=None):
    gh = FakeGitHub()
    gh.add(REPO, pr or make_pr())
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    agent(ledger, "agent_session", branch="feat/rl", model="claude-opus-5-5")
    agent(ledger, "agent_action", branch="feat/rl", tool="Edit", model="claude-opus-5-5")
    agent(ledger, "agent_action", pr=7, tool="Bash")
    agent(ledger, "agent_action", branch="other-branch", tool="Edit")  # unrelated
    ci(ledger)
    ci(ledger, sha="f" * 40)  # unrelated commit


def issue(ledger, signer, seal, tmp_path):
    return issue_ai_provenance(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs",
                               project=P, repo=REPO, pr=7, org_name="Acme Ltd")


def test_model_content_and_checks(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    m = provenance.build_model(ledger, project=P, repo=REPO, pr=7,
                               checkpoint=provenance.CheckpointRef.latest(ledger, P), org_name="Acme Ltd")
    assert m["ai"]["declared_coauthors"] == ["Claude Opus 5.5 <noreply@anthropic.com>"]
    assert (m["ai"]["sessions"], m["ai"]["actions"]) == (1, 2)
    assert m["ai"]["tools"] == [("Bash", 1), ("Edit", 1)]
    assert m["ai"]["models"] == [("claude-opus-5-5", 2)]
    assert len(m["ci"]) == 1 and m["ci"][0]["sha"] == HEAD
    assert {c["id"]: c["state"] for c in m["checks"]} == {
        "independent-approval": "satisfied", "approval-covers-final-head": "satisfied",
        "ci-on-final-head": "satisfied", "approved-before-merge": "satisfied"}
    assert doc.manifest["checks"] == {c["id"]: c["state"] for c in m["checks"]}


def test_self_approval_stale_approval_and_no_ci_fail_the_checks(ledger, signer, seal, tmp_path):
    gh = FakeGitHub()
    gh.add(REPO, make_pr(reviews=[review(1, "alice", "APPROVED", HEAD), review(2, "bob", "APPROVED", "c1" * 20)]))
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    doc = issue(ledger, signer, seal, tmp_path)
    assert doc.manifest["checks"] == {
        "independent-approval": "satisfied",  # bob, but on an older commit
        "approval-covers-final-head": "not-satisfied", "ci-on-final-head": "not-satisfied",
        "approved-before-merge": "not-satisfied"}


def test_unmerged_pr(ledger, signer, seal, tmp_path):
    gh = FakeGitHub()
    gh.add(REPO, make_pr(merged=False))
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    doc = issue(ledger, signer, seal, tmp_path)
    assert doc.manifest["checks"]["approved-before-merge"] == "not-satisfied"
    assert "Not merged" in doc.files["md"].read_text()


def test_declared_agent_claims_cannot_satisfy_review_checks(ledger, signer, seal, tmp_path):
    gh = FakeGitHub()
    gh.add(REPO, make_pr(reviews=[]))
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    # An agent with an ingest token can only write declared records; even if it
    # wrote approval-shaped attrs, the check needs platform_verified approvals.
    agent(ledger, "agent_action", pr=7, reviewer="bob", state="APPROVED", commit_id=HEAD, independent=True)
    doc = issue(ledger, signer, seal, tmp_path)
    assert doc.manifest["checks"]["independent-approval"] == "not-satisfied"


def test_oscal_output_validates_against_the_nist_1_2_3_schema(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    oscal = json.loads(doc.files["oscal.json"].read_text())
    assert oscal_errors(oscal, "assessment-results") == []
    res = oscal["assessment-results"]["results"][0]
    assert len(res["findings"]) == 4 and len(res["observations"]) == len(doc.manifest["evidence"])
    assert oscal["assessment-results"]["metadata"]["oscal-version"] == "1.2.3"


def test_schema_validator_is_not_vacuous():
    bad = {"assessment-results": {"uuid": "not-a-uuid", "metadata": {}, "import-ap": {}, "results": []}}
    assert len(oscal_errors(bad, "assessment-results")) >= 3


def test_pdf_carries_a_valid_pades_seal(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    pdf = doc.files["pdf"].read_bytes()
    status = validate_seal(pdf, cert_path=seal.cert_path)
    assert status.ok, status
    assert doc.doc_id in status.reason and "Acme Ltd" in status.signer_subject


def test_manifest_is_signed_and_binds_every_output(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    ring = Keyring()
    ring.add_anchor(signer.public_key, not_before="2000-01-01T00:00:00.000000Z")
    ptype, body = dsse_verify(doc.envelope, ring, at=doc.record["received_ts"])
    assert ptype == MANIFEST_TYPE and json.loads(body) == doc.manifest
    for name in ("md", "oscal.json", "pdf"):
        assert hashlib.sha256(doc.files[name].read_bytes()).hexdigest() == doc.manifest["outputs"][name]
    assert doc.record["type"] == "document.issued" and doc.record["assurance"] == "system"
    assert doc.record["attrs"]["manifest_sha256"] == hashlib.sha256(body).hexdigest()


def test_outputs_are_write_once(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    for path in doc.files.values():
        assert path.stat().st_mode & 0o777 == 0o400  # read only, owner only


def test_cited_evidence_goes_under_legal_hold_and_survives_erasure(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    change_seq = next(r["seq"] for r in ledger.records(P) if r["type"] == "change")
    assert all(ledger.is_held(P, e["seq"]) for e in doc.manifest["evidence"])
    with pytest.raises(ValueError, match="legal hold"):
        ledger.erase(P, change_seq, reason="test", legal_basis="test")


def test_markdown_and_json_regenerate_byte_for_byte(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    cp = provenance.CheckpointRef(**doc.manifest["checkpoint"])
    agent(ledger, "agent_action", pr=7, tool="Late")  # arrives after issue: must not change a regeneration
    ledger.checkpoint()
    m = provenance.build_model(ledger, project=P, repo=REPO, pr=7, checkpoint=cp, org_name="Acme Ltd")
    assert provenance.render_markdown(m).encode() == doc.files["md"].read_bytes()
    assert provenance.oscal_bytes(provenance.render_oscal(m)) == doc.files["oscal.json"].read_bytes()


def test_reissue_is_a_new_version_that_supersedes(ledger, signer, seal, tmp_path):
    populate(ledger)
    v1 = issue(ledger, signer, seal, tmp_path)
    ci(ledger, status="passed-rerun")
    v2 = issue(ledger, signer, seal, tmp_path)
    assert (v1.version, v2.version) == (1, 2) and v1.doc_id != v2.doc_id
    assert v2.manifest["supersedes"] == v1.record["attrs"]["manifest_sha256"]
    assert v1.files["md"].exists()  # the old version is kept, never rewritten
    # Each version holds its own citations: releasing v1's holds leaves what v2 cites held.
    from bpc.docs.issue import document_holder

    h1, h2 = document_holder(v1.doc_id, 1), document_holder(v2.doc_id, 2)
    shared = {e["seq"] for e in v1.manifest["evidence"]} & {e["seq"] for e in v2.manifest["evidence"]}
    assert shared
    for h in ledger.holds(P, holder=h1):
        ledger.release_hold(P, h["seq"], holder=h1)
    assert all(ledger.is_held(P, s) for s in shared) and {h["holder"] for h in ledger.holds(P)} == {h2}


def test_every_citation_resolves_to_a_ledger_record(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path)
    for e in doc.manifest["evidence"]:
        assert ledger.get(P, e["seq"])["hash"] == e["hash"]
    md = doc.files["md"].read_text()
    used = set(re.findall(r"\[\^r(\d+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^r(\d+)\]:", md, re.M))
    assert used and used <= defined


@pytest.mark.parametrize("title", [
    '<img src="http://169.254.169.254/latest/meta-data/">',
    "[click](javascript:alert(1)) **bold** | pipe",
    '<style>@import url("http://evil.example/x.css");</style>',
])
def test_hostile_pr_titles_are_inert_in_every_format(ledger, signer, seal, tmp_path, title):
    populate(ledger, make_pr(title=title))
    doc = issue(ledger, signer, seal, tmp_path)  # would raise PdfError if the renderer fetched anything
    md = doc.files["md"].read_text()
    # Escaped (\<img) renders as literal text; an unescaped tag or link target would be live.
    assert not re.search(r"(?<!\\)<(img|style)", md) and not re.search(r"(?<!\\)\]\(javascript", md)
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok


def test_ledger_with_issued_documents_still_verifies(ledger, signer, seal, tmp_path):
    populate(ledger)
    issue(ledger, signer, seal, tmp_path)
    report = verify_bundle(export_bundle(ledger, tmp_path / "b.tar"), anchor_public_key=signer.public_key)
    assert report.ok, report.errors


def test_unknown_pr_is_refused(ledger, signer, seal, tmp_path):
    populate(ledger)
    with pytest.raises(provenance.ProvenanceError, match="no change records"):
        issue_ai_provenance(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs",
                            project=P, repo=REPO, pr=99, org_name="Acme Ltd")


def test_renderer_is_available_here_and_macos_env_helper(tmp_path):
    from bpc.docs.pdf import macos_library_env, renderer_problem

    assert renderer_problem() is None
    (tmp_path / "libpango-1.0.dylib").write_bytes(b"")
    env = macos_library_env({}, platform="darwin", lib_dirs=(str(tmp_path), "/nonexistent"))
    assert env == {"DYLD_FALLBACK_LIBRARY_PATH": str(tmp_path)}
    assert macos_library_env({"DYLD_FALLBACK_LIBRARY_PATH": "/x"}, platform="darwin", lib_dirs=(str(tmp_path),)) is None
    assert macos_library_env({}, platform="linux", lib_dirs=(str(tmp_path),)) is None
    assert macos_library_env({}, platform="darwin", lib_dirs=("/nonexistent",)) is None


@pytest.mark.parametrize("html", [
    '<img src="http://169.254.169.254/latest/meta-data/">',
    '<link rel="stylesheet" href="https://evil.example/x.css">',
    '<style>@import url("file:///etc/passwd");</style><p>x</p>',
])
def test_renderer_refuses_every_external_fetch(html):
    from bpc.docs.pdf import PdfError, render_pdf

    with pytest.raises(PdfError, match="external resource"):
        render_pdf(html)


def test_ci_check_ignores_ci_shaped_records_without_ci_verified_assurance(ledger, signer, seal, tmp_path):
    gh = FakeGitHub()
    gh.add(REPO, make_pr())
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)
    # Second line of defence: even if a test_run arrived without a GitHub OIDC token
    # (a future trust-matrix change, an import), it must not satisfy the CI check.
    ledger.append(P, type="test_run", actor="dev", actor_kind="agent", assurance="declared",
                  idempotency_key=uuid.uuid4().hex,
                  attrs={"name": "pytest", "status": "passed", "ci": {"repository": REPO, "sha": HEAD}})
    doc = issue(ledger, signer, seal, tmp_path)
    assert doc.manifest["checks"]["ci-on-final-head"] == "not-satisfied"
