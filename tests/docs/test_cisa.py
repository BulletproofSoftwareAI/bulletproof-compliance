"""The CISA attestation: an unticked draft, and a signed version only an authorised official or an admin,
other than the preparer, can cause."""

import re
import uuid

import pytest

from bpc.controls.frameworks import requirements
from bpc.docs import cisa
from bpc.docs.base import DocumentError
from bpc.docs.issue import issue_cisa_attestation
from bpc.docs.pdf import validate_seal

from .test_conformance import populate
from .test_provenance import P, seal  # noqa: F401 - seal is a fixture

PRODUCER = {"company": "Acme Ltd", "address": "1 Main St, Springfield", "website": "https://acme.test",
            "contact_name": "Pat Lee", "contact_title": "Head of Security", "contact_email": "security@acme.test"}


def issue(ledger, signer, seal, tmp_path, producer=None, by="co@acme.test", software="Payments API", version="2.4"):
    return issue_cisa_attestation(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                                  software=software, version=version, org_name="Acme Ltd", producer=producer,
                                  project_name="Payments API", issued_by=by)


def sign(ledger, draft, *, actor="ceo@acme.test", assurance="human_mfa", **override):
    attrs = {"subject": cisa.SIGNOFF_SUBJECT, "decision": "signed", "doc_id": draft.doc_id,
             "draft_manifest_sha256": draft.record["attrs"]["manifest_sha256"], "affirmed": ["1", "2", "3", "4"],
             "signer_name": "Jordan Smith", "signer_title": "Chief Executive Officer",
             "designation": cisa.DESIGNATION, "mfa_step": 63_333_333, **override}
    kind = "human" if assurance == "human_mfa" else "agent"
    return ledger.append(P, type="attestation_signoff", actor=actor, actor_kind=kind, assurance=assurance,
                         idempotency_key=uuid.uuid4().hex, attrs=attrs).record


def test_the_draft_quotes_section_iii_and_ticks_nothing(ledger, signer, seal, tmp_path):
    populate(ledger)
    draft = issue(ledger, signer, seal, tmp_path, PRODUCER)
    md = draft.files["md"].read_text()
    assert draft.record["attrs"]["state"] == "draft" and draft.manifest["checks"]["state"] == "draft"
    assert md.count("- [ ] **") == 4 and "[x]" not in md
    assert "**Not signed.**" in md and "DRAFT for signature" in md and "OMB M-26-05" in md
    assert ("The software producer maintains provenance for internal code and third-party components incorporated "
            "into the software to the greatest extent feasible;") in md
    assert "Acme Ltd presently makes consistent use of the following practices" in md
    assert draft.record["attrs"]["producer"] == PRODUCER


def test_the_unsigned_text_names_who_the_portal_lets_sign(ledger, signer, seal, tmp_path, monkeypatch):
    """Matches bpc.server.portal_cisa.sign: SIGN_ROLES or admin (User.has), not the preparer, designation, TOTP."""
    populate(ledger)
    rendered = {}
    original = cisa.render_html

    def capture(model):
        rendered["html"] = original(model)
        return rendered["html"]

    monkeypatch.setattr(cisa, "render_html", capture)
    draft = issue(ledger, signer, seal, tmp_path, PRODUCER)
    md = " ".join(draft.files["md"].read_text().split())
    html = " ".join(rendered["html"].split())
    for text in (md, html):
        assert "an authorised official (or an admin) who did not prepare this draft" in text, text[-2000:]
        assert "confirms they are the CEO or a designee with authority to bind the company" in text
        assert "fresh authenticator code" in text
    assert "Only the CEO or a designee, other than the preparer" not in html


def test_every_task_the_form_maps_exists_in_the_ssdf_catalog():
    ssdf = requirements("nist-ssdf-1.1")
    for item in cisa.SECTION_III:
        assert cisa.item_tasks(item) and set(cisa.item_tasks(item)) <= set(ssdf), item["id"]
    assert cisa.item_tasks(cisa.SECTION_III[0]) == ("PO.5.1", "PO.5.2", "PO.3.2", "PO.3.3")


def test_the_annex_shows_each_items_ssdf_evidence_and_gaps(ledger, signer, seal, tmp_path):
    populate(ledger)
    draft = issue(ledger, signer, seal, tmp_path, PRODUCER)
    md = draft.files["md"].read_text()
    item3 = md.split("### Item 3")[1].split("### Item 4")[0]
    assert "| PS.3.2 | **gap** | BPC-SBOM-01 (failing) |" in item3  # no CI-verified SBOM
    assert "Gaps to resolve before signing:" in item3 and "PS.3.2" in item3
    assert re.search(r"\| RV\.1\.2 \| \*\*met\*\* \| BPC-SCAN-01 \(satisfied\)\[\^r\d+\]", item3)
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    assert used <= set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))


def test_a_valid_signature_produces_the_signed_version(ledger, signer, seal, tmp_path):
    populate(ledger)
    draft = issue(ledger, signer, seal, tmp_path, PRODUCER)
    so = sign(ledger, draft)
    signed = issue(ledger, signer, seal, tmp_path)  # producer details carry over from the draft
    assert signed.version == 2 and signed.manifest["supersedes"] == draft.record["attrs"]["manifest_sha256"]
    assert signed.record["attrs"]["state"] == "signed"
    assert signed.record["attrs"]["signer"] == {"name": "Jordan Smith", "title": "Chief Executive Officer",
                                                "date": so["received_ts"][:10]}
    md = signed.files["md"].read_text()
    assert md.count("- [x] **") == 4 and "- [ ]" not in md
    assert f"**Signed** by Jordan Smith, Chief Executive Officer" in md and "Prepared by co@acme.test" in md
    assert {"seq": so["seq"], "hash": so["hash"]} in signed.manifest["evidence"]
    assert ledger.is_held(P, so["seq"])
    status = validate_seal(signed.files["pdf"].read_bytes(), cert_path=seal.cert_path)
    assert status.ok and "signed by Jordan Smith" in status.reason
    assert "Draft for signature" in validate_seal(draft.files["pdf"].read_bytes(), cert_path=seal.cert_path).reason


@pytest.mark.parametrize("bad", [
    {"actor": "co@acme.test"},  # the preparer cannot sign their own draft
    {"actor": "CO@acme.test "},
    {"assurance": "declared"},  # an agent's claim is not a signature
    {"affirmed": ["1", "2", "4"]},  # every item must be ticked by the signer
    {"affirmed": ["1", "2", "3", "4", "5"]},
    {"designation": "manager"},
    {"signer_name": " "},
    {"signer_title": None},
    {"decision": "declined"},
    {"subject": "access-review"},
    {"draft_manifest_sha256": "0" * 64},
    {"doc_id": "someone-else"},
])
def test_invalid_signatures_leave_it_a_draft(ledger, signer, seal, tmp_path, bad):
    populate(ledger)
    draft = issue(ledger, signer, seal, tmp_path, PRODUCER)
    kw = {k: bad.pop(k) for k in ("actor", "assurance") if k in bad}
    sign(ledger, draft, **kw, **bad)
    again = issue(ledger, signer, seal, tmp_path)
    assert again.record["attrs"]["state"] == "draft" and "signer" not in again.record["attrs"]


def test_a_signature_counts_only_for_the_draft_it_names(ledger, signer, seal, tmp_path):
    populate(ledger)
    v1 = issue(ledger, signer, seal, tmp_path, PRODUCER)
    v2 = issue(ledger, signer, seal, tmp_path)  # a newer draft
    sign(ledger, v1)  # signs the superseded draft
    assert issue(ledger, signer, seal, tmp_path).record["attrs"]["state"] == "draft"
    assert v2.record["attrs"]["state"] == "draft"


def test_a_later_draft_after_signing_is_a_revised_attestation(ledger, signer, seal, tmp_path):
    populate(ledger)
    draft = issue(ledger, signer, seal, tmp_path, PRODUCER)
    sign(ledger, draft)
    issue(ledger, signer, seal, tmp_path)
    revised = issue(ledger, signer, seal, tmp_path)
    assert revised.record["attrs"]["state"] == "draft"
    assert "**Type of attestation:** Revised Attestation" in revised.files["md"].read_text()
    assert "**Type of attestation:** New Attestation" in draft.files["md"].read_text()


def test_inputs_are_validated(ledger, signer, seal, tmp_path):
    populate(ledger)
    with pytest.raises(DocumentError, match="producer details"):
        issue(ledger, signer, seal, tmp_path)
    with pytest.raises(DocumentError, match="producer"):
        issue(ledger, signer, seal, tmp_path, {**PRODUCER, "company": " "})
    with pytest.raises(DocumentError, match="producer details need"):
        issue(ledger, signer, seal, tmp_path, {**PRODUCER, "extra": "x"})
    with pytest.raises(DocumentError, match="software name"):
        issue(ledger, signer, seal, tmp_path, PRODUCER, software="")
    with pytest.raises(DocumentError, match="software name"):
        issue(ledger, signer, seal, tmp_path, PRODUCER, version="v" * 101)


def test_hostile_producer_details_are_inert(ledger, signer, seal, tmp_path):
    populate(ledger)
    doc = issue(ledger, signer, seal, tmp_path, {**PRODUCER, "company": "<img src=https://evil.test/x> **Acme**",
                                                 "website": "[x](https://evil.test)"})
    md = doc.files["md"].read_text()
    for raw in (r"<img", r"\*\*Acme", r"\[x\]\("):
        assert not re.search(r"(?<!\\)" + raw, md), raw
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok


def test_a_preparer_whose_identity_was_erased_cannot_be_told_apart_so_nobody_can_sign(ledger, signer, seal, tmp_path):
    populate(ledger)
    draft = issue(ledger, signer, seal, tmp_path, PRODUCER)
    ledger.erase_actor(draft.record["actor_ref"])
    sign(ledger, draft)
    assert issue(ledger, signer, seal, tmp_path).record["attrs"]["state"] == "draft"
