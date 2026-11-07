"""Issued documents are verified offline: manifest, citations, checkpoints and files.

Two kinds of attack are covered. Tampering with an exported bundle (a flipped
byte in a document, a broken envelope signature) is caught alongside the
existing payload checks. Forged document.issued records are appended through
the ledger itself, so the chain, commitments and checkpoints are all genuine
and only the document checks stand between the forgery and a passing verdict.
"""

import base64
import copy
import hashlib
import io
import json
import tarfile
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from bpc.core.bundle import export_bundle, load_bundle
from bpc.core.canonical import canonical_bytes
from bpc.core.signing import dsse_sign, generate_signer
from bpc.core.verify import MANIFEST_TYPE, verify_bundle
from bpc.server.retention import run_retention

from ..docs import test_conformance as conformance_tests
from ..docs.test_provenance import P, seal  # noqa: F401 - seal is a fixture
from ..docs.test_provenance import issue as issue_provenance
from ..docs.test_provenance import populate as populate_provenance

ORG = "bpc.org"


@pytest.fixture
def doc(ledger, signer, seal, tmp_path):  # noqa: F811 - seal is the imported fixture
    populate_provenance(ledger)
    return issue_provenance(ledger, signer, seal, tmp_path)


@pytest.fixture
def conf_doc(ledger, signer, seal, tmp_path):  # noqa: F811
    conformance_tests.populate(ledger)
    return conformance_tests.issue(ledger, signer, seal, tmp_path)


def export(ledger, tmp_path, name="b", docs=True, **kw):
    return export_bundle(ledger, tmp_path / name, docs_dir=tmp_path / "docs" if docs else None, **kw)


def verify(bundle, signer, **kw):
    return verify_bundle(bundle, anchor_public_key=signer.public_key, **kw)


def errors_for(rep, seq, project=P):
    """Codes of the errors that name one record."""
    return {f.code for f in rep.errors if f.project == project and f.seq == seq}


def warnings_for(rep, seq, project=P):
    return {f.code for f in rep.warnings if f.project == project and f.seq == seq}


def doc_file(bundle, record, name, project=P):
    a = record["attrs"]
    filename = f"{a['stem']}.manifest.dsse.json" if name == "manifest" else f"{a['stem']}.{name}"
    return bundle / "documents" / project / a["doc_type"] / a["doc_id"] / filename


def rewrite(path, data):
    path.chmod(0o644)
    path.write_bytes(data)


def forge(ledger, signer, base, *, manifest=None, attrs=None, key=None, ptype=MANIFEST_TYPE, body=None,
          payload=b"", project=P):
    """Append a document.issued record built from a genuine one, after the given edits.

    manifest/attrs edit copies in place; manifest_sha256 follows the edited manifest
    unless attrs changes it. body replaces the signed bytes; payload=None appends no payload.
    """
    m = copy.deepcopy(base.manifest)
    if manifest:
        manifest(m)
    signed = canonical_bytes(m) if body is None else body
    a = {**copy.deepcopy(base.record["attrs"]), "manifest_sha256": hashlib.sha256(signed).hexdigest()}
    if attrs:
        attrs(a)
    env = dsse_sign([key or signer], ptype, signed)
    data = json.dumps(env, sort_keys=True).encode() if payload == b"" else payload
    return ledger.append(project, type="document.issued", actor="bpcd", actor_kind="system", assurance="system",
                         idempotency_key=uuid.uuid4().hex, attrs=a, payload=data).record


# ── genuine documents verify ────────────────────────────────────────────────


def test_untouched_bundle_with_document_files_verifies(ledger, signer, doc, tmp_path):
    bundle = export(ledger, tmp_path)
    assert doc_file(bundle, doc.record, "pdf").is_file() and doc_file(bundle, doc.record, "manifest").is_file()
    rep = verify(bundle, signer)
    assert rep.ok, rep.errors
    assert {f.code for f in rep.warnings} == {"no_witness"}


def test_untouched_bundle_without_document_files_verifies_and_says_so(ledger, signer, doc, tmp_path):
    bundle = export(ledger, tmp_path, docs=False)
    assert not (bundle / "documents").exists()
    rep = verify(bundle, signer)
    assert rep.ok, rep.errors
    assert {f.code for f in rep.warnings} == {"no_witness", "documents_not_checked"}


def test_tar_bundle_carries_and_checks_documents(ledger, signer, doc, tmp_path):
    out = export_bundle(ledger, tmp_path / "b.tar", docs_dir=tmp_path / "docs")
    loaded = load_bundle(out)
    assert len(loaded.documents) == 4  # md, oscal.json, pdf, manifest
    rep = verify(out, signer)
    assert rep.ok and {f.code for f in rep.warnings} == {"no_witness"}, (rep.errors, rep.warnings)


def test_a_consistent_forgery_harness_baseline_verifies(ledger, signer, doc, tmp_path):
    """Control for the forgery tests: an unedited copy passes, so each failure below is the edit's."""
    rec = forge(ledger, signer, doc)
    rep = verify(export(ledger, tmp_path), signer)
    assert rep.ok, rep.errors
    assert not warnings_for(rep, rec["seq"])


def test_reissued_document_with_valid_supersedes_verifies(ledger, signer, seal, tmp_path):  # noqa: F811
    populate_provenance(ledger)
    issue_provenance(ledger, signer, seal, tmp_path)
    conformance_tests.ci(ledger, status="passed-rerun")
    v2 = issue_provenance(ledger, signer, seal, tmp_path)
    assert v2.manifest["supersedes"]
    rep = verify(export(ledger, tmp_path), signer)
    assert rep.ok, rep.errors


# ── tampering with an exported bundle ───────────────────────────────────────


@pytest.mark.parametrize("name", ["md", "oscal.json", "pdf"])
def test_flipped_byte_in_a_document_file_is_detected(ledger, signer, doc, tmp_path, name):
    bundle = export(ledger, tmp_path)
    path = doc_file(bundle, doc.record, name)
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 1
    rewrite(path, bytes(data))
    rep = verify(bundle, signer)
    assert not rep.ok
    assert errors_for(rep, doc.record["seq"]) == {"document_file_mismatch"}
    assert any(doc.doc_id in f.message and name in f.message for f in rep.errors)


def test_replaced_manifest_file_is_detected(ledger, signer, doc, tmp_path):
    bundle = export(ledger, tmp_path)
    env = copy.deepcopy(doc.envelope)
    env["payload"] = base64.b64encode(b"{}").decode()
    rewrite(doc_file(bundle, doc.record, "manifest"), json.dumps(env).encode())
    rep = verify(bundle, signer)
    assert errors_for(rep, doc.record["seq"]) == {"document_file_mismatch"}
    rewrite(doc_file(bundle, doc.record, "manifest"), b"not json")
    assert errors_for(verify(bundle, signer), doc.record["seq"]) == {"document_file_mismatch"}


def test_missing_document_file_is_a_warning(ledger, signer, doc, tmp_path):
    bundle = export(ledger, tmp_path)
    doc_file(bundle, doc.record, "pdf").unlink()
    rep = verify(bundle, signer)
    assert rep.ok, rep.errors
    assert warnings_for(rep, doc.record["seq"]) == {"document_file_missing"}


def _blob(bundle, record, project=P):
    return bundle / "blobs" / project / record["payload_ref"]


def test_modified_envelope_signature_is_detected(ledger, signer, doc, tmp_path):
    bundle = export(ledger, tmp_path, docs=False)
    path = _blob(bundle, doc.record)
    blob = path.read_bytes()
    env = json.loads(blob[32:])
    sig = bytearray(base64.b64decode(env["signatures"][0]["sig"]))
    sig[0] ^= 1
    env["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
    rewrite(path, blob[:32] + json.dumps(env, sort_keys=True).encode())
    rep = verify(bundle, signer)
    assert {"document_signature", "payload_mismatch"} <= errors_for(rep, doc.record["seq"])
    assert any(f.code == "document_signature" and doc.doc_id in f.message for f in rep.errors)


def test_manifest_not_exported_is_a_warning(ledger, signer, doc, tmp_path):
    bundle = export(ledger, tmp_path, include_payloads=False)
    rep = verify(bundle, signer, allow_missing_payloads=True)
    assert rep.ok, rep.errors
    assert warnings_for(rep, doc.record["seq"]) == {"document_unverified"}
    assert "payloads_not_included" in verify(bundle, signer).codes()  # strict: as for any missing payload


def test_erased_manifest_is_a_warning_and_files_are_still_checked_against_the_record(ledger, signer, doc, tmp_path):
    ledger.erase(P, doc.record["seq"], reason="test", legal_basis="test")
    bundle = export(ledger, tmp_path)
    rep = verify(bundle, signer)
    assert rep.ok, rep.errors
    assert warnings_for(rep, doc.record["seq"]) == {"document_unverified"}
    path = doc_file(bundle, doc.record, "md")
    rewrite(path, path.read_bytes() + b"\n")
    assert errors_for(verify(bundle, signer), doc.record["seq"]) == {"document_file_mismatch"}


def test_hostile_document_member_names_are_inert(ledger, signer, doc, tmp_path):
    src = export(ledger, tmp_path)
    out = tmp_path / "hostile.tar"
    with tarfile.open(out, "w") as tar:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                tar.add(p, arcname=str(p.relative_to(src)))
        for name in ("documents/../../../escape", "documents/api/../../x", "documents/a/b/c/d/e"):
            info = tarfile.TarInfo(name)
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
    rep = verify(out, signer)
    assert rep.ok, rep.errors
    assert not (tmp_path / "escape").exists() and not (tmp_path.parent / "escape").exists()


# ── forged document.issued records ──────────────────────────────────────────


def _set(key, value):
    return lambda d: d.__setitem__(key, value)


FORGERIES = {
    # name: (forge kwargs, the error that must name the record)
    "manifest_sha256": ({"attrs": _set("manifest_sha256", "0" * 64)}, "document_manifest_digest"),
    "attrs_outputs": ({"attrs": lambda a: a["outputs"].__setitem__("md", "0" * 64)}, "document_manifest_mismatch"),
    "manifest_outputs": ({"manifest": lambda m: m["outputs"].__setitem__("pdf", "0" * 64)},
                         "document_manifest_mismatch"),
    "doc_type": ({"manifest": _set("doc_type", "other")}, "document_manifest_mismatch"),
    "doc_id": ({"manifest": _set("doc_id", "OTHER-1")}, "document_manifest_mismatch"),
    "version": ({"manifest": _set("version", 2)}, "document_manifest_mismatch"),
    "version_bool": ({"manifest": _set("version", True)}, "document_manifest_mismatch"),
    "project": ({"manifest": _set("project", "elsewhere")}, "document_manifest_mismatch"),
    "origin": ({"manifest": _set("origin", "evil.example/x")}, "document_manifest_mismatch"),
    "schema": ({"manifest": _set("_type", "something.else")}, "document_manifest_mismatch"),
    "checks": ({"manifest": lambda m: m["checks"].__setitem__("independent-approval", "waived")},
               "document_manifest_mismatch"),
    "subject": ({"manifest": _set("subject", {"repo": "acme/api", "pr": 8})}, "document_manifest_mismatch"),
    "supersedes": ({"manifest": _set("supersedes", "a" * 64)}, "document_manifest_mismatch"),
    "missing_field": ({"manifest": lambda m: m.pop("checks")}, "document_manifest_mismatch"),
    "checkpoint_size": ({"attrs": lambda a: a.__setitem__("checkpoint_size", a["checkpoint_size"] + 1)},
                        "document_manifest_mismatch"),
    "evidence_count": ({"attrs": lambda a: a.__setitem__("evidence_count", a["evidence_count"] + 1)},
                       "document_manifest_mismatch"),
    "checkpoint_root": ({"manifest": lambda m: m["checkpoint"].__setitem__("root", "ab" * 32)},
                        "document_checkpoint_unknown"),
    "checkpoint_missing": ({"manifest": lambda m: m.pop("checkpoint")}, "document_manifest_malformed"),
    "evidence_hash_attacker_key": ({"manifest": lambda m: m["evidence"][0].__setitem__("hash", "0" * 64),
                                    "key": generate_signer()}, "document_signature"),
    "evidence_hash_ledger_key": ({"manifest": lambda m: m["evidence"][0].__setitem__("hash", "0" * 64)},
                                 "document_evidence_mismatch"),
    "evidence_unknown_seq": ({"manifest": lambda m: m["evidence"][0].__setitem__("seq", 0)},
                             "document_evidence_unanchored"),
    "evidence_foreign_chain": ({"manifest": lambda m: m["evidence"][0].__setitem__("project", "other")},
                               "document_evidence_chain"),
    "evidence_not_object": ({"manifest": lambda m: m["evidence"].__setitem__(0, 7)}, "document_manifest_malformed"),
    "evidence_not_list": ({"manifest": _set("evidence", {})}, "document_manifest_malformed"),
    "payload_type": ({"ptype": "application/vnd.bpc.receipt.v1+json"}, "document_manifest_type"),
    "manifest_not_object": ({"body": b"[1]"}, "document_manifest_malformed"),
    "envelope_not_json": ({"payload": b"not json"}, "document_signature"),
    "envelope_not_object": ({"payload": b"[]"}, "document_signature"),
    "no_payload": ({"payload": None}, "document_manifest_missing"),
    "attrs_no_outputs": ({"attrs": lambda a: a.pop("outputs")}, "document_record_malformed"),
    "attrs_supersedes_nothing": ({"manifest": _set("supersedes", "c" * 64), "attrs": _set("supersedes", "c" * 64)},
                                 "document_supersedes"),
    "unsafe_doc_id": ({"manifest": _set("doc_id", "../../escape"), "attrs": _set("doc_id", "../../escape")},
                      "document_files_unlocatable"),
}


@pytest.mark.parametrize("name", sorted(FORGERIES))
def test_forged_document_record_is_detected_and_named(ledger, signer, doc, tmp_path, name):
    kwargs, code = FORGERIES[name]
    rec = forge(ledger, signer, doc, **kwargs)
    rep = verify(export(ledger, tmp_path), signer)
    assert not rep.ok
    assert code in errors_for(rep, rec["seq"]), rep.errors
    assert errors_for(rep, doc.record["seq"]) == set()  # the genuine document is unaffected
    assert all(f.project == P and f.seq == rec["seq"] for f in rep.errors), rep.errors
    assert any(f.code == code and "document.issued" in f.message for f in rep.errors)


def test_files_are_checked_against_the_manifest_as_well_as_the_record(ledger, signer, doc, tmp_path):
    """A file matching the record's attrs but not the signed manifest still fails on its own."""
    rec = forge(ledger, signer, doc, manifest=lambda m: m["outputs"].__setitem__("md", "0" * 64))
    bundle = export(ledger, tmp_path)
    doc_file(bundle, doc.record, "manifest").unlink()  # leave only the output files to compare
    rep = verify(bundle, signer)
    assert errors_for(rep, rec["seq"]) == {"document_manifest_mismatch", "document_file_mismatch"}
    assert any(f.code == "document_file_mismatch" and ".md" in f.message for f in rep.errors)


def test_citation_beyond_the_manifest_checkpoint_is_detected(ledger, signer, doc, tmp_path):
    late = conformance_tests.put(ledger, "scan", "ci_verified", name="late")
    late_hash = ledger.get(P, late)["hash"]

    def cite_late(m):
        m["evidence"].append({"seq": late, "hash": late_hash})

    rec = forge(ledger, signer, doc, manifest=cite_late,
                attrs=lambda a: a.__setitem__("evidence_count", a["evidence_count"] + 1))
    # Without files: the forgery shares the genuine document's directory, whose manifest file differs.
    rep = verify(export(ledger, tmp_path, docs=False), signer)
    assert errors_for(rep, rec["seq"]) == {"document_evidence_unanchored"}


def test_manifest_signed_by_a_retired_key_is_detected(ledger, signer, doc, tmp_path):
    new = generate_signer()
    ledger.rotate_key(new)
    rec = forge(ledger, signer, doc)  # the old key, after it handed over
    rep = verify(export(ledger, tmp_path), signer)
    assert errors_for(rep, rec["seq"]) == {"document_signature"}
    later = forge(ledger, new, doc)  # the current key is fine
    rep = verify(export(ledger, tmp_path, "b2", docs=False), signer)
    assert errors_for(rep, later["seq"]) == set() and errors_for(rep, rec["seq"]) == {"document_signature"}


def test_one_unverifiable_document_does_not_hide_the_others(ledger, signer, doc, tmp_path, monkeypatch):
    import bpc.core.verify as mod

    forge(ledger, signer, doc)

    def boom(*a, **kw):
        raise RuntimeError("boom")

    monkeypatch.setattr(mod, "_manifest", boom)
    rep = verify(export(ledger, tmp_path), signer)
    assert {f.code for f in rep.errors} == {"document_unverifiable"} and len(rep.errors) == 2


# ── documents citing organisation records (bpc.org) ─────────────────────────


def test_document_citing_org_records_verifies_with_the_org_chain(ledger, signer, conf_doc, tmp_path):
    assert any(e.get("project") == ORG for e in conf_doc.manifest["evidence"])
    rep = verify(export(ledger, tmp_path), signer)
    assert rep.ok, rep.errors
    assert {f.code for f in rep.warnings} == {"no_witness"}


def test_document_citing_org_records_warns_when_the_org_chain_is_not_exported(ledger, signer, conf_doc, tmp_path):
    bundle = export(ledger, tmp_path, projects=[P])
    rep = verify(bundle, signer, allow_partial=True)
    assert rep.ok, rep.errors
    assert warnings_for(rep, conf_doc.record["seq"]) == {"document_evidence_unchecked"}


def _org_entry(m):
    return next(e for e in m["evidence"] if e.get("project") == ORG)


ORG_FORGERIES = {
    "org_evidence_hash": ({"manifest": lambda m: _org_entry(m).__setitem__("hash", "0" * 64)},
                          "document_evidence_mismatch"),
    "org_evidence_beyond_org_checkpoint": (
        {"manifest": lambda m: _org_entry(m).__setitem__("seq", m["org_checkpoint"]["size"] + 1)},
        "document_evidence_unanchored"),
    "org_checkpoint_root": ({"manifest": lambda m: m["org_checkpoint"].__setitem__("root", "cd" * 32)},
                            "document_checkpoint_unknown"),
    "org_checkpoint_missing": ({"manifest": lambda m: m.pop("org_checkpoint")}, "document_evidence_chain"),
    "org_checkpoint_malformed": ({"manifest": _set("org_checkpoint", {"size": "1", "root": "x"})},
                                 "document_manifest_malformed"),
}


@pytest.mark.parametrize("name", sorted(ORG_FORGERIES))
def test_forged_org_citations_are_detected(ledger, signer, conf_doc, tmp_path, name):
    kwargs, code = ORG_FORGERIES[name]
    rec = forge(ledger, signer, conf_doc, **kwargs)
    rep = verify(export(ledger, tmp_path), signer)
    assert code in errors_for(rep, rec["seq"]), rep.errors
    assert all(f.seq == rec["seq"] for f in rep.errors), rep.errors


# ── retention never erases a manifest ───────────────────────────────────────


def test_retention_never_erases_a_document_manifest(ledger, signer, doc, tmp_path):
    plain = ledger.append(P, type="agent_action", actor="alice@acme.test", actor_kind="agent", assurance="declared",
                          idempotency_key=uuid.uuid4().hex, payload=b"old evidence").record["seq"]
    later = datetime.now(UTC) + timedelta(days=4000)
    res = run_retention(ledger, [P], days=1, now=later)
    assert (P, plain) in res.erased and (P, doc.record["seq"]) not in res.erased and not res.errors
    assert ledger.read_payload(P, doc.record["seq"]) is not None
    rep = verify(export(ledger, tmp_path), signer)
    assert rep.ok and not warnings_for(rep, doc.record["seq"]), (rep.errors, rep.warnings)
