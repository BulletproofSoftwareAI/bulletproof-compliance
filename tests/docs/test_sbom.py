"""The SBOM/VEX bundle: CI-verified SBOMs passed through unchanged, VEX restated only from supplied analysis."""

import hashlib
import json
from pathlib import Path
import os
import re
import uuid
from datetime import datetime

import pytest
from markupsafe import escape

from bpc.core.ledger import LedgerError
from bpc.docs import sbom
from bpc.docs.base import CheckpointRef, DocumentError, doc_uuid, json_bytes
from bpc.docs.issue import document_holder
from bpc.docs.pdf import validate_seal

from .test_provenance import HEAD, P, REPO, seal  # noqa: F401 - seal is a fixture

PRODUCT = f"pkg:github/acme/api@{HEAD}"
OTHER_SHA = "d4" * 20


def upload(ledger, payload, *, repo=REPO, sha=HEAD, assurance="ci_verified", rtype="sbom", ci=True,
           workflow=None):
    attrs = {"name": "sbom"}
    if ci:
        attrs["ci"] = {"repository": repo, "sha": sha, "run_id": "4242",
                       "workflow_ref": workflow or f"{repo}/.github/workflows/sbom.yml@refs/heads/main"}
    return ledger.append(P, type=rtype, actor="github-actions", actor_kind="ci" if assurance == "ci_verified"
                         else "agent", assurance=assurance, idempotency_key=uuid.uuid4().hex, attrs=attrs,
                         payload=payload).record


def cdx_doc(vulns=None, *, components=None, spec="1.6", product=PRODUCT, tools=None):
    meta_component = {"type": "application", "name": "api", "bom-ref": "app"}
    if product is not None:
        meta_component["purl"] = product
    doc = {
        "bomFormat": "CycloneDX", "specVersion": spec, "version": 1,
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "metadata": {"tools": tools if tools is not None else
                     {"components": [{"type": "application", "group": "anchore", "name": "syft",
                                      "version": "1.14.0"}]},
                     "component": meta_component},
        "components": components if components is not None else [
            {"type": "library", "name": "requests", "version": "2.32.5", "purl": "pkg:pypi/requests@2.32.5",
             "bom-ref": "req"},
            {"type": "library", "name": "urllib3", "version": "2.2.0", "purl": "pkg:pypi/urllib3@2.2.0",
             "bom-ref": "u3", "components": [{"type": "library", "name": "vendored-six", "version": "1.16.0"}]},
        ],
    }
    if vulns is not None:
        doc["vulnerabilities"] = vulns
    return doc


def cdx(vulns=None, **kw):
    # Deliberately not canonical JSON (indent 3, unsorted keys, trailing blank line): pass-through must keep it.
    return json.dumps(cdx_doc(vulns, **kw), indent=3).encode() + b"\n\n"


SPDX = json.dumps({
    "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "api",
    "creationInfo": {"created": "2026-10-24T00:00:00Z", "creators": ["Tool: syft-1.14.0", "Organization: Acme"]},
    "packages": [{"name": "flask", "SPDXID": "SPDXRef-flask", "versionInfo": "3.0.3"},
                 {"name": "werkzeug", "SPDXID": "SPDXRef-werkzeug", "versionInfo": "3.0.6"}],
}).encode()
XML = b"<?xml version='1.0'?><bom xmlns='http://cyclonedx.org/schema/bom/1.6'/>"


def vuln(vid, state=None, *, justification=None, detail=None, response=None, affects=("req",), **extra):
    v = {"id": vid, "affects": [{"ref": r} for r in affects], **extra}
    analysis = {k: x for k, x in (("state", state), ("justification", justification), ("detail", detail),
                                  ("response", response)) if x is not None}
    if analysis:
        v["analysis"] = analysis
    return v


def model_of(ledger, sha=HEAD, version=1, checkpoint=None):
    if checkpoint is None:
        ledger.checkpoint()
    return sbom.build_model(ledger, project=P, subject={"repo": REPO, "sha": sha},
                            checkpoint=checkpoint or CheckpointRef.latest(ledger, P), org_checkpoint=None,
                            org_name="Acme Ltd", version=version, supersedes=None)


def issue(ledger, signer, seal, tmp_path, sha=HEAD):
    return sbom.issue_sbom_bundle(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                                  repo=REPO, sha=sha, org_name="Acme Ltd", project_name="Payments API")


# ── OpenVEX v0.2.0: the vendored JSON schema, plus hand checks of the spec's rules ──
# schemas/openvex/0.2.0/openvex_json_schema.json is pinned in PROVENANCE.md. The hand checks add rules the spec
# states in prose (e.g. affected needs an action_statement) on top of the schema.

OPENVEX_SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "openvex" / "0.2.0" / "openvex_json_schema.json"


def schema_errors(doc):
    from jsonschema import Draft202012Validator

    v = Draft202012Validator(json.loads(OPENVEX_SCHEMA.read_text()), format_checker=Draft202012Validator.FORMAT_CHECKER)
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message}" for e in v.iter_errors(doc)]

TOP_KEYS = {"@context", "@id", "author", "role", "timestamp", "last_updated", "version", "tooling", "statements"}
TOP_REQUIRED = {"@context", "@id", "author", "timestamp", "version", "statements"}
STATEMENT_KEYS = {"@id", "version", "vulnerability", "timestamp", "last_updated", "products", "status", "supplier",
                  "status_notes", "justification", "impact_statement", "action_statement",
                  "action_statement_timestamp"}
STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
JUSTIFICATIONS = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}


def _unique(items):
    keys = [json.dumps(i, sort_keys=True) for i in items]
    return len(keys) == len(set(keys))


def _component_errors(c, where, allowed):
    errs = []
    if not isinstance(c, dict) or set(c) - allowed:
        return [f"{where}: unexpected fields"]
    if "@id" not in c and "identifiers" not in c:
        errs.append(f"{where}: needs @id or identifiers")
    ids = c.get("identifiers")
    if ids is not None and (not isinstance(ids, dict) or not ids or set(ids) - {"purl", "cpe22", "cpe23"}
                            or not all(isinstance(v, str) for v in ids.values())):
        errs.append(f"{where}: bad identifiers")
    return errs


def openvex_errors(doc):
    errs = []
    if not isinstance(doc, dict):
        return ["not an object"]
    if TOP_REQUIRED - set(doc):
        errs.append(f"missing {sorted(TOP_REQUIRED - set(doc))}")
    if set(doc) - TOP_KEYS:
        errs.append(f"unexpected {sorted(set(doc) - TOP_KEYS)}")
    if doc.get("@context") != "https://openvex.dev/ns/v0.2.0":
        errs.append("wrong @context")
    for key in ("@id", "author"):
        if not isinstance(doc.get(key), str) or not doc.get(key):
            errs.append(f"{key} must be a non-empty string")
    try:
        datetime.fromisoformat(doc.get("timestamp", ""))
    except (TypeError, ValueError):
        errs.append("timestamp is not a date-time")
    if type(doc.get("version")) is not int or doc["version"] < 1:
        errs.append("version must be an integer >= 1")
    stmts = doc.get("statements")
    if not isinstance(stmts, list) or not stmts or not _unique(stmts):
        return [*errs, "statements must be a non-empty list of unique items"]
    for i, s in enumerate(stmts):
        w = f"statements/{i}"
        if not isinstance(s, dict):
            errs.append(f"{w}: not an object")
            continue
        if set(s) - STATEMENT_KEYS:
            errs.append(f"{w}: unexpected {sorted(set(s) - STATEMENT_KEYS)}")
        v = s.get("vulnerability")
        if not isinstance(v, dict) or not isinstance(v.get("name"), str) \
                or set(v) - {"@id", "name", "description", "aliases"}:
            errs.append(f"{w}: bad vulnerability")
        elif "aliases" in v and (not isinstance(v["aliases"], list) or not _unique(v["aliases"])
                                 or not all(isinstance(a, str) for a in v["aliases"])):
            errs.append(f"{w}: bad aliases")
        if s.get("status") not in STATUSES:
            errs.append(f"{w}: bad status")
        if "justification" in s and s["justification"] not in JUSTIFICATIONS:
            errs.append(f"{w}: bad justification")
        if s.get("status") == "not_affected" and "justification" not in s and "impact_statement" not in s:
            errs.append(f"{w}: not_affected needs a justification or impact_statement")
        if s.get("status") == "affected" and "action_statement" not in s:
            errs.append(f"{w}: affected needs an action_statement")
        for key in ("status_notes", "impact_statement", "action_statement"):
            if key in s and not isinstance(s[key], str):
                errs.append(f"{w}: {key} must be a string")
        products = s.get("products", [])
        if not isinstance(products, list) or not _unique(products):
            errs.append(f"{w}: products must be a list of unique items")
            continue
        for j, p in enumerate(products):
            errs += _component_errors(p, f"{w}/products/{j}", {"@id", "identifiers", "hashes", "subcomponents"})
            for k, sub in enumerate(p.get("subcomponents", []) if isinstance(p, dict) else []):
                errs += _component_errors(sub, f"{w}/products/{j}/subcomponents/{k}",
                                          {"@id", "identifiers", "hashes"})
    return errs + schema_errors(doc)


def test_the_openvex_checker_rejects_what_the_schema_rejects():
    good = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": "urn:uuid:x", "author": "Acme",
            "timestamp": "2026-10-24T10:00:00.000000Z", "version": 1,
            "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "fixed",
                            "products": [{"identifiers": {"purl": "pkg:pypi/x@1"}}]}]}
    assert openvex_errors(good) == []
    bad = [
        {**good, "statements": []},
        {**good, "extra": 1},
        {k: v for k, v in good.items() if k != "author"},
        {**good, "@context": "https://openvex.dev/ns/v0.0.1"},
        {**good, "version": 0},
        {**good, "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "affected"}]},
        {**good, "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "not_affected"}]},
        {**good, "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "exploitable"}]},
        {**good, "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "not_affected",
                                 "justification": "code_not_present"}]},
        {**good, "statements": [{"vulnerability": {"name": "CVE-1"}, "status": "fixed", "products": [{}]}]},
        {**good, "statements": good["statements"] * 2},
    ]
    for doc in bad:
        assert openvex_errors(doc), doc
    assert schema_errors(good) == []
    for i in (0, 1, 2, 4):  # structural faults the schema itself catches; it does not pin @context (index 3)
        assert schema_errors(bad[i]), bad[i]


# ── selection and pass-through ───────────────────────────────────────────────


def test_every_sbom_is_passed_through_byte_for_byte(ledger, signer, seal, tmp_path):
    payloads = [cdx(), SPDX, XML]
    for p in payloads:
        upload(ledger, p)
    doc = issue(ledger, signer, seal, tmp_path)
    names = ["sbom-1.cdx.json", "sbom-2.spdx.json", "sbom-3.bin"]
    assert set(doc.manifest["outputs"]) == {"md", "pdf", *names}  # no VEX: nothing was analysed
    for name, payload in zip(names, payloads, strict=True):
        assert doc.files[name].read_bytes() == payload
        assert doc.manifest["outputs"][name] == hashlib.sha256(payload).hexdigest()
    assert doc.manifest["checks"] == {"sbom-1": "cyclonedx-1.6", "sbom-2": "spdx-2.3", "sbom-3": "unknown",
                                      "vex-statements": "0"}
    assert doc.manifest["subject"] == {"repo": REPO, "sha": HEAD}
    assert doc.record["attrs"]["stem"] == f"acme_api-{HEAD[:12]}-sbom"
    assert "oscal.json" not in doc.manifest["outputs"] and "oscal_version" not in doc.manifest
    md = doc.files["md"].read_text()
    assert "No vulnerability analysis was supplied. This bundle contains no VEX document." in md
    assert "- **Format:** CycloneDX JSON 1.6" in md and "- **Format:** SPDX JSON 2.3" in md
    assert "- **Components:** 3 (nested components included)" in md  # requests, urllib3 and its vendored six
    assert "- **Components:** 2\n" in md
    assert "anchore syft 1.14.0" in md and "syft-1.14.0" in md
    assert "| requests | 2.32.5 |" in md and "| flask | 3.0.3 |" in md and "vendored-six" not in md  # top level only
    assert "not recognised as CycloneDX JSON or SPDX JSON" in md
    assert md.count(f"workflow {REPO}/.github/workflows/sbom.yml@refs/heads/main, run 4242") == 3
    for p in payloads:
        assert f"sha256 `{hashlib.sha256(p).hexdigest()}`" in md
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))
    assert used == defined == {f"r{e['seq']}" for e in doc.manifest["evidence"]}
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok


def test_only_ci_verified_sboms_for_this_repo_and_commit_are_used(ledger):
    good = upload(ledger, cdx())
    upload(ledger, SPDX, assurance="declared")  # an agent "declaring" an SBOM, even with CI-shaped attrs
    upload(ledger, SPDX, sha=OTHER_SHA)
    upload(ledger, SPDX, repo="acme/other")
    upload(ledger, SPDX, rtype="test_run")  # CI-verified, right commit, not an SBOM
    upload(ledger, SPDX, ci=False)  # no OIDC claims at all
    m = model_of(ledger)
    assert [s["label"] for s in m["sboms"]] == ["sbom-1"] and m["sboms"][0]["format"] == "cyclonedx"
    assert [e["seq"] for e in m["evidence"]] == [good["seq"]]
    assert list(m["passthrough"]) == ["sbom-1.cdx.json"]


def test_no_matching_sbom_or_a_bad_subject_is_refused(ledger, signer, seal, tmp_path):
    upload(ledger, cdx(), assurance="declared")
    upload(ledger, cdx(), sha=OTHER_SHA)
    with pytest.raises(DocumentError, match="no CI-verified SBOM"):
        issue(ledger, signer, seal, tmp_path)
    for repo, sha in ((REPO, HEAD[:12]), (REPO, HEAD.upper()), ("acme", HEAD), ("a/b/c", HEAD), (REPO, None)):
        with pytest.raises(DocumentError, match="the subject needs"):
            sbom.issue_sbom_bundle(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                                   repo=repo, sha=sha, org_name="Acme Ltd")


def test_sboms_after_the_checkpoint_are_left_out(ledger):
    upload(ledger, cdx())
    ledger.checkpoint()
    cp = CheckpointRef.latest(ledger, P)
    upload(ledger, SPDX)
    assert [s["format"] for s in model_of(ledger, checkpoint=cp)["sboms"]] == ["cyclonedx"]
    assert [s["format"] for s in model_of(ledger)["sboms"]] == ["cyclonedx", "spdx"]


def test_too_many_sboms_for_one_commit_are_refused(ledger):
    for i in range(sbom.MAX_SBOMS + 1):
        upload(ledger, f"sbom {i}".encode())
    with pytest.raises(DocumentError, match="at most"):
        model_of(ledger)


def test_an_erased_or_missing_payload_is_reported_never_rebuilt(ledger, signer, seal, tmp_path):
    erased = upload(ledger, cdx())
    upload(ledger, None)  # a record with no file
    kept = upload(ledger, SPDX)
    erasure = ledger.erase(P, erased["seq"], reason="retention", legal_basis="retention policy").record
    doc = issue(ledger, signer, seal, tmp_path)
    assert doc.manifest["checks"] == {"sbom-1": "erased", "sbom-2": "missing", "sbom-3": "spdx-2.3",
                                      "vex-statements": "0"}
    assert set(doc.manifest["outputs"]) == {"md", "pdf", "sbom-3.spdx.json"}
    assert doc.files["sbom-3.spdx.json"].read_bytes() == SPDX
    cited = {e["seq"] for e in doc.manifest["evidence"]}
    assert {erased["seq"], erasure["seq"], kept["seq"]} <= cited
    md = doc.files["md"].read_text()
    assert f"the uploaded file was erased from the ledger [^r{erasure['seq']}]. It is not in this bundle" in md
    assert "- **No file:** this record carries no uploaded file." in md
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok


def test_a_tampered_payload_stops_the_document(ledger):
    rec = upload(ledger, cdx())
    path = ledger.blob_path(P, rec["payload_ref"])
    blob = path.read_bytes()
    os.chmod(path, 0o600)
    path.write_bytes(blob[:32] + b'{"bomFormat": "CycloneDX", "specVersion": "1.6"}')
    with pytest.raises(DocumentError, match="does not match its commitment"):
        model_of(ledger)


def test_malformed_and_odd_sboms_do_not_break_the_summary(ledger):
    upload(ledger, b"[" * 100_000)  # nested past the JSON parser's limit
    upload(ledger, b"\xff\xfe not json")
    upload(ledger, b'["bomFormat", "CycloneDX"]')
    upload(ledger, json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.4; DROP TABLE", "components": "x",
                               "metadata": {"tools": [{"vendor": "CycloneDX", "name": "cdx-py", "version": "4"},
                                                      "junk", {"name": 7}]}}).encode())
    upload(ledger, json.dumps({"spdxVersion": "SPDX-2.2", "creationInfo": {"creators": "nope"},
                               "packages": [{"name": None}, 3]}).encode())
    m = model_of(ledger)
    assert m["checks_summary"] == {"sbom-1": "unknown", "sbom-2": "unknown", "sbom-3": "unknown",
                                   "sbom-4": "cyclonedx", "sbom-5": "spdx-2.2", "vex-statements": "0"}
    odd = m["sboms"][3]
    assert (odd["spec_version"], odd["component_count"], odd["tools"]) == (None, 0, ["CycloneDX cdx-py 4"])
    assert m["sboms"][4]["top"] == [{"name": None, "version": None}] and m["sboms"][4]["tools"] == []
    md = sbom.render_markdown(m)
    assert "(spec version not stated)" in md and "| (no name) |  |" in md


def test_unpaired_surrogates_are_shown_not_fatal(ledger, signer, seal, tmp_path):
    payload = (b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"purl": "pkg:npm/a"}},'
               b' "components": [{"name": "x\\ud800y", "version": "1"}],'
               b' "vulnerabilities": [{"id": "CVE-\\udfff", "analysis": {"state": "not_affected",'
               b' "justification": "j\\ud800"}}]}')
    upload(ledger, payload)
    doc = issue(ledger, signer, seal, tmp_path)
    assert doc.files["sbom-1.cdx.json"].read_bytes() == payload
    assert "| x\\\\ud800y | 1 |" in doc.files["md"].read_text()  # the escape text, itself md-escaped
    statement = json.loads(doc.files["vex.openvex.json"].read_bytes())["statements"][0]
    assert statement["vulnerability"]["name"] == "CVE-\\udfff"
    assert statement["impact_statement"] == "CycloneDX justification: j\\ud800."


def test_long_component_lists_are_capped_but_counted(ledger):
    upload(ledger, cdx(components=[{"type": "library", "name": f"lib{i}", "version": "1.0"} for i in range(60)]))
    md = sbom.render_markdown(model_of(ledger))
    assert "| lib49 | 1.0 |" in md and "| lib50 |" not in md
    assert "60 top-level components; the first 50 are listed. The full list is in `sbom-1.cdx.json`." in md
    assert "- **Components:** 60 (nested components included)" in md


# ── VEX ──────────────────────────────────────────────────────────────────────

ANALYSED = [
    vuln("CVE-2026-0001", "not_affected", justification="code_not_present", detail="Only the client is used."),
    vuln("CVE-2026-0002", "exploitable", response=["update", "workaround_available"],
         recommendation="Upgrade requests to 2.32.6.", affects=("req", "u3"),
         references=[{"id": "GHSA-9wx4-h78v-vm56", "source": {"name": "GitHub"}},
                     {"id": "CVE-2026-0002", "source": {"name": "NVD"}}],
         description="Proxy credentials leak."),
    vuln("CVE-2026-0003", "resolved"),
    vuln("CVE-2026-0004", "in_triage"),
    vuln("CVE-2026-0005", "false_positive"),
    vuln("CVE-2026-0006", "not_affected", justification="requires_environment"),
    vuln("CVE-2026-0007"),  # listed, never analysed: no statement, not an error
    vuln("CVE-2026-0008", "bogus"),
    vuln("CVE-2026-0009", "exploitable"),
    vuln("CVE-2026-0010", "resolved_with_pedigree"),
    vuln("CVE-2026-0011", "not_affected", justification="code_not_reachable"),
    vuln("CVE-2026-0012", "not_affected", justification="protected_at_runtime", detail="ASLR and W^X."),
    vuln("CVE-2026-0013", "not_affected"),
]


def test_vex_restates_cyclonedx_analysis_and_validates(ledger, signer, seal, tmp_path):
    rec = upload(ledger, cdx(ANALYSED))
    doc = issue(ledger, signer, seal, tmp_path)
    vex = json.loads(doc.files["vex.openvex.json"].read_bytes())
    assert openvex_errors(vex) == []
    subject = {"repo": REPO, "sha": HEAD}
    assert vex["@id"] == f"urn:uuid:{doc_uuid(ledger.origin, P, sbom.DOC_TYPE, subject, 1, 'openvex')}"
    assert vex["timestamp"] == doc.manifest["checkpoint"]["time"] and vex["version"] == 1
    assert vex["author"] == "Acme Ltd"
    by = {s["vulnerability"]["name"]: s for s in vex["statements"]}
    assert {k: v["status"] for k, v in by.items()} == {
        "CVE-2026-0001": "not_affected", "CVE-2026-0002": "affected", "CVE-2026-0003": "fixed",
        "CVE-2026-0004": "under_investigation", "CVE-2026-0005": "not_affected", "CVE-2026-0006": "not_affected",
        "CVE-2026-0009": "affected", "CVE-2026-0010": "fixed", "CVE-2026-0011": "not_affected",
        "CVE-2026-0012": "not_affected", "CVE-2026-0013": "not_affected"}
    assert {k: v.get("justification") for k, v in by.items() if v["status"] == "not_affected"} == {
        "CVE-2026-0001": "vulnerable_code_not_present", "CVE-2026-0005": None, "CVE-2026-0006": None,
        "CVE-2026-0011": "vulnerable_code_not_in_execute_path", "CVE-2026-0012": "inline_mitigations_already_exist",
        "CVE-2026-0013": None}
    assert by["CVE-2026-0001"]["impact_statement"] == "Only the client is used."
    assert by["CVE-2026-0005"]["impact_statement"] == "The CycloneDX analysis marks this a false positive."
    assert by["CVE-2026-0006"]["impact_statement"] == "CycloneDX justification: requires_environment."
    assert by["CVE-2026-0011"].get("impact_statement") is None
    assert by["CVE-2026-0012"]["impact_statement"] == "ASLR and W^X."
    assert by["CVE-2026-0013"]["impact_statement"] == "The CycloneDX analysis gives no justification or detail."
    assert by["CVE-2026-0002"]["action_statement"] == ("CycloneDX response: update, workaround_available. "
                                                      "Recommendation: Upgrade requests to 2.32.6.")
    assert by["CVE-2026-0009"]["action_statement"] == "The CycloneDX analysis gives no response or recommendation."
    assert "action_statement" not in by["CVE-2026-0003"] and "impact_statement" not in by["CVE-2026-0004"]
    assert by["CVE-2026-0002"]["vulnerability"] == {"name": "CVE-2026-0002", "description": "Proxy credentials leak.",
                                                    "aliases": ["GHSA-9wx4-h78v-vm56"]}
    assert by["CVE-2026-0002"]["products"] == [{"identifiers": {"purl": PRODUCT}, "subcomponents": [
        {"identifiers": {"purl": "pkg:pypi/requests@2.32.5"}}, {"identifiers": {"purl": "pkg:pypi/urllib3@2.2.0"}}]}]
    assert by["CVE-2026-0003"]["status_notes"] == (
        f"Restated from the CycloneDX analysis in sbom-1 (ledger record r{rec['seq']}), state resolved.")
    assert doc.manifest["checks"]["vex-statements"] == "11"
    assert doc.manifest["outputs"]["vex.openvex.json"] == hashlib.sha256(
        doc.files["vex.openvex.json"].read_bytes()).hexdigest()
    md = doc.files["md"].read_text()
    assert f"| CVE-2026-0002 | {PRODUCT} | affected |  | sbom-1[^r{rec['seq']}] |" in md
    assert (f"| CVE-2026-0011 | {PRODUCT} | not_affected | vulnerable_code_not_in_execute_path | "
            f"sbom-1[^r{rec['seq']}] |") in md
    assert "CVE-2026-0007" not in md
    assert "sbom-1: CVE-2026-0008: analysis state 'bogus' is not a CycloneDX state" in md
    assert "No vulnerability analysis was supplied" not in md


def test_product_identifiers_come_only_from_the_sbom(ledger):
    upload(ledger, cdx([vuln("CVE-1", "in_triage")], product=None))  # falls back to the affected component
    upload(ledger, cdx([vuln("CVE-2", "in_triage", affects=("pkg:npm/left-pad@1.3.0",))], product=None))
    upload(ledger, cdx([vuln("CVE-3", "in_triage", affects=("nowhere",))], product=None))  # nothing to name
    cpe_doc = cdx_doc([vuln("CVE-4", "in_triage", affects=())], product=None)
    cpe_doc["metadata"]["component"]["cpe"] = "cpe:2.3:a:acme:api:1.0:*:*:*:*:*:*:*"
    upload(ledger, json.dumps(cpe_doc).encode())
    m = model_of(ledger)
    products = {s["statement"]["vulnerability"]["name"]: s["statement"]["products"] for s in m["vex"]["statements"]}
    assert products == {
        "CVE-1": [{"identifiers": {"purl": "pkg:pypi/requests@2.32.5"}}],
        "CVE-2": [{"identifiers": {"purl": "pkg:npm/left-pad@1.3.0"}}],
        "CVE-4": [{"identifiers": {"cpe23": "cpe:2.3:a:acme:api:1.0:*:*:*:*:*:*:*"}}]}
    assert any("sbom-3: CVE-3: no product identifier" in w for w in m["vex"]["skipped"])
    assert openvex_errors(sbom.render_vex(m)) == []


def test_repeated_statements_are_written_once_per_sbom(ledger):
    upload(ledger, cdx([vuln("CVE-1", "resolved"), vuln("CVE-1", "resolved")]))
    upload(ledger, cdx([vuln("CVE-1", "resolved")]))
    m = model_of(ledger)
    assert [s["sbom"] for s in m["vex"]["statements"]] == ["sbom-1", "sbom-2"]
    assert openvex_errors(sbom.render_vex(m)) == []


def test_no_vex_without_analysis(ledger, signer, seal, tmp_path):
    upload(ledger, cdx([vuln("CVE-1"), vuln("CVE-2")]))  # vulnerabilities listed, none analysed
    doc = issue(ledger, signer, seal, tmp_path)
    assert "vex.openvex.json" not in doc.manifest["outputs"] and doc.manifest["checks"]["vex-statements"] == "0"
    md = doc.files["md"].read_text()
    assert ("No vulnerability analysis was supplied: the SBOMs list 2 vulnerabilities, none with an analysis "
            "state.") in md


def test_analysis_that_cannot_be_restated_is_not_called_absent(ledger):
    upload(ledger, cdx([vuln("CVE-1", "in_triage", affects=())], product=None))
    m = model_of(ledger)
    assert sbom.render_vex(m) is None
    md = sbom.render_markdown(m)
    assert "No VEX statement could be made from the 1 analysed vulnerabilities" in md
    assert "No vulnerability analysis was supplied" not in md


# ── documents ────────────────────────────────────────────────────────────────

HOSTILE = ["<img src=https://evil.test/x>", "**bold** [x](https://evil.test) | cell", "`code` ~~del~~"]


@pytest.mark.parametrize("text", HOSTILE)
def test_hostile_sbom_strings_are_inert(ledger, signer, seal, tmp_path, text):
    payload = cdx([vuln(text, "in_triage", affects=())], product=f"pkg:npm/{text}",
                  components=[{"type": "library", "name": text, "version": text}],
                  tools={"components": [{"name": text}]})
    upload(ledger, payload, workflow=text)
    doc = issue(ledger, signer, seal, tmp_path)
    assert doc.files["sbom-1.cdx.json"].read_bytes() == payload
    md = doc.files["md"].read_text()
    for raw in (r"<img", r"\[x\]\(", r"\| cell", r"`code`", r"~~del"):
        assert not re.search(r"(?<!\\)" + raw, md), raw  # every markup character arrives escaped
    html = sbom.render_html(model_of(ledger))
    assert "<img" not in html and str(escape(text)) in html  # autoescaped, shown as text
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok  # rendered, nothing fetched


def test_regenerates_byte_for_byte(ledger):
    upload(ledger, cdx(ANALYSED))
    upload(ledger, SPDX)
    a = model_of(ledger)
    cp = CheckpointRef.latest(ledger, P)
    upload(ledger, cdx([vuln("CVE-9", "resolved")]))
    ledger.checkpoint()
    b = model_of(ledger, checkpoint=cp)
    assert sbom.render_outputs(a) == sbom.render_outputs(b)
    assert json_bytes(sbom.render_vex(a)) == json_bytes(sbom.render_vex(b))
    assert len(model_of(ledger)["sboms"]) == 3


def test_reissue_supersedes_and_holds_what_it_cites(ledger, signer, seal, tmp_path):
    rec = upload(ledger, cdx(ANALYSED))
    first = issue(ledger, signer, seal, tmp_path)
    second = issue(ledger, signer, seal, tmp_path / "again")
    assert (first.version, second.version) == (1, 2) and first.doc_id != second.doc_id
    assert second.manifest["supersedes"] == first.record["attrs"]["manifest_sha256"]
    vex1 = json.loads(first.files["vex.openvex.json"].read_bytes())
    vex2 = json.loads(second.files["vex.openvex.json"].read_bytes())
    assert vex1["@id"] != vex2["@id"] and vex2["version"] == 2
    assert second.files["sbom-1.cdx.json"].read_bytes() == first.files["sbom-1.cdx.json"].read_bytes()
    for doc in (first, second):
        held = {h["seq"] for h in ledger.holds(P, holder=document_holder(doc.doc_id, doc.version))}
        assert held == {e["seq"] for e in doc.manifest["evidence"]} == {rec["seq"]}
        for e in doc.manifest["evidence"]:
            assert ledger.get(P, e["seq"])["hash"] == e["hash"]
    with pytest.raises(LedgerError, match="legal hold"):
        ledger.erase(P, rec["seq"], reason="retention", legal_basis="retention policy")
