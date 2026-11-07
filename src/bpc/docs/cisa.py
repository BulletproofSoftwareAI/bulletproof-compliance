"""The CISA Secure Software Development Attestation: a draft for signature, then the signed form.

The Common Form (CISA, version 1.0, final of 8 March 2024) asks a producer's
CEO or designee to attest to four groups of SSDF-derived practices. The tool
never answers for them. A draft quotes Section III verbatim with every box
empty and attaches an evidence annex: for each attestation item, the SSDF
tasks the form's own appendix relates it to, with what the controls found and
the ledger records behind it. Only a person can turn the draft into an
attestation: an authorised official (or an admin) other than the preparer ticks each item
in the portal, names themselves and their title, confirms they are the CEO or
a designee with authority to bind the company, and confirms with a fresh TOTP
code. That decision is an `attestation_signoff` record (human_mfa); the signed
version is a new document version that supersedes the draft and cites it. The
builder re-checks every one of those conditions from the ledger, so a signed
version cannot be produced around the portal.

OMB M-26-05 (23 January 2026) rescinded the government-wide requirement to
collect this form; agencies may still request it, so producers may complete it
voluntarily. Every version says so.

`attestation_signoff` attrs for this document: subject "cisa-attestation",
decision "signed" | "declined", doc_id and draft_manifest_sha256 of the draft
being signed, affirmed ["1", "2", "3", "4"], signer_name, signer_title,
designation "ceo-or-designee", mfa_step, and reason (when declined).
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from ..controls.engine import ControlSet
from ..core.ledger import Ledger
from . import base, conformance
from .base import CheckpointRef, DocumentError

DOC_TYPE = "cisa-ssdf-attestation"
SIGNOFF_SUBJECT = "cisa-attestation"
DESIGNATION = "ceo-or-designee"
ITEMS = ("1", "2", "3", "4")
FORM = {
    "title": "Secure Software Development Attestation Form, version 1.0",
    "issuer": "Cybersecurity and Infrastructure Security Agency (CISA)",
    "url": "https://www.cisa.gov/sites/default/files/2024-03/Self-Attestation-Common-Form-03082024-FINAL.pdf",
    "sha256": "4727826e65cea8ce347a48cb4c5e13ea98e093f880828d70954a2b4619629924",
    "date": "2024-03-08",
}
VOLUNTARY_NOTE = ("OMB M-26-05 (23 January 2026) rescinded the government-wide requirement for agencies to collect "
                  "this form. Agencies may still request it, so this attestation is provided voluntarily.")
PREAMBLE = ("On behalf of the above-specified company, I attest that, to the best of my knowledge, {producer} "
            "presently makes consistent use of the following practices, derived from the secure software "
            "development framework (SSDF), in developing the software identified in Section I:")
CLOSING = ("I further attest that the software producer will notify any agency to which it has submitted this form "
           "if and when the producer ceases to make consistent use of the practices identified above in developing "
           "the software.")
# Section III, verbatim, with the SSDF tasks the form's appendix relates to each item (US Government work).
SECTION_III: tuple[dict[str, Any], ...] = (
    {"id": "1", "text": "The software is developed and built in secure environments. Those environments are secured "
                        "by the following actions, at a minimum:",
     "eo": "4e(i)",
     "parts": (
         ("a", "Separating and protecting each environment involved in developing and building software;",
          ("PO.5.1",)),
         ("b", "Regularly logging, monitoring, and auditing trust relationships used for authorization and access: "
               "i) to any software development and build environments; and ii) among components within each "
               "environment;", ("PO.5.1",)),
         ("c", "Enforcing multi-factor authentication and conditional access across the environments relevant to "
               "developing and building software in a manner that minimizes security risk;", ("PO.5.1", "PO.5.2")),
         ("d", "Taking consistent and reasonable steps to document, as well as minimize use or inclusion of software "
               "products that create undue risk within the environments used to develop and build software;",
          ("PO.5.1",)),
         ("e", "Encrypting sensitive data, such as credentials, to the extent practicable and based on risk;",
          ("PO.5.2",)),
         ("f", "Implementing defensive cybersecurity practices, including continuous monitoring of operations and "
               "alerts and, as necessary, responding to suspected and confirmed cyber incidents;",
          ("PO.3.2", "PO.3.3", "PO.5.1", "PO.5.2")),
     ),
     "tasks": ()},
    {"id": "2", "text": "The software producer makes a good-faith effort to maintain trusted source code supply chains "
                        "by employing automated tools or comparable processes to address the security of internal "
                        "code and third-party components and manage related vulnerabilities;",
     "eo": "4e(iii)", "parts": (),
     "tasks": ("PO.1.1", "PO.3.1", "PO.3.2", "PO.5.1", "PO.5.2", "PS.1.1", "PS.2.1", "PS.3.1", "PW.4.1", "PW.4.4",
               "PW.7.1", "PW.8.1", "RV.1.1")},
    {"id": "3", "text": "The software producer maintains provenance for internal code and third-party components "
                        "incorporated into the software to the greatest extent feasible;",
     "eo": "4e(vi)", "parts": (),
     "tasks": ("PO.1.3", "PO.3.2", "PO.5.1", "PO.5.2", "PS.3.1", "PS.3.2", "PW.4.1", "PW.4.4", "RV.1.1", "RV.1.2")},
    {"id": "4", "text": "The software producer employs automated tools or comparable processes that check for security "
                        "vulnerabilities. In addition:",
     "eo": "4e(iv)",
     "parts": (
         ("a", "The software producer operates these processes on an ongoing basis and prior to product, version, "
               "or update releases;", ()),
         ("b", "The software producer has a policy or process to address discovered security vulnerabilities prior "
               "to product release; and", ()),
         ("c", "The software producer operates a vulnerability disclosure program and accepts, reviews, and "
               "addresses disclosed software vulnerabilities in a timely fashion and according to any timelines "
               "specified in the vulnerability disclosure program or applicable policies.", ()),
     ),
     "tasks": ("PO.4.1", "PO.4.2", "PS.1.1", "PW.2.1", "PW.4.4", "PW.5.1", "PW.6.1", "PW.6.2", "PW.7.1", "PW.7.2",
               "PW.8.2", "PW.9.1", "PW.9.2", "RV.1.1", "RV.1.2", "RV.1.3", "RV.2.1", "RV.2.2", "RV.3.3")},
)
PRODUCER_FIELDS = ("company", "address", "website", "contact_name", "contact_title", "contact_email")


def item_tasks(item: dict[str, Any]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for t in (*item["tasks"], *(t for _, _, tasks in item["parts"] for t in tasks)):
        seen[t] = None
    return tuple(seen)


def check_subject(subject: dict[str, Any]) -> tuple[str, str]:
    software, version = subject.get("software"), subject.get("version")
    if set(subject) != {"software", "version"} or not isinstance(software, str) or not isinstance(version, str) \
            or not 0 < len(software.strip()) <= 200 or not 0 < len(version.strip()) <= 100:
        raise DocumentError("the attestation needs the software name (1-200 characters) and version (1-100)")
    return software, version


def check_producer(producer: dict[str, Any] | None) -> dict[str, str]:
    if not isinstance(producer, dict) or set(producer) != set(PRODUCER_FIELDS):
        raise DocumentError(f"producer details need exactly: {', '.join(PRODUCER_FIELDS)}")
    out = {}
    for k in PRODUCER_FIELDS:
        v = producer[k]
        if not isinstance(v, str) or not 0 < len(v.strip()) <= 300:
            raise DocumentError(f"producer {k} is required (up to 300 characters)")
        out[k] = " ".join(v.split())
    return out


def _versions(ledger: Ledger, project: str, subject: dict[str, Any], upto: int) -> list[dict[str, Any]]:
    return [r for r in ledger.records(project) if r["seq"] <= upto and r["type"] == "document.issued"
            and r["attrs"].get("doc_type") == DOC_TYPE and r["attrs"].get("subject") == subject]


def find_signoff(ledger: Ledger, project: str, draft: dict[str, Any], upto: int) -> dict[str, Any] | None:
    """The valid signature of `draft` (a document.issued record), if any, judged only from the ledger."""
    preparer = ledger.actor_identity(draft["actor_ref"]) if draft["actor_ref"] else None
    for r in ledger.records(project):
        a = r["attrs"]
        if r["seq"] > upto or r["seq"] <= draft["seq"] or r["type"] != "attestation_signoff":
            continue
        if r["assurance"] != "human_mfa" or a.get("subject") != SIGNOFF_SUBJECT or a.get("decision") != "signed":
            continue
        if a.get("doc_id") != draft["attrs"]["doc_id"] or \
                a.get("draft_manifest_sha256") != draft["attrs"]["manifest_sha256"]:
            continue
        signer = ledger.actor_identity(r["actor_ref"]) if r["actor_ref"] else None
        if signer is None or preparer is None or signer.strip().lower() == preparer.strip().lower():
            continue
        if sorted(a.get("affirmed") or []) != list(ITEMS) or a.get("designation") != DESIGNATION:
            continue
        if not all(isinstance(a.get(k), str) and a[k].strip() for k in ("signer_name", "signer_title")):
            continue
        return r
    return None


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                controls: ControlSet | None = None, project_name: str | None = None,
                producer: dict[str, Any] | None = None) -> dict[str, Any]:
    software, sw_version = check_subject(subject)
    prior = _versions(ledger, project, subject, checkpoint.size)
    previous = prior[-1] if prior else None
    if previous is not None and previous["attrs"]["manifest_sha256"] != supersedes:  # pragma: no cover
        raise DocumentError("the previous version does not match the one this version supersedes")
    signoff = None
    if previous is not None and previous["attrs"].get("state") == "draft":
        signoff = find_signoff(ledger, project, previous, checkpoint.size)
    if producer is None:
        if previous is None:
            raise DocumentError("the first draft needs the producer details for Sections I and II")
        producer = previous["attrs"]["producer"]
    producer = check_producer(producer)
    state = "signed" if signoff is not None else "draft"
    attestation_type = "Revised Attestation" if any(r["attrs"].get("state") == "signed" for r in prior) \
        else "New Attestation"

    ssdf = conformance.build_model(ledger, project=project, subject={"framework": "nist-ssdf-1.1"},
                                   checkpoint=checkpoint, org_checkpoint=org_checkpoint, org_name=org_name,
                                   version=1, supersedes=None, controls=controls, project_name=project_name)
    rows = {r["id"]: r for g in ssdf["groups"] for r in g["requirements"]}
    evidence = {(e["project"], e["seq"]): e for e in ssdf["evidence"]}
    items = []
    for it in SECTION_III:
        tasks = [{"id": t, "status": rows[t]["status"], "text": rows[t]["text"],
                  "controls": rows[t]["controls"]} for t in item_tasks(it)]
        counts = Counter(t["status"] for t in tasks)
        items.append({"id": it["id"], "text": it["text"], "eo": it["eo"],
                      "parts": [{"id": pid, "text": text, "tasks": list(ts)} for pid, text, ts in it["parts"]],
                      "tasks": tasks, "counts": [(s, counts[s]) for s in conformance.STATUSES if counts[s]],
                      "gaps": [t["id"] for t in tasks if t["status"] in ("gap", "attention")],
                      "affirmed": state == "signed"})
    signature = None
    if signoff is not None:
        evidence[(project, signoff["seq"])] = base.cite(signoff)
        a = signoff["attrs"]
        signature = {"name": a["signer_name"].strip(), "title": a["signer_title"].strip(),
                     "date": signoff["received_ts"][:10], "ref": base.ref(project, signoff["seq"], project),
                     "mfa_step": a.get("mfa_step"), "draft_doc_id": a["doc_id"],
                     "draft_manifest_sha256": a["draft_manifest_sha256"]}
    draft_preparer = None
    if previous is not None and state == "signed" and previous["actor_ref"]:
        draft_preparer = ledger.actor_identity(previous["actor_ref"])

    title = f"Secure Software Development Attestation: {software} {sw_version}"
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
        "label": ("Signed attestation. The evidence annex is a management self-assessment from the evidence ledger."
                  if state == "signed" else
                  "DRAFT for signature. Not an attestation until the CEO or a designee signs it."),
        "state": state,
        "form": FORM,
        "voluntary_note": VOLUNTARY_NOTE,
        "preamble": PREAMBLE.format(producer=producer["company"]),
        "closing": CLOSING,
        "attestation_type": attestation_type,
        "software": software,
        "software_version": sw_version,
        "producer": producer,
        "attestation": items,
        "signature": signature,
        "preparer": draft_preparer,
        "status_text": conformance.STATUS_TEXT,
        "controls_version": ssdf["controls_version"],
        "catalogs": ssdf["catalogs"],
        "evidence": sorted(evidence.values(), key=lambda e: (e["project"] != project, e["project"], e["seq"])),
        "checks_summary": {"state": state, **{f"item-{i['id']}": ", ".join(f"{s} {n}" for s, n in i["counts"])
                                              for i in items}},
        "record_attrs": {"state": state, "producer": producer,
                         **({"signer": {k: signature[k] for k in ("name", "title", "date")}} if signature else {})},
    }


def seal_reason(model: dict[str, Any]) -> str:
    if model["state"] == "signed":
        s = model["signature"]
        return (f"Attestation signed by {s['name']}, {s['title']} (CEO or designee) on {s['date']}; "
                f"sealed by {model['org']} bpcd")
    return f"Draft for signature, not an attestation; sealed by {model['org']} bpcd"


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("cisa.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("cisa.html.j2", model)
