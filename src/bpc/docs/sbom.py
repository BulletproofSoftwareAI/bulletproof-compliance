"""The SBOM/VEX bundle for one commit: CI-uploaded SBOMs passed through as-is, plus VEX restated from them.

An auditor or a customer asking for the SBOM of a release wants the file the
build produced, not this tool's re-rendering of it. So the bundle:

- takes only `sbom` records at `ci_verified` assurance, whose GitHub Actions
  OIDC claims (attrs.ci, set by bpcd from the signed token, never by the
  caller) name the requested repository and commit. An agent or developer
  "declaring" an SBOM is never SBOM evidence;
- passes every uploaded file through byte for byte as its own output, so the
  manifest's sha256 for that output is the sha256 of what CI uploaded. CycloneDX
  JSON and SPDX JSON are recognised and summarised; anything else is still
  passed through, labelled unknown. A payload that was erased is reported as
  erased, with the erasure record cited, never reconstructed;
- writes an OpenVEX v0.2.0 document only from CycloneDX `vulnerabilities[]`
  entries that carry an `analysis.state`. Every statement restates the
  supplier's own analysis; nothing is inferred from component lists, and with
  no analysis there is no VEX output at all.

Every value read from an SBOM is untrusted: the summary escapes it for
Markdown, and Jinja autoescapes it for HTML.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from ..core.canonical import canonical_bytes
from ..core.ledger import Ledger, LedgerError
from ..core.signing import Signer
from . import base
from .base import CheckpointRef, DocumentError
from .issue import DocumentKind, IssuedDocument, Seal, issue_document

DOC_TYPE = "sbom-vex-bundle"
OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
VEX_OUTPUT = "vex.openvex.json"
MAX_SBOMS = 32  # document.issued attrs (outputs + checks) must stay within the ledger's 8 KiB attrs limit
MAX_LISTED = 50  # top-level components listed per SBOM in the summary; the true count is always shown
MAX_TEXT = 200  # display length for one untrusted value in the summary (the pass-through file is untouched)

_REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
_SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_VERSION_RE = re.compile(r"[0-9A-Za-z.\-]{1,16}")
EXTENSIONS = {"cyclonedx": "cdx.json", "spdx": "spdx.json", "unknown": "bin"}
FORMAT_NAMES = {"cyclonedx": "CycloneDX JSON", "spdx": "SPDX JSON", "unknown": "unknown format"}

# CycloneDX analysis.state -> OpenVEX status.
CDX_STATE = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "exploitable": "affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "in_triage": "under_investigation",
}
# CycloneDX analysis.justification -> OpenVEX justification, only where the meaning is the same.
# The others (requires_configuration, requires_dependency, requires_environment, protected_at_perimeter,
# protected_by_mitigating_control) have no exact OpenVEX equivalent; they are carried verbatim in
# impact_statement instead of being forced into a category the supplier did not choose.
CDX_JUSTIFICATION = {
    "code_not_present": "vulnerable_code_not_present",
    "code_not_reachable": "vulnerable_code_not_in_execute_path",
    "protected_by_compiler": "inline_mitigations_already_exist",
    "protected_at_runtime": "inline_mitigations_already_exist",
}


def check_subject(subject: dict[str, Any]) -> tuple[str, str]:
    repo, sha = subject.get("repo"), subject.get("sha")
    if set(subject) != {"repo", "sha"} or not isinstance(repo, str) or not _REPO_RE.fullmatch(repo):
        raise DocumentError("the subject needs repo as owner/name")
    if not isinstance(sha, str) or not _SHA_RE.fullmatch(sha):
        raise DocumentError("the subject needs sha as a full lower-case commit hash")
    return repo, sha


def stem(subject: dict[str, Any]) -> str:
    return f"{subject['repo'].replace('/', '_')}-{subject['sha'][:12]}-sbom"


# ── reading untrusted SBOMs ──────────────────────────────────────────────────


def _text(value: Any) -> str | None:
    """A non-empty string from the SBOM, or None. Numbers and other types are not names.

    JSON may carry unpaired surrogates (`"\\ud800"`), which cannot be written as UTF-8; they are shown as
    the escape text rather than dropped, so the value stays visibly what was uploaded.
    """
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return value.encode("utf-8", "backslashreplace").decode("utf-8")
    return value


def _clip(value: str | None) -> str | None:
    return None if value is None else (value if len(value) <= MAX_TEXT else value[:MAX_TEXT] + "…")


def _version_label(value: Any) -> str | None:
    """A spec version safe to put in the manifest's checks (it comes from the uploaded file)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    return value if isinstance(value, str) and _VERSION_RE.fullmatch(value) else None


def _dicts(value: Any) -> list[dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _parse(payload: bytes) -> Any:
    try:
        return json.loads(payload)
    except (ValueError, RecursionError):  # not JSON, not UTF-8, or nested past the parser's limit
        return None


def detect(doc: Any) -> str:
    if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX" and "specVersion" in doc:
        return "cyclonedx"
    if isinstance(doc, dict) and isinstance(doc.get("spdxVersion"), str):
        return "spdx"
    return "unknown"


def _count_cdx_components(doc: dict[str, Any]) -> int:
    """Every component, nested ones included; iterative so a deep file cannot exhaust the stack."""
    n, stack = 0, [doc.get("components")]
    while stack:
        for c in _dicts(stack.pop()):
            n += 1
            stack.append(c.get("components"))
    return n


def _cdx_tools(doc: dict[str, Any]) -> list[str]:
    tools = doc.get("metadata", {}).get("tools") if isinstance(doc.get("metadata"), dict) else None
    entries = _dicts(tools)  # CycloneDX 1.4: a list of tools
    if isinstance(tools, dict):  # 1.5 and later: {components: [...], services: [...]}
        entries = _dicts(tools.get("components")) + _dicts(tools.get("services"))
    out = []
    for t in entries:
        name = " ".join(x for x in (_text(t.get("vendor")) or _text(t.get("group")), _text(t.get("name")),
                                   _text(t.get("version"))) if x)
        if name:
            out.append(name)
    return out


def _summarise(fmt: str, doc: Any) -> dict[str, Any]:
    if fmt == "cyclonedx":
        top = [{"name": _text(c.get("name")), "version": _text(c.get("version"))}
               for c in _dicts(doc.get("components"))]
        return {"spec_version": _version_label(doc.get("specVersion")), "tools": _cdx_tools(doc),
                "component_count": _count_cdx_components(doc), "top": top}
    if fmt == "spdx":
        info = doc.get("creationInfo") if isinstance(doc.get("creationInfo"), dict) else {}
        creators = [t for t in map(_text, info["creators"]) if t] if isinstance(info.get("creators"), list) else []
        tools = [c.split(":", 1)[1].strip() for c in creators if c.startswith("Tool:")] or creators
        packages = _dicts(doc.get("packages"))
        version = doc["spdxVersion"].removeprefix("SPDX-")
        return {"spec_version": _version_label(version), "tools": [t for t in tools if t],
                "component_count": len(packages),
                "top": [{"name": _text(p.get("name")), "version": _text(p.get("versionInfo"))} for p in packages]}
    return {"spec_version": None, "tools": [], "component_count": None, "top": []}


# ── VEX ──────────────────────────────────────────────────────────────────────


def _identifiers(component: dict[str, Any]) -> dict[str, str] | None:
    purl, cpe = _text(component.get("purl")), _text(component.get("cpe"))
    if purl and purl.startswith("pkg:"):
        return {"purl": purl}
    if cpe and cpe.startswith("cpe:2.3:"):
        return {"cpe23": cpe}
    if cpe and cpe.startswith("cpe:/"):
        return {"cpe22": cpe}
    return None


def _bom_refs(doc: dict[str, Any]) -> dict[str, dict[str, str]]:
    """bom-ref -> identifiers for every component that has a purl or CPE."""
    out: dict[str, dict[str, str]] = {}
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    stack: list[Any] = [[meta.get("component")], doc.get("components")]
    while stack:
        for c in _dicts(stack.pop()):
            ref, ids = _text(c.get("bom-ref")), _identifiers(c)
            if ref and ids:
                out.setdefault(ref, ids)
            stack.append(c.get("components"))
    return out


def _product(doc: dict[str, Any], vuln: dict[str, Any]) -> list[dict[str, Any]] | None:
    """The products a statement applies to: the SBOM's own subject, with the affected components under it."""
    refs = _bom_refs(doc)
    subs: list[dict[str, str]] = []
    for a in _dicts(vuln.get("affects")):
        ref = _text(a.get("ref"))
        ids = refs.get(ref) if ref else None
        if ids is None and ref and ref.startswith("pkg:"):
            ids = {"purl": ref}
        if ids is not None and ids not in subs:
            subs.append(ids)
    subcomponents = [{"identifiers": s} for s in subs]
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    main = _identifiers(meta["component"]) if isinstance(meta.get("component"), dict) else None
    if main is not None:
        return [{"identifiers": main, **({"subcomponents": subcomponents} if subcomponents else {})}]
    return subcomponents or None


def _statement(doc: dict[str, Any], vuln: dict[str, Any], *, label: str,
               ref: str) -> tuple[dict[str, Any] | None, str | None]:
    """One OpenVEX statement restating one CycloneDX analysis, or the reason none can be made."""
    name = _text(vuln.get("id"))
    analysis = vuln.get("analysis") if isinstance(vuln.get("analysis"), dict) else {}
    state = analysis.get("state")
    if name is None:
        return None, "a vulnerability entry has no id"
    if state is None:
        return None, None  # listed without analysis: not a VEX claim, and not an error
    if not isinstance(state, str) or state not in CDX_STATE:
        return None, f"{name}: analysis state {str(state)[:40]!r} is not a CycloneDX state"
    products = _product(doc, vuln)
    if products is None:
        return None, (f"{name}: no product identifier (no purl or CPE on metadata.component or the "
                      "affected components)")

    vulnerability: dict[str, Any] = {"name": name}
    description = _text(vuln.get("description"))
    if description:
        vulnerability["description"] = description
    aliases = []
    for r in _dicts(vuln.get("references")):
        alias = _text(r.get("id"))
        if alias and alias != name and alias not in aliases:
            aliases.append(alias)
    if aliases:
        vulnerability["aliases"] = aliases

    status = CDX_STATE[state]
    detail = _text(analysis.get("detail"))
    cdx_just = _text(analysis.get("justification"))
    st: dict[str, Any] = {"vulnerability": vulnerability, "products": products, "status": status}
    notes = f"Restated from the CycloneDX analysis in {label} (ledger record {ref}), state {state}."
    if status == "not_affected":
        parts = []
        if state == "false_positive":
            parts.append("The CycloneDX analysis marks this a false positive.")
        if cdx_just in CDX_JUSTIFICATION:
            st["justification"] = CDX_JUSTIFICATION[cdx_just]
        elif cdx_just:
            parts.append(f"CycloneDX justification: {cdx_just}.")
        if detail:
            parts.append(detail)
        if not parts and "justification" not in st:
            parts.append("The CycloneDX analysis gives no justification or detail.")
        if parts:
            st["impact_statement"] = " ".join(parts)
    elif status == "affected":
        parts = []
        responses = [r for r in map(_text, analysis["response"]) if r] \
            if isinstance(analysis.get("response"), list) else []
        if responses:
            parts.append(f"CycloneDX response: {', '.join(responses)}.")
        for key in ("recommendation", "workaround"):
            text = _text(vuln.get(key))
            if text:
                parts.append(f"{key.capitalize()}: {text}")
        st["action_statement"] = " ".join(parts) or "The CycloneDX analysis gives no response or recommendation."
        if detail:
            notes += f" Detail: {detail}"
    elif detail:
        notes += f" Detail: {detail}"
    st["status_notes"] = notes
    return st, None


def render_vex(model: dict[str, Any]) -> dict[str, Any] | None:
    """The OpenVEX v0.2.0 document, or None when no SBOM supplied any vulnerability analysis."""
    if not model["vex"]["statements"]:
        return None
    vex_id = base.doc_uuid(model["origin"], model["project"], DOC_TYPE, model["subject"], model["version"], "openvex")
    return {
        "@context": OPENVEX_CONTEXT,
        "@id": f"urn:uuid:{vex_id}",
        "author": model["org"] or model["project"],
        "role": "Document issuer, restating supplier analysis from CI-uploaded CycloneDX SBOMs",
        "timestamp": model["generated_at"],
        "version": model["version"],
        "tooling": "bulletproof-compliance sbom-vex-bundle",
        "statements": [s["statement"] for s in model["vex"]["statements"]],
    }


# ── model ────────────────────────────────────────────────────────────────────


def build_model(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                org_checkpoint: CheckpointRef | None, org_name: str, version: int, supersedes: str | None,
                project_name: str | None = None) -> dict[str, Any]:
    repo, sha = check_subject(subject)
    recs = [r for r in ledger.records(project) if r["seq"] <= checkpoint.size]
    uploads = [r for r in recs if r["type"] == "sbom" and r["assurance"] == "ci_verified"
               and isinstance(r["attrs"].get("ci"), dict)
               and r["attrs"]["ci"].get("repository") == repo and r["attrs"]["ci"].get("sha") == sha]
    if not uploads:
        raise DocumentError(f"no CI-verified SBOM was uploaded for {repo} at {sha} by ledger checkpoint "
                            f"{checkpoint.size}")
    if len(uploads) > MAX_SBOMS:
        raise DocumentError(f"{len(uploads)} SBOMs were uploaded for this commit; a bundle holds at most "
                            f"{MAX_SBOMS}")
    erasures = {r["attrs"].get("target_seq"): r for r in recs if r["type"] == "erasure"}
    evidence: dict[int, dict[str, Any]] = {}

    def use(rec: dict[str, Any]) -> str:
        evidence[rec["seq"]] = base.cite(rec)
        return base.ref(project, rec["seq"], project)

    sboms: list[dict[str, Any]] = []
    passthrough: dict[str, bytes] = {}
    statements: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    skipped: list[str] = []
    with_state = 0
    for i, rec in enumerate(uploads, start=1):
        label = f"sbom-{i}"
        ci = rec["attrs"]["ci"]
        row: dict[str, Any] = {"label": label, "ref": use(rec), "workflow_ref": ci.get("workflow_ref"),
                               "run_id": ci.get("run_id"), "received_ts": rec["received_ts"], "output": None,
                               "sha256": None, "size": None, "format": None, "format_name": None,
                               "spec_version": None, "tools": [], "component_count": None, "top": [],
                               "vulnerabilities": 0, "analysed": 0, "erasure_ref": None}
        try:
            payload = ledger.read_payload(project, rec["seq"])
        except LedgerError as exc:
            raise DocumentError(f"{label} (ledger record {rec['seq']}): {exc}") from exc
        if payload is None:
            row["status"] = "erased" if rec["payload_ref"] is not None else "missing"
            if rec["seq"] in erasures:
                row["erasure_ref"] = use(erasures[rec["seq"]])
            sboms.append(row)
            continue
        doc = _parse(payload)
        fmt = detect(doc)
        row.update(status="present", format=fmt, format_name=FORMAT_NAMES[fmt],
                   output=f"{label}.{EXTENSIONS[fmt]}", sha256=hashlib.sha256(payload).hexdigest(),
                   size=len(payload), **_summarise(fmt, doc))
        row["tools"] = [_clip(t) for t in row["tools"]]
        row["top"] = [{"name": _clip(c["name"]), "version": _clip(c["version"])} for c in row["top"]]
        passthrough[row["output"]] = payload
        if fmt == "cyclonedx":
            vulns = _dicts(doc.get("vulnerabilities"))
            row["vulnerabilities"] = len(vulns)
            for v in vulns:
                if isinstance(v.get("analysis"), dict) and v["analysis"].get("state") is not None:
                    with_state += 1
                st, why = _statement(doc, v, label=label, ref=row["ref"])
                if why:
                    skipped.append(f"{label}: {why}")
                if st is None:
                    continue
                row["analysed"] += 1
                key = canonical_bytes(st)
                if key in seen:
                    continue
                seen.add(key)
                product = next(iter(st["products"][0]["identifiers"].values()))
                statements.append({"sbom": label, "ref": row["ref"], "statement": st,
                                   "vuln": _clip(st["vulnerability"]["name"]), "product": _clip(product)})
        sboms.append(row)

    title = f"SBOM and VEX bundle: {repo} at {sha[:12]}"
    checks = {s["label"]: (f"{s['format']}-{s['spec_version']}" if s["format"] in ("cyclonedx", "spdx")
                           and s["spec_version"] else s["format"] or s["status"]) for s in sboms}
    checks["vex-statements"] = str(len(statements))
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
        "subject": {"repo": repo, "sha": sha},
        "sboms": sboms,
        "passthrough": passthrough,
        "max_listed": MAX_LISTED,
        "vex": {"statements": statements, "skipped": skipped, "output": VEX_OUTPUT if statements else None,
                "listed": sum(s["vulnerabilities"] for s in sboms), "with_state": with_state},
        "evidence": [evidence[s] for s in sorted(evidence)],
        "checks_summary": checks,
    }


# ── renderers ────────────────────────────────────────────────────────────────


def render_markdown(model: dict[str, Any]) -> str:
    return base.render_markdown("sbom.md.j2", model)


def render_html(model: dict[str, Any]) -> str:
    return base.render_html("sbom.html.j2", model)


def render_outputs(model: dict[str, Any]) -> dict[str, bytes]:
    """Every output except the PDF: the summary, each uploaded SBOM unchanged, and the VEX document if any."""
    out: dict[str, bytes] = {"md": render_markdown(model).encode("utf-8"), **model["passthrough"]}
    vex = render_vex(model)
    if vex is not None:
        out[VEX_OUTPUT] = base.json_bytes(vex)
    return out


def sbom_bundle_kind(*, project_name: str | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return build_model(ledger, project_name=project_name, **kw)

    return DocumentKind(DOC_TYPE, build, render_outputs, render_html, stem)


SBOM_BUNDLE_KIND = sbom_bundle_kind()


def issue_sbom_bundle(
    ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, repo: str, sha: str,
    org_name: str, project_name: str | None = None, issued_by: str = "bpcd",
) -> IssuedDocument:
    """Issue the SBOM/VEX bundle for one commit from the CI-verified SBOMs uploaded for it."""
    subject = {"repo": repo, "sha": sha}
    check_subject(subject)
    return issue_document(ledger, sbom_bundle_kind(project_name=project_name), signer=signer, seal=seal,
                          docs_dir=docs_dir, project=project, subject=subject, org_name=org_name,
                          issued_by=issued_by)
