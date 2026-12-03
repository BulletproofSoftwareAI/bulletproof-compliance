"""Issuing a document: render, seal, sign a manifest, record it, hold its evidence.

An issued document never changes. Its manifest (DSSE-signed with the ledger
key) names the checkpoint the evidence came from, every cited record by hash,
and the SHA-256 of every output file. Issuing appends a `document.issued`
record carrying the manifest, and puts each cited record under legal hold so
retention cannot erase evidence a document relies on. Re-issuing produces a
new version that names the manifest it supersedes.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Callable
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from ..controls.engine import ORG_PROJECT, ControlSet
from ..controls.frameworks import FRAMEWORKS
from ..core.canonical import canonical_bytes
from ..core.ledger import Ledger
from ..core.signing import (
    Signer,
    UnsafeNameError,
    child_path,
    directory_problem,
    dsse_sign,
    ensure_directories,
    ensure_directory,
)
from ..server.trust import CREDENTIALS, authorise
from . import changepack, cisa, conformance, provenance
from .base import OSCAL_VERSION, SELF_ASSESSMENT, CheckpointRef, DocumentError, json_bytes
from .pdf import render_pdf, seal_pdf

MANIFEST_TYPE = "application/vnd.bpc.document-manifest.v1+json"
ISSUED_TYPE = "document.issued"


def generator_version() -> str:
    try:
        return version("bulletproof-compliance")
    except PackageNotFoundError:  # pragma: no cover - running from a source tree
        return "0+source"


@dataclass(frozen=True)
class Seal:
    key_path: Path
    cert_path: Path


@dataclass(frozen=True)
class IssuedDocument:
    doc_id: str
    version: int
    directory: Path
    manifest: dict[str, Any]
    envelope: dict[str, Any]
    record: dict[str, Any]
    files: dict[str, Path]


def document_holder(doc_id: str, version: int) -> str:
    """The legal-hold holder for one issued document version: each version holds its own citations."""
    return f"doc:{doc_id}:v{version}"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def previous_versions(ledger: Ledger, project: str, doc_type: str, subject: dict[str, Any]) -> list[dict[str, Any]]:
    return [r for r in ledger.records(project) if r["type"] == ISSUED_TYPE
            and r["attrs"].get("doc_type") == doc_type and r["attrs"].get("subject") == subject]


def issued_documents(ledger: Ledger, project: str) -> list[dict[str, Any]]:
    """Every document.issued record for a project, oldest first."""
    return [r for r in ledger.records(project) if r["type"] == ISSUED_TYPE]


def output_path(docs_dir: Path, project: str, attrs: dict[str, Any], name: str) -> Path:
    """Where an issued document's output (md, oscal.json, pdf, manifest, ...) is stored: always
    docs_dir/project/doc_type/doc_id/file, each of them one plain name (signing.child_path), so neither a
    request nor a stored record can point it at another project's documents or outside docs_dir."""
    stem = attrs.get("stem") or f"{attrs['subject']['repo'].replace('/', '_')}-pr{attrs['subject']['pr']}"
    filename = f"{stem}.manifest.dsse.json" if name == "manifest" else f"{stem}.{name}"
    try:
        return child_path(docs_dir, project, attrs["doc_type"], attrs["doc_id"], filename)
    except UnsafeNameError as exc:
        raise DocumentError(f"refusing the document path: {exc}") from None


def stored_output(docs_dir: Path, project: str, attrs: dict[str, Any], name: str) -> Path | None:
    """The stored output file (output_path), or None unless every directory from docs_dir down to it passes
    the directory rule (signing.directory_problem) and the file itself is a regular file, judged with lstat:
    a link planted in its place is never served, nor a name that would leave its document's directory."""
    base = Path(os.path.abspath(docs_dir))
    try:
        path = output_path(base, project, attrs, name)
    except DocumentError:
        return None
    parts = path.parent.relative_to(base).parts
    for depth in range(len(parts) + 1):  # docs_dir itself, then each level down to the document's directory
        directory = base.joinpath(*parts[:depth])
        if directory_problem(directory) or not directory.is_dir():
            return None
    try:
        return path if stat.S_ISREG(os.lstat(path).st_mode) else None
    except FileNotFoundError:
        return None


def _write_once(path: Path, data: bytes) -> None:
    """A new file (O_EXCL: never through a link, never over a file), read only and owner only whatever the
    umask: a document can hold what the evidence holds."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "wb") as fh:
        os.fchmod(fh.fileno(), 0o400)
        fh.write(data)


@dataclass(frozen=True)
class DocumentKind:
    """One document type: how to build its model and render its outputs.

    `build` receives the ledger, project, subject, checkpoint, org_checkpoint,
    org_name, version and supersedes as keywords (plus any extra parameters) and
    returns a model with at least doc_id, title, evidence (cited records) and
    checks_summary (a flat map of what was judged to the outcome). `outputs`
    returns every file except the PDF, which is rendered from `html` and sealed.
    """

    doc_type: str
    build: Callable[..., dict[str, Any]]
    outputs: Callable[[dict[str, Any]], dict[str, bytes]]
    html: Callable[[dict[str, Any]], str]
    stem: Callable[[dict[str, Any]], str]
    reason: Callable[[dict[str, Any]], str] | None = None  # the PDF seal's /Reason; a default when None


def _manifest_cite(e: dict[str, Any], project: str) -> dict[str, Any]:
    home = e.get("project", project)
    return {"seq": e["seq"], "hash": e["hash"], **({"project": home} if home != project else {})}


def issue_document(
    ledger: Ledger, kind: DocumentKind, *, signer: Signer, seal: Seal, docs_dir: Path, project: str,
    subject: dict[str, Any], org_name: str, issued_by: str = "bpcd", params: dict[str, Any] | None = None,
) -> IssuedDocument:
    ledger.checkpoint()
    cp = CheckpointRef.latest(ledger, project)
    org_cp = CheckpointRef.latest_or_none(ledger, ORG_PROJECT) if project != ORG_PROJECT else None
    prior = previous_versions(ledger, project, kind.doc_type, subject)
    ver = len(prior) + 1
    supersedes = prior[-1]["attrs"]["manifest_sha256"] if prior else None

    model = kind.build(ledger, project=project, subject=subject, checkpoint=cp, org_checkpoint=org_cp,
                       org_name=org_name, version=ver, supersedes=supersedes, **(params or {}))
    outputs = dict(kind.outputs(model))
    reason = kind.reason(model) if kind.reason else f"Issued by {org_name} bpcd: {kind.doc_type} {model['doc_id']} v{ver}"
    outputs["pdf"] = seal_pdf(render_pdf(kind.html(model)), key_path=seal.key_path, cert_path=seal.cert_path,
                              reason=reason, signer_name=org_name)

    evidence = [_manifest_cite(e, project) for e in model["evidence"]]
    manifest: dict[str, Any] = {
        "_type": "bpc.document.manifest.v1",
        "doc_type": kind.doc_type,
        "doc_id": model["doc_id"],
        "version": ver,
        "supersedes": supersedes,
        "project": project,
        "subject": subject,
        "origin": ledger.origin,
        "generator_version": generator_version(),
        "checkpoint": cp.to_dict(),
        "evidence": evidence,
        "outputs": {name: _sha256(data) for name, data in outputs.items()},
        "checks": model["checks_summary"],
        "label": model.get("label", SELF_ASSESSMENT),
    }
    if "oscal.json" in outputs:
        manifest["oscal_version"] = OSCAL_VERSION
    if any("project" in e for e in evidence):
        if org_cp is None:  # pragma: no cover - cited org records imply an org checkpoint
            raise DocumentError("the document cites organisation records but there is no organisation checkpoint")
        manifest["org_checkpoint"] = org_cp.to_dict()
    for key in ("controls_version", "catalogs"):
        if key in model:
            manifest[key] = model[key]
    manifest_bytes = canonical_bytes(manifest)
    envelope = dsse_sign([signer], MANIFEST_TYPE, manifest_bytes)
    manifest_sha = _sha256(manifest_bytes)

    stem = kind.stem(subject)
    attrs = {"doc_type": kind.doc_type, "doc_id": model["doc_id"], "version": ver, "subject": subject,
             "manifest_sha256": manifest_sha, "supersedes": supersedes, "checkpoint_size": cp.size,
             "outputs": manifest["outputs"], "evidence_count": len(evidence), "checks": manifest["checks"],
             "stem": stem, "title": model["title"][:200]}
    extra = model.get("record_attrs", {})
    if set(extra) & set(attrs):  # pragma: no cover - a kind may add attributes, never replace them
        raise DocumentError(f"record_attrs may not replace {sorted(set(extra) & set(attrs))}")
    attrs.update(extra)
    directory = output_path(docs_dir, project, attrs, "manifest").parent
    # Every level from docs_dir down is a real directory of bpcd's user that only it can write, created
    # without following a link: a planted link would put the documents (and later reads) elsewhere.
    Path(docs_dir).parent.mkdir(parents=True, exist_ok=True)
    ensure_directory(docs_dir, mode=0o700)
    ensure_directories(docs_dir, *directory.relative_to(os.path.abspath(docs_dir)).parts, mode=0o700)
    files: dict[str, Path] = {}
    for name, data in outputs.items():
        files[name] = output_path(docs_dir, project, attrs, name)
        _write_once(files[name], data)
    files["manifest"] = output_path(docs_dir, project, attrs, "manifest")
    _write_once(files["manifest"], json.dumps(envelope, indent=2, sort_keys=True).encode() + b"\n")

    res = ledger.append(
        project, type=ISSUED_TYPE, actor=issued_by, actor_kind=CREDENTIALS["bpcd"].actor_kind,
        assurance=authorise("bpcd", ISSUED_TYPE), idempotency_key=f"doc:{model['doc_id']}",
        attrs=attrs, payload=json.dumps(envelope, sort_keys=True).encode(),
    )
    holder = document_holder(model["doc_id"], ver)
    for e in evidence:
        ledger.place_hold(e.get("project", project), e["seq"], holder=holder,
                          reason=f"cited by {model['doc_id']} v{ver}")
    return IssuedDocument(model["doc_id"], ver, directory, manifest, envelope, res.record, files)


def _provenance_build(ledger: Ledger, *, project: str, subject: dict[str, Any], checkpoint: CheckpointRef,
                      org_checkpoint: CheckpointRef | None, org_name: str, version: int,
                      supersedes: str | None) -> dict[str, Any]:
    model = provenance.build_model(ledger, project=project, repo=subject["repo"], pr=subject["pr"],
                                   checkpoint=checkpoint, org_name=org_name, version=version, supersedes=supersedes)
    return {**model, "checks_summary": {c["id"]: c["state"] for c in model["checks"]}}


AI_PROVENANCE = DocumentKind(
    provenance.DOC_TYPE, _provenance_build,
    lambda m: {"md": provenance.render_markdown(m).encode("utf-8"),
               "oscal.json": provenance.oscal_bytes(provenance.render_oscal(m))},
    provenance.render_html,
    lambda s: f"{s['repo'].replace('/', '_')}-pr{s['pr']}",
)


def issue_ai_provenance(
    ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, repo: str, pr: int,
    org_name: str, issued_by: str = "bpcd",
) -> IssuedDocument:
    return issue_document(ledger, AI_PROVENANCE, signer=signer, seal=seal, docs_dir=docs_dir, project=project,
                          subject={"repo": repo, "pr": pr}, org_name=org_name, issued_by=issued_by)


def conformance_kind(framework: str, *, controls: ControlSet | None = None,
                     project_name: str | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return conformance.build_model(ledger, controls=controls, project_name=project_name, **kw)

    return DocumentKind(
        conformance.doc_type(framework), build,
        lambda m: {"md": conformance.render_markdown(m).encode("utf-8"),
                   "oscal.json": json_bytes(conformance.render_oscal(m))},
        conformance.render_html,
        lambda s: f"{s['framework']}-conformance",
    )


def issue_conformance(
    ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, framework: str, org_name: str,
    controls: ControlSet | None = None, project_name: str | None = None, issued_by: str = "bpcd",
) -> IssuedDocument:
    """Issue a conformance report for one framework, judged at a fresh checkpoint."""
    if framework not in FRAMEWORKS:
        raise DocumentError(f"unknown framework {framework!r}; one of {', '.join(sorted(FRAMEWORKS))}")
    return issue_document(ledger, conformance_kind(framework, controls=controls, project_name=project_name),
                          signer=signer, seal=seal, docs_dir=docs_dir, project=project,
                          subject={"framework": framework}, org_name=org_name, issued_by=issued_by)


def change_pack_kind(*, controls: ControlSet | None = None, project_name: str | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return changepack.build_model(ledger, controls=controls, project_name=project_name, **kw)

    return DocumentKind(
        changepack.DOC_TYPE, build,
        lambda m: {"md": changepack.render_markdown(m).encode("utf-8"),
                   "oscal.json": json_bytes(changepack.render_oscal(m))},
        changepack.render_html, changepack.stem,
    )


def issue_change_pack(
    ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, start: str, end: str,
    org_name: str, controls: ControlSet | None = None, project_name: str | None = None, issued_by: str = "bpcd",
) -> IssuedDocument:
    """Issue the SOC 2 CC8.1 change-management pack for [start, end)."""
    subject = {"period": {"start": start, "end": end}}
    changepack.check_period(subject)
    return issue_document(ledger, change_pack_kind(controls=controls, project_name=project_name), signer=signer,
                          seal=seal, docs_dir=docs_dir, project=project, subject=subject, org_name=org_name,
                          issued_by=issued_by)


def cisa_kind(*, controls: ControlSet | None = None, project_name: str | None = None,
              producer: dict[str, Any] | None = None) -> DocumentKind:
    def build(ledger: Ledger, **kw: Any) -> dict[str, Any]:
        return cisa.build_model(ledger, controls=controls, project_name=project_name, producer=producer, **kw)

    return DocumentKind(
        cisa.DOC_TYPE, build, lambda m: {"md": cisa.render_markdown(m).encode("utf-8")}, cisa.render_html,
        lambda s: "cisa-attestation", cisa.seal_reason,
    )


def issue_cisa_attestation(
    ledger: Ledger, *, signer: Signer, seal: Seal, docs_dir: Path, project: str, software: str, version: str,
    org_name: str, producer: dict[str, Any] | None = None, controls: ControlSet | None = None,
    project_name: str | None = None, issued_by: str = "bpcd",
) -> IssuedDocument:
    """Issue the next version of a CISA attestation for one product version.

    It is the signed form when the version it supersedes is a draft that an authorised official has validly
    signed (see bpc.docs.cisa.find_signoff); otherwise it is a draft. The first draft needs the producer details.
    """
    subject = {"software": " ".join(software.split()), "version": " ".join(version.split())}
    cisa.check_subject(subject)
    if producer is not None:
        cisa.check_producer(producer)  # bad input is reported before anything else is attempted
    return issue_document(ledger, cisa_kind(controls=controls, project_name=project_name, producer=producer),
                          signer=signer, seal=seal, docs_dir=docs_dir, project=project, subject=subject,
                          org_name=org_name, issued_by=issued_by)
