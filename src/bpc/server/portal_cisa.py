"""Portal routes for the CISA attestation: prepare a draft, then sign or decline it.

A compliance officer prepares the draft; issuing it opens a gate in the gate
inbox. Only an authorised official or an admin who did not prepare it can close
that gate (an admin account holds every role), from the draft's page: they tick
each attestation item themselves, give their name and title, confirm they are
the CEO or a designee with authority to bind the company, and enter a fresh
authenticator code. Signing writes an
`attestation_signoff` record and issues the signed version, whose builder
checks all of this again from the ledger (bpc.docs.cisa.find_signoff).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from ..core.ledger import IdempotencyConflict
from ..docs import cisa
from ..docs.base import DocumentError
from ..docs.issue import issue_cisa_attestation, issued_documents
from ..docs.pdf import PdfError, renderer_problem
from .auth import verify_totp
from .trust import CREDENTIALS, authorise

PREPARE_ROLES = ("compliance_officer",)
SIGN_ROLES = ("authorised_official",)
MAX_NAME = 200


def _clean(value: str | None, limit: int) -> str | None:
    text = " ".join((value or "").split())
    return text if 0 < len(text) <= limit else None


def _totp_step(svc, user, code: str) -> int | None:  # type: ignore[no-untyped-def]
    row = svc.store.user_auth_row(user.email)
    step = verify_totp(row["totp_secret"], code.strip(), last_step=row["totp_last_step"])
    if step is None or not svc.store.accept_totp_step(row["id"], step):
        return None
    return step


def signature_context(svc, project: str, rec: dict[str, Any], user) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    """What the document page needs to offer signing: only for the newest draft with an open gate."""
    a = rec["attrs"]
    if a.get("doc_type") != cisa.DOC_TYPE:
        return {"cisa": None}
    newest = [r for r in issued_documents(svc.ledger, project)
              if r["attrs"].get("doc_type") == cisa.DOC_TYPE and r["attrs"].get("subject") == a["subject"]][-1]
    gate = next((g for g in svc.store.gates(project=project) if g["request_seq"] == rec["seq"]), None)
    preparer = svc.ledger.actor_identity(rec["actor_ref"]) if rec["actor_ref"] else None
    signable = a.get("state") == "draft" and newest["seq"] == rec["seq"] and gate is not None \
        and gate["status"] == "open"
    return {"cisa": {"items": cisa.SECTION_III, "signable": signable, "gate": gate, "preparer": preparer,
                     "can_sign": user.has(*SIGN_ROLES) and (preparer or "").lower() != user.email,
                     "is_preparer": (preparer or "").lower() == user.email}}


def mount_cisa(app: FastAPI, *, svc_of: Callable, session: Callable, checked_form: Callable, forbidden: Callable,
               refresh_mfa: Callable) -> None:

    @app.post("/projects/{project}/attestations")
    async def prepare(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user, sess = s
        form = await checked_form(request, sess)
        if form is None:
            return forbidden(request, "This request was not submitted from the portal.")
        if not user.has(*PREPARE_ROLES):
            return forbidden(request, "Your role cannot prepare attestations.")
        svc = svc_of(request)
        proj = svc.store.project(project)
        if proj is None:
            return forbidden(request, "No such project.", 404)
        producer = {k: form.get(k, "") for k in cisa.PRODUCER_FIELDS}

        def run():  # type: ignore[no-untyped-def]
            with svc.issue_lock:
                doc = issue_cisa_attestation(
                    svc.ledger, signer=svc.signer, seal=svc.seal, docs_dir=svc.cfg.docs_dir, project=project,
                    software=form.get("software", ""), version=form.get("version", ""), org_name=svc.cfg.org_name,
                    producer=producer, controls=svc.controls, project_name=proj["name"], issued_by=user.email)
                s_ = doc.manifest["subject"]
                for g in svc.store.gates(status="open", project=project):  # an older draft can no longer be signed
                    old = svc.ledger.get(project, g["request_seq"])
                    if old and old["type"] == "document.issued" and old["attrs"].get("doc_type") == cisa.DOC_TYPE \
                            and old["attrs"].get("subject") == s_:
                        svc.store.decide_gate(g["id"], status="rejected", decision_seq=doc.record["seq"],
                                              decided_by=f"superseded by draft {doc.doc_id}")
                svc.store.open_gate(project, f"Sign CISA attestation: {s_['software']} {s_['version']}"[:200],
                                    doc.record["seq"])
                return doc
        try:
            doc = await run_in_threadpool(run)
        except DocumentError as exc:
            return forbidden(request, str(exc), 422)
        except (PdfError, OSError) as exc:
            return forbidden(request, f"The document could not be rendered: {renderer_problem() or exc}", 503)
        return RedirectResponse(f"/projects/{project}/documents/{doc.doc_id}", status_code=303)

    @app.post("/projects/{project}/documents/{doc_id}/sign")
    async def sign(project: str, doc_id: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user, sess = s
        form = await checked_form(request, sess)
        if form is None:
            return forbidden(request, "This signature was not submitted from the portal.")
        svc = svc_of(request)
        rec = next((r for r in issued_documents(svc.ledger, project) if r["attrs"].get("doc_id") == doc_id), None)
        if rec is None or rec["attrs"].get("doc_type") != cisa.DOC_TYPE:
            return forbidden(request, "No such attestation.", 404)
        ctx = signature_context(svc, project, rec, user)["cisa"]
        if not user.has(*SIGN_ROLES):
            return forbidden(request, "Only an authorised official or an admin who did not prepare the draft "
                                      "can sign or decline an attestation.")
        if ctx["is_preparer"]:
            return forbidden(request, "You prepared this draft, so someone else must sign it.")
        if not ctx["signable"]:
            return forbidden(request, "This draft is not awaiting a signature (it was signed, declined or replaced).",
                             409)
        decision = form.get("decision")
        if decision == "signed":
            affirmed = [i for i in cisa.ITEMS if form.get(f"affirm-{i}") == "yes"]
            name, title = _clean(form.get("signer_name"), MAX_NAME), _clean(form.get("signer_title"), MAX_NAME)
            if affirmed != list(cisa.ITEMS):
                return forbidden(request, "Tick every item you attest to. If you cannot attest to one, decline and "
                                          "say which, so a plan of actions and milestones can be prepared.", 422)
            if name is None or title is None:
                return forbidden(request, "Give your full name and title as they should appear on the form.", 422)
            if form.get("designation") != "yes":
                return forbidden(request, "Confirm you are the CEO or a designee with authority to bind the company.",
                                 422)
            attrs: dict[str, Any] = {"affirmed": affirmed, "signer_name": name, "signer_title": title,
                                     "designation": cisa.DESIGNATION}
        elif decision == "declined":
            reason = _clean(form.get("reason"), 2000)
            if reason is None:
                return forbidden(request, "Say why you are declining (up to 2000 characters).", 422)
            attrs = {"reason": reason}
        else:
            return forbidden(request, "Choose sign or decline.", 422)
        step = await run_in_threadpool(_totp_step, svc, user, form.get("totp", ""))
        if step is None:
            return forbidden(request, "That code is wrong or was already used. Enter the next code from your "
                                      "authenticator.", 401)
        refresh_mfa(request)

        def run():  # type: ignore[no-untyped-def]
            with svc.issue_lock:
                res = svc.ledger.append(
                    project, type="attestation_signoff", actor=user.email,
                    actor_kind=CREDENTIALS["portal_mfa"].actor_kind,
                    assurance=authorise("portal_mfa", "attestation_signoff"),
                    idempotency_key=f"cisa:{doc_id}:signoff",
                    attrs={"subject": cisa.SIGNOFF_SUBJECT, "decision": decision, "doc_id": doc_id,
                           "draft_manifest_sha256": rec["attrs"]["manifest_sha256"], "mfa_step": step, **attrs})
                svc.store.decide_gate(ctx["gate"]["id"], status="approved" if decision == "signed" else "rejected",
                                      decision_seq=res.record["seq"], decided_by=user.email)
                if decision != "signed":
                    return None
                subject = rec["attrs"]["subject"]
                proj = svc.store.project(project)
                return issue_cisa_attestation(
                    svc.ledger, signer=svc.signer, seal=svc.seal, docs_dir=svc.cfg.docs_dir, project=project,
                    software=subject["software"], version=subject["version"], org_name=svc.cfg.org_name,
                    controls=svc.controls, project_name=proj["name"] if proj else None, issued_by=user.email)
        try:
            doc = await run_in_threadpool(run)
        except IdempotencyConflict:
            return forbidden(request, "This draft has already been signed or declined.", 409)
        except (PdfError, OSError) as exc:
            return forbidden(request, f"The signature is recorded, but the signed document could not be rendered: "
                                      f"{renderer_problem() or exc}. Issue it again once rendering works.", 503)
        if doc is None:
            return RedirectResponse(f"/projects/{project}/documents/{doc_id}", status_code=303)
        if doc.record["attrs"].get("state") != "signed":  # pragma: no cover - the builder disagreed with the portal
            return forbidden(request, "The signature was recorded but did not validate; the new version is a draft.",
                             500)
        return RedirectResponse(f"/projects/{project}/documents/{doc.doc_id}", status_code=303)
