"""Portal route for POA&M assignments: a person sets each item's owner and due date.

Generated POA&M items only propose an owner (the control's). An authorised
official or compliance officer assigns the real owner and due date here with a
fresh authenticator code; that is a `poam_assignment` record (human_mfa), and
the next POA&M version shows it (bpc.docs.poam reads the newest valid one).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import date
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from ..docs import poam
from ..docs.issue import issued_documents
from .auth import verify_totp
from .trust import CREDENTIALS, authorise

ASSIGN_ROLES = ("authorised_official", "compliance_officer")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def assignable_items(svc, project: str, rec: dict[str, Any]) -> list[str]:  # type: ignore[no-untyped-def]
    """Open items of `rec` when it is the project's newest POA&M; otherwise none."""
    if rec["attrs"].get("doc_type") != poam.DOC_TYPE:
        return []
    newest = [r for r in issued_documents(svc.ledger, project) if r["attrs"].get("doc_type") == poam.DOC_TYPE][-1]
    if newest["seq"] != rec["seq"]:
        return []
    return sorted(k for k, v in rec["attrs"].get("checks", {}).items() if v == "open")


def mount_poam(app: FastAPI, *, svc_of: Callable, session: Callable, checked_form: Callable, forbidden: Callable,
               refresh_mfa: Callable) -> None:

    @app.post("/projects/{project}/documents/{doc_id}/assign")
    async def assign(project: str, doc_id: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user, sess = s
        form = await checked_form(request, sess)
        if form is None:
            return forbidden(request, "This assignment was not submitted from the portal.")
        if not user.has(*ASSIGN_ROLES):
            return forbidden(request, "Only an authorised official, a compliance officer or an admin can assign POA&M items.")
        svc = svc_of(request)
        rec = next((r for r in issued_documents(svc.ledger, project) if r["attrs"].get("doc_id") == doc_id), None)
        if rec is None or rec["attrs"].get("doc_type") != poam.DOC_TYPE:
            return forbidden(request, "No such POA&M.", 404)
        item = form.get("item_id", "")
        if item not in assignable_items(svc, project, rec):
            return forbidden(request, "Pick an open item from the newest POA&M.", 422)
        owner = " ".join(form.get("owner", "").split())
        due = form.get("due", "")
        if not 0 < len(owner) <= 200:
            return forbidden(request, "Name the owner (up to 200 characters).", 422)
        try:
            ok = bool(_DATE.fullmatch(due)) and date.fromisoformat(due) >= date.today()
        except ValueError:
            ok = False
        if not ok:
            return forbidden(request, "Give a due date (YYYY-MM-DD) that is today or later.", 422)

        def step_up() -> int | None:
            row = svc.store.user_auth_row(user.email)
            step = verify_totp(row["totp_secret"], form.get("totp", "").strip(), last_step=row["totp_last_step"])
            if step is None or not svc.store.accept_totp_step(row["id"], step):
                return None
            return step

        step = await run_in_threadpool(step_up)
        if step is None:
            return forbidden(request, "That code is wrong or was already used. Enter the next code from your "
                                      "authenticator.", 401)
        refresh_mfa(request)
        svc.ledger.append(project, type="poam_assignment", actor=user.email,
                          actor_kind=CREDENTIALS["portal_mfa"].actor_kind,
                          assurance=authorise("portal_mfa", "poam_assignment"),
                          idempotency_key=f"poam:{item}:{step}:{user.email}",
                          attrs={"item_id": item, "owner": owner, "due": due, "set_by": user.email,
                                 "mfa_step": step})
        return RedirectResponse(f"/projects/{project}/documents/{doc_id}", status_code=303)
