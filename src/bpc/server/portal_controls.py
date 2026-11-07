"""Portal pages for controls: results, two-person risk acceptance, policy approvals, access-review sign-off.

Every decision here is a human_mfa ledger record: it needs a portal session,
a role, and a fresh authenticator code in the same request. A risk acceptance
also needs two people: anyone signed in may ask, and an authorised official or
compliance officer other than the asker decides, for at most a year (an admin
holds every role, so an admin other than the asker can decide too).
Auditors are read-only and cannot ask.
Policies and sign-offs are organisation-wide, so they go to the reserved
ledger project ORG_PROJECT, where every project's controls can see them.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from starlette.concurrency import run_in_threadpool

from ..controls.engine import ORG_PROJECT, evaluate
from ..core.ledger import IdempotencyConflict
from .auth import verify_totp
from .trust import CREDENTIALS, authorise

DECIDE_ROLES = ("authorised_official", "compliance_officer")
ASK_ROLES = ("admin", "compliance_officer", "authorised_official", "developer")
MAX_ACCEPT_DAYS = 366
SIGNOFF_SUBJECTS = ("access-review",)
POLICY_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
MAX_POLICY_BYTES = 512 * 1024


def _clean(value: str, limit: int) -> str | None:
    text = " ".join(value.split())
    return text if 0 < len(text) <= limit else None


def _expiry(value: str, today: date) -> str | None:
    try:
        when = date.fromisoformat(value.strip())
    except ValueError:
        return None
    return when.isoformat() if today < when <= today + timedelta(days=MAX_ACCEPT_DAYS) else None


def policy_ids(controls) -> list[str]:  # type: ignore[no-untyped-def]
    """Policies the controls ask for (evidence rules filtering policy_approval by `policy`)."""
    out: set[str] = set()
    for c in controls.controls:
        if "policy_approval" in c.rule.get("types", []):
            out.update(c.rule.get("attrs", {}).get("policy", []))
    return sorted(out)


def mount_controls(app: FastAPI, *, svc_of: Callable, session: Callable, page: Callable, checked_form: Callable,
                   forbidden: Callable, refresh_mfa: Callable) -> None:

    def mfa_step(svc, user, form: dict[str, str]) -> int | None:  # type: ignore[no-untyped-def]
        row = svc.store.user_auth_row(user.email)
        step = verify_totp(row["totp_secret"], form.get("totp", "").strip(), last_step=row["totp_last_step"])
        if step is None or not svc.store.accept_totp_step(row["id"], step):
            return None
        return step

    def human_record(svc, project: str, rtype: str, user, key: str, attrs: dict[str, Any],  # type: ignore[no-untyped-def]
                     payload: bytes | None = None):
        return svc.ledger.append(project, type=rtype, actor=user.email,
                                 actor_kind=CREDENTIALS["portal_mfa"].actor_kind,
                                 assurance=authorise("portal_mfa", rtype), idempotency_key=key, attrs=attrs,
                                 payload=payload)

    # ── controls and risk acceptance ────────────────────────────────────────

    def controls_page(request: Request, project: str, s, error: str | None = None, status: int = 200):  # type: ignore[no-untyped-def]
        svc = svc_of(request)
        results = evaluate(svc.ledger, project, svc.controls)
        return page(request, "controls.html", {
            "project": svc.store.project(project), "results": results,
            "open_requests": svc.store.risk_requests(project, status="open"),
            "decided_requests": svc.store.risk_requests(project, status="approved")[-10:],
            "can_decide": s[0].has(*DECIDE_ROLES), "can_ask": s[0].has(*ASK_ROLES), "error": error,
            "today": datetime.now(UTC).date().isoformat(),
            "max_day": (datetime.now(UTC).date() + timedelta(days=MAX_ACCEPT_DAYS)).isoformat(),
        }, s, status)

    @app.get("/projects/{project}/controls", response_class=HTMLResponse)
    def controls(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return RedirectResponse("/login", status_code=303)
        if svc_of(request).store.project(project) is None:
            return forbidden(request, "No such project.", 404)
        return controls_page(request, project, s)

    @app.post("/projects/{project}/risks")
    async def request_risk(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        form = await checked_form(request, s[1])
        if form is None:
            return forbidden(request, "This request was not submitted from the portal.")
        svc = svc_of(request)
        if svc.store.project(project) is None:
            return forbidden(request, "No such project.", 404)
        if not s[0].has(*ASK_ROLES):
            return controls_page(request, project, s, "Auditors have read-only access.", 403)
        control = form.get("control", "")
        reason, owner = _clean(form.get("reason", ""), 2000), _clean(form.get("owner", ""), 200)
        expires = _expiry(form.get("expires", ""), datetime.now(UTC).date())
        if svc.controls.get(control) is None:
            return controls_page(request, project, s, "Choose one of the controls.", 422)
        if reason is None or owner is None:
            return controls_page(request, project, s, "Give the reason and the risk owner.", 422)
        if expires is None:
            return controls_page(request, project, s, f"The expiry must be after today and within "
                                                    f"{MAX_ACCEPT_DAYS} days.", 422)
        svc.store.request_risk(project, control, reason=reason, owner=owner, expires=expires,
                               requested_by=s[0].email)
        return RedirectResponse(f"/projects/{project}/controls", status_code=303)

    @app.post("/projects/{project}/risks/{request_id}/decide")
    async def decide_risk(project: str, request_id: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user = s[0]
        form = await checked_form(request, s[1])
        if form is None:
            return forbidden(request, "This decision was not submitted from the portal.")
        svc = svc_of(request)
        req = svc.store.risk_request(request_id)
        if req is None or req["project"] != project:
            return forbidden(request, "No such request.", 404)
        if not user.has(*DECIDE_ROLES):
            return controls_page(request, project, s, "Your role cannot accept risks.", 403)
        if req["status"] != "open":
            return controls_page(request, project, s, "This request has already been decided.", 409)
        if req["requested_by"].lower() == user.email:
            return controls_page(request, project, s, "You asked for this, so someone else must decide it.", 403)
        decision = form.get("decision")
        if decision not in ("approved", "rejected"):
            return controls_page(request, project, s, "Choose accept or reject.", 422)
        if decision == "approved" and req["expires"] <= datetime.now(UTC).date().isoformat():
            return controls_page(request, project, s, "This request's expiry has passed; ask again.", 422)
        step = await run_in_threadpool(mfa_step, svc, user, form)
        if step is None:
            return controls_page(request, project, s, "That code is wrong or was already used. Enter the next "
                                                    "code from your authenticator.", 401)
        refresh_mfa(request)
        attrs = {"control": req["control"], "decision": decision, "reason": req["reason"], "owner": req["owner"],
                 "expires": req["expires"], "requested_by": req["requested_by"], "decided_by": user.email,
                 "request_id": request_id, "mfa_step": step}
        if decision == "approved":
            attrs["approved_by"] = user.email
        try:
            res = human_record(svc, project, "risk_acceptance", user, f"risk:{request_id}:decision", attrs)
        except IdempotencyConflict:
            return controls_page(request, project, s, "This request has already been decided.", 409)
        svc.store.decide_risk(request_id, status=decision, decision_seq=res.record["seq"], decided_by=user.email)
        return RedirectResponse(f"/projects/{project}/controls", status_code=303)

    # ── organisation: policies and sign-offs ────────────────────────────────

    def org_page(request: Request, s, error: str | None = None, status: int = 200):  # type: ignore[no-untyped-def]
        svc = svc_of(request)
        recs = [r for r in svc.ledger.records(ORG_PROJECT) if r["assurance"] == "human_mfa"]
        latest: dict[str, dict[str, Any]] = {}
        for r in recs:
            if r["type"] == "policy_approval":
                latest[r["attrs"]["policy"]] = r
        signoffs = [r for r in recs if r["type"] == "attestation_signoff"][-10:][::-1]
        return page(request, "policies.html", {
            "policies": policy_ids(svc.controls), "latest": latest, "signoffs": signoffs,
            "subjects": SIGNOFF_SUBJECTS, "can_decide": s[0].has(*DECIDE_ROLES), "error": error}, s, status)

    @app.get("/policies", response_class=HTMLResponse)
    def policies(request: Request) -> Response:
        s = session(request)
        if s is None:
            return RedirectResponse("/login", status_code=303)
        return org_page(request, s)

    async def org_decision(request: Request, build) -> Response:  # type: ignore[no-untyped-def]
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user = s[0]
        form = await checked_form(request, s[1])
        if form is None:
            return forbidden(request, "This was not submitted from the portal.")
        if not user.has(*DECIDE_ROLES):
            return org_page(request, s, "Your role cannot approve policies or sign off reviews.", 403)
        svc = svc_of(request)
        built = build(svc, form)
        if isinstance(built, str):
            return org_page(request, s, built, 422)
        rtype, attrs, payload = built
        step = await run_in_threadpool(mfa_step, svc, user, form)
        if step is None:
            return org_page(request, s, "That code is wrong or was already used. Enter the next code from your "
                                        "authenticator.", 401)
        refresh_mfa(request)
        human_record(svc, ORG_PROJECT, rtype, user, f"org:{uuid.uuid4().hex}",
                     {**attrs, "decided_by": user.email, "mfa_step": step}, payload)
        return RedirectResponse("/policies", status_code=303)

    @app.post("/policies")
    async def approve_policy(request: Request) -> Response:
        def build(svc, form):  # type: ignore[no-untyped-def]
            policy, version = form.get("policy", ""), _clean(form.get("version", ""), 40)
            text = form.get("text", "").replace("\r\n", "\n").strip()
            if policy not in policy_ids(svc.controls) or not POLICY_RE.fullmatch(policy):
                return "Choose one of the policies."
            if version is None:
                return "Give the policy version."
            body = text.encode("utf-8")
            if not body or len(body) > MAX_POLICY_BYTES:
                return "Paste the policy text (up to 512 KiB)."
            return "policy_approval", {"policy": policy, "version": version,
                                       "sha256": hashlib.sha256(body).hexdigest()}, body
        return await org_decision(request, build)

    @app.post("/signoffs")
    async def sign_off(request: Request) -> Response:
        def build(svc, form):  # type: ignore[no-untyped-def]
            subject, notes = form.get("subject", ""), _clean(form.get("notes", ""), 4000)
            if subject not in SIGNOFF_SUBJECTS:
                return "Choose what you are signing off."
            if notes is None:
                return "Describe what was reviewed and what changed."
            return "attestation_signoff", {"subject": subject, "notes": notes}, None
        return await org_decision(request, build)
