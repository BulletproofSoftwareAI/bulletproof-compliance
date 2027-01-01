"""The portal: sign-in with password + TOTP, the gate inbox, and document issuing.

Human decisions are the only `human_mfa` evidence, so a gate decision needs a
fresh TOTP code in the same request, a role allowed to decide, and a decider
who is not the person who asked. Every POST carries the session's CSRF token.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import logging
import secrets
from collections import Counter
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from ..core.ledger import IdempotencyConflict
from ..core.timefmt import TS_FORMAT
from ..controls.engine import evaluate
from ..controls.frameworks import FRAMEWORKS
from ..docs.base import DocumentError
from ..docs.agents import issue_agent_inventory
from ..docs.aibom import issue_ai_bom
from ..docs.overview import issue_overview
from ..docs.poam import issue_poam
from ..docs.sbom import issue_sbom_bundle
from ..docs.issue import (document_holder, issue_ai_provenance, issue_change_pack, issue_conformance,
                          issued_documents, stored_output)
from ..docs.pdf import PdfError, renderer_problem
from .auth import check_password, hash_password, verify_totp
from .frame import IDENTITY_HEADER, go, verify_identity
from .integrity import checkpoint_signature_ok
from .portal_ai import mount_ai
from .portal_audit import AUDIT_ROLES, mount_audit
from .portal_cisa import SIGN_ROLES, mount_cisa, signature_context
from .portal_connect import mount_connect
from .portal_controls import mount_controls
from .portal_poam import ASSIGN_ROLES, assignable_items, mount_poam
from .portal_records import mount_records
from .ratelimit import LineCap, Throttle
from .stepup import SESSION_COOKIE, StepUpUnavailable, totp_step_up
from .store import User
from .trust import CREDENTIALS, authorise

LOGIN_COOKIE = "bpc_login"
# Failed sign-ins per email in the throttle window, whatever address they come from. Higher than the
# per-address limit (5), so one address cannot lock an account for everyone else.
EMAIL_FAILURE_LIMIT = 20
DECIDE_ROLES = ("authorised_official", "compliance_officer")
IDENTITY_SESSIONS_KEPT = 20  # live sessions kept for the identity mode's account (browsers, tabs)
ISSUE_ROLES = ("compliance_officer",)
POSTURE = ("satisfied", "risk_accepted", "stale", "failing", "no_population")  # bar order, best first
GAP_STATUSES = ("failing", "stale")

# Sign-in and sign-out outcomes, for the operator's audit trail: the outcome, the time (the log
# record's own), the client address (quoted with %r, so it cannot forge a line) and who. Never
# what was typed: a refused or throttled attempt names the identifier only by log_ref(), and a
# signed-in or signed-out user by the account's id. A password typed into the email field, or
# any other value of a refused attempt, never reaches the log, and neither does a password, a
# code, a session id or a CSRF token.
log = logging.getLogger("bpcd.portal")
# The key of log_ref(): random per process and held nowhere else, so a reference correlates the
# lines of one run but cannot be computed from a guessed email, and says nothing after a restart.
_LOG_REF_KEY = secrets.token_bytes(32)


def log_ref(identifier: str) -> str:
    """The sign-in log's stand-in for a typed identifier: the first 12 hex digits of its
    HMAC-SHA256 under this process's key. The same identifier gives the same reference within one
    run, so repeated attempts on one account can be told apart from others, but the reference
    reveals no character of what was typed."""
    return hmac.new(_LOG_REF_KEY, identifier.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:12]

DOC_FILES = {"md": "text/markdown; charset=utf-8", "oscal.json": "application/json",
             "pdf": "application/pdf", "manifest": "application/json"}
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))  # equalises timing for unknown emails


def _templates() -> Jinja2Templates:
    path = resources.files("bpc.portal").joinpath("templates")
    return Jinja2Templates(directory=str(path))


def mount_portal(app: FastAPI) -> None:
    templates = _templates()
    frame = app.state.frame
    # Every link and form in the templates starts with {{ base }} (frame.py: the path prefix bpcd is served under).
    templates.env.globals["base"] = frame.base_path
    templates.env.globals["identity_mode"] = frame.identity_mode
    throttle = Throttle()
    email_throttle = Throttle(limit=EMAIL_FAILURE_LIMIT)
    throttled_lines = LineCap()
    app.mount("/static", StaticFiles(packages=[("bpc.portal", "static")]), name="static")

    def svc_of(request: Request):  # type: ignore[no-untyped-def]
        return request.app.state.svc

    def render(request: Request, name: str, ctx: dict[str, Any], status: int = 200) -> HTMLResponse:
        return templates.TemplateResponse(request, name, {**ctx, "org": svc_of(request).cfg.org_name},
                                          status_code=status)

    def session(request: Request) -> tuple[User, dict[str, Any]] | None:
        sid = request.cookies.get(SESSION_COOKIE)
        if frame.identity_mode:
            return identity_session(request, sid)
        if not sid:
            return None
        svc = svc_of(request)
        row = svc.store.session(sid)
        if row is None:
            return None
        user = svc.store.user(row["user_id"])
        return (user, dict(row)) if user else None

    def identity_session(request: Request, sid: str | None) -> tuple[User, dict[str, Any]] | None:
        """The identity mode's session: none without exactly one valid X-Bp-Identity for the one admin account,
        whatever cookie is sent. With one, the browser's own session row if it has one for that account, else
        a new row, whose cookie NewSessionCookie (frame.py) sets on this response."""
        assert frame.identity_key is not None
        if not verify_identity(request.headers.getlist(IDENTITY_HEADER), frame.identity_key, frame.identity_user):
            return None
        svc = svc_of(request)
        auth = svc.store.user_auth_row(frame.identity_user)
        user = svc.store.user(auth["id"]) if auth is not None else None
        if user is None or "admin" not in user.roles:
            return None
        for candidate in (sid, getattr(request.state, "bpc_new_session", None)):
            row = svc.store.session(candidate) if candidate else None
            if row is not None and row["user_id"] == user.id:
                return user, dict(row)
        new_sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        expires = (dt.datetime.now(dt.UTC) + dt.timedelta(hours=svc.cfg.session_hours)).strftime(TS_FORMAT)
        svc.store.create_session(user.id, expires_ts=expires, session_id=new_sid, csrf=csrf)
        # A header alone opens a row, so the rows are bounded: a client that never sends the cookie
        # back cannot grow server.sqlite. The oldest browsers past the limit simply get a new row.
        svc.store.trim_sessions(user.id, keep=IDENTITY_SESSIONS_KEPT)
        request.state.bpc_new_session = new_sid
        log.info("frame session opened: user %r", user.id)
        return user, dict(svc.store.session(new_sid))

    def same_origin(request: Request) -> bool:
        origin = request.headers.get("origin")
        if origin is None:
            return True  # browsers send Origin on cross-site POSTs; SameSite=Strict covers the rest
        want = urlsplit(svc_of(request).cfg.public_url)
        got = urlsplit(origin)
        return (got.scheme, got.netloc) == (want.scheme, want.netloc)

    async def checked_form(request: Request, sess: dict[str, Any]) -> dict[str, str] | None:
        if not same_origin(request):
            return None
        form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
        if not hmac.compare_digest(form.get("csrf", ""), sess["csrf"]):
            return None
        return form

    def forbidden(request: Request, message: str, status: int = 403) -> HTMLResponse:
        return render(request, "error.html", {"message": message, "user": None}, status)

    # ── sign in / out ───────────────────────────────────────────────────────

    FRAME_SIGN_IN = "Sign in at the dashboard, then open Compliance again."

    @app.exception_handler(StepUpUnavailable)
    async def step_up_unavailable(request: Request, exc: StepUpUnavailable) -> Response:
        return forbidden(request, str(exc), 503)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> Response:
        if frame.identity_mode:
            return forbidden(request, FRAME_SIGN_IN, 401)
        token = secrets.token_urlsafe(32)
        resp = render(request, "login.html", {"csrf": token, "error": None, "user": None})
        resp.set_cookie(LOGIN_COOKIE, token, httponly=True, samesite="strict",
                        secure=svc_of(request).cfg.cookie_secure, max_age=900, path=frame.cookie_path)
        return resp

    @app.post("/login")
    async def login(request: Request) -> Response:
        if frame.identity_mode:
            return forbidden(request, FRAME_SIGN_IN, 403)
        svc = svc_of(request)
        form = {k: v for k, v in (await request.form()).items() if isinstance(v, str)}
        cookie = request.cookies.get(LOGIN_COOKIE, "")
        if not same_origin(request) or not cookie or not hmac.compare_digest(form.get("csrf", ""), cookie):
            return forbidden(request, "Your sign-in form expired. Reload the page and try again.")
        email = form.get("email", "").strip().lower()[:320]
        ip = request.client.host if request.client else "unknown"
        email_key, ip_key = f"email:{email}", f"ip:{ip}"

        def fail(msg: str = "Email, password or code is incorrect.", status: int = 401) -> Response:
            return render(request, "login.html", {"csrf": cookie, "error": msg, "user": None, "email": email}, status)

        if throttle.blocked(ip_key) or email_throttle.blocked(email_key):
            logged, dropped = throttled_lines.allow()
            if dropped:
                log.warning("sign-in throttled: %d more attempts were not logged one by one", dropped)
            if logged:
                log.warning("sign-in throttled: ref %s from %r", log_ref(email), ip)
            return fail("Too many failed attempts. Wait 15 minutes and try again.", 429)

        def check() -> str | None:
            row = svc.store.user_auth_row(email)
            password_ok = check_password(form.get("password", ""), row["password_hash"] if row else _DUMMY_HASH)
            if row is None or not password_ok:
                return None
            step = verify_totp(row["totp_secret"], form.get("totp", "").strip(), last_step=row["totp_last_step"])
            if step is None or not svc.store.accept_totp_step(row["id"], step):
                return None
            return row["id"]

        user_id = await run_in_threadpool(check)
        if user_id is None:
            throttle.hit(ip_key)
            email_throttle.hit(email_key)
            log.warning("sign-in refused: ref %s from %r", log_ref(email), ip)
            return fail()
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        expires = (dt.datetime.now(dt.UTC) + dt.timedelta(hours=svc.cfg.session_hours)).strftime(TS_FORMAT)
        svc.store.create_session(user_id, expires_ts=expires, session_id=sid, csrf=csrf)
        resp = go(request, "/")
        resp.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="strict", secure=svc.cfg.cookie_secure,
                        max_age=svc.cfg.session_hours * 3600, path=frame.cookie_path)
        resp.delete_cookie(LOGIN_COOKIE, path=frame.cookie_path)
        log.info("signed in: user %r (ref %s) from %r", user_id, log_ref(email), ip)
        return resp

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        if frame.identity_mode:
            return forbidden(request, "Sign out at the dashboard.", 403)
        s = session(request)
        if s is None:
            return go(request, "/login")
        if await checked_form(request, s[1]) is None:
            return forbidden(request, "Sign-out request was not from this portal.")
        svc_of(request).store.delete_session(request.cookies[SESSION_COOKIE])
        log.info("signed out: user %r", s[0].id)
        resp = go(request, "/login")
        resp.delete_cookie(SESSION_COOKIE, path=frame.cookie_path)
        return resp

    # ── pages ───────────────────────────────────────────────────────────────

    def page(request: Request, name: str, ctx: dict[str, Any], s, status: int = 200) -> HTMLResponse:  # type: ignore[no-untyped-def]
        user, sess = s
        return render(request, name, {**ctx, "user": user, "csrf": sess["csrf"]}, status)

    def issued_docs(svc, project: str) -> list[dict[str, Any]]:  # type: ignore[no-untyped-def]
        return issued_documents(svc.ledger, project)

    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request) -> Response:
        s = session(request)
        if s is None:
            return go(request, "/login")
        svc = svc_of(request)
        user = s[0]
        projects, gaps = [], []
        for p in svc.store.projects():
            results = evaluate(svc.ledger, p["id"], svc.controls)
            counts = Counter(r.status for r in results)
            posture, x = [], 0
            for st in POSTURE:
                if counts[st]:
                    posture.append((st, counts[st], x))
                    x += counts[st]
            projects.append({**p, "size": svc.ledger.size(p["id"]), "docs": len(issued_docs(svc, p["id"])),
                             "controls": len(results), "posture": posture})
            gaps += [{"project": p, "result": r} for r in results if r.status in GAP_STATUSES]
        open_gates = svc.store.gates(status="open")
        mine = [g for g in open_gates if waiting_on(user, gate_context(svc, g))]
        return page(request, "overview.html", {"projects": projects, "gaps": gaps, "open_gates": open_gates,
                                               "my_gates": mine, "integrity": integrity(svc)}, s)

    def waiting_on(user: User, ctx: dict[str, Any]) -> bool:
        """Whether this open gate needs a decision this user is allowed to make."""
        if ctx["requester"] and ctx["requester"].strip().lower() == user.email:
            return False
        if ctx["req_record"] and ctx["req_record"]["type"] == "document.issued":
            return user.has(*SIGN_ROLES)  # a signature gate: signed from the document's page
        return user.has(*DECIDE_ROLES)

    def integrity(svc) -> dict[str, Any] | None:  # type: ignore[no-untyped-def]
        """The newest global checkpoint, whether its signature verifies, and whether a TSA token covers it."""
        cps = [c for c in svc.ledger.checkpoints() if c["kind"] == "global"]
        if not cps:
            return None
        cp = max(cps, key=lambda c: c["size"])
        return {"size": cp["size"], "time": cp["ts"], "root": cp["root"],
                "signature_ok": checkpoint_signature_ok(svc.ledger, cp),
                "tsa": svc.store.timestamp_for(cp["size"]) is not None}

    @app.get("/gates", response_class=HTMLResponse)
    def gates(request: Request) -> Response:
        s = session(request)
        if s is None:
            return go(request, "/login")
        store = svc_of(request).store
        return page(request, "gates.html", {"open": store.gates(status="open"),
                                            "decided": [g for g in store.gates() if g["status"] != "open"][-20:]}, s)

    def gate_context(svc, gate: dict[str, Any]) -> dict[str, Any]:  # type: ignore[no-untyped-def]
        req = svc.ledger.get(gate["project"], gate["request_seq"])
        requester = svc.ledger.actor_identity(req["actor_ref"]) if req and req["actor_ref"] else None
        decision = svc.ledger.get(gate["project"], gate["decision_seq"]) if gate["decision_seq"] else None
        return {"gate": gate, "req_record": req, "requester": requester, "decision": decision}

    @app.get("/gates/{gate_id}", response_class=HTMLResponse)
    def gate_page(gate_id: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return go(request, "/login")
        svc = svc_of(request)
        gate = svc.store.gate(gate_id)
        if gate is None:
            return forbidden(request, "No such gate.", 404)
        return page(request, "gate.html", {**gate_context(svc, gate), "error": None,
                                           "can_decide": s[0].has(*DECIDE_ROLES)}, s)

    @app.post("/gates/{gate_id}/decide")
    async def decide(gate_id: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user, sess = s
        form = await checked_form(request, sess)
        if form is None:
            return forbidden(request, "This decision was not submitted from the portal.")
        svc = svc_of(request)
        gate = svc.store.gate(gate_id)
        if gate is None:
            return forbidden(request, "No such gate.", 404)
        ctx = gate_context(svc, gate)

        def again(msg: str, status: int) -> HTMLResponse:
            return page(request, "gate.html", {**ctx, "error": msg, "can_decide": user.has(*DECIDE_ROLES)}, s, status)

        if not user.has(*DECIDE_ROLES):
            return again("Your role cannot decide gates.", 403)
        if gate["status"] != "open":
            return again("This gate has already been decided.", 409)
        if ctx["req_record"] and ctx["req_record"]["type"] == "document.issued":
            return again("This gate is a document signature: sign or decline it from the document's page.", 409)
        if ctx["requester"] and ctx["requester"].strip().lower() == user.email:
            return again("You asked for this gate, so someone else must decide it.", 403)
        decision = form.get("decision")
        reason = " ".join(form.get("reason", "").split())
        if decision not in ("approved", "rejected"):
            return again("Choose approve or reject.", 422)
        if not 0 < len(reason) <= 2000:
            return again("Give a reason (up to 2000 characters).", 422)

        step = await run_in_threadpool(totp_step_up, svc, user, form.get("totp", ""), request)
        if step is None:
            return again("That code is wrong or was already used. Enter the next code from your authenticator.", 401)
        svc.store.refresh_mfa(request.cookies[SESSION_COOKIE])
        req_attrs = (ctx["req_record"] or {}).get("attrs", {})
        try:
            res = svc.ledger.append(
                gate["project"], type="gate_decision", actor=user.email,
                actor_kind=CREDENTIALS["portal_mfa"].actor_kind, assurance=authorise("portal_mfa", "gate_decision"),
                idempotency_key=f"gate:{gate_id}:decision",
                attrs={"gate_id": gate_id, "request_seq": gate["request_seq"], "decision": decision,
                       "reason": reason, "title": gate["title"], "mfa_step": step,
                       **{k: req_attrs[k] for k in ("repo", "pr") if k in req_attrs}},
            )
        except IdempotencyConflict:
            return again("This gate has already been decided.", 409)
        svc.store.decide_gate(gate_id, status=decision, decision_seq=res.record["seq"], decided_by=user.email)
        return go(request, f"/gates/{gate_id}")

    @app.get("/projects/{project}", response_class=HTMLResponse)
    def project_page(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return go(request, "/login")
        svc = svc_of(request)
        proj = svc.store.project(project)
        if proj is None:
            return forbidden(request, "No such project.", 404)
        pulls: dict[tuple[str, int], dict[str, Any]] = {}
        for r in svc.ledger.records(project):
            if r["type"] == "change":
                pulls[(r["attrs"]["repo"], r["attrs"]["pr"])] = r["attrs"]
        return page(request, "project.html", {
            "project": proj, "size": svc.ledger.size(project), "docs": issued_docs(svc, project)[::-1],
            "pulls": sorted(pulls.values(), key=lambda a: (a["repo"], -a["pr"])),
            "frameworks": [(f.id, f.title) for f in FRAMEWORKS.values()
                           if f.law or any(m["framework"] == f.id for c in svc.controls.controls for m in c.mappings)],
            "can_issue": s[0].has(*ISSUE_ROLES), "can_audit": s[0].has(*AUDIT_ROLES), "error": None}, s)

    @app.post("/projects/{project}/documents")
    async def issue(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user, sess = s
        form = await checked_form(request, sess)
        if form is None:
            return forbidden(request, "This request was not submitted from the portal.")
        if not user.has(*ISSUE_ROLES):
            return forbidden(request, "Your role cannot issue documents.")
        svc = svc_of(request)
        proj = svc.store.project(project)
        if proj is None:
            return forbidden(request, "No such project.", 404)
        common = {"signer": svc.signer, "seal": svc.seal, "docs_dir": svc.cfg.docs_dir, "project": project,
                  "org_name": svc.cfg.org_name, "issued_by": user.email}
        kind = form.get("kind", "ai-provenance")
        if kind == "ai-provenance":
            repo, pr = form.get("repo", ""), form.get("pr", "")
            if repo not in proj["repos"] or not pr.isdigit():
                return forbidden(request, "Pick a pull request from this project.", 422)

            def make():  # type: ignore[no-untyped-def]
                return issue_ai_provenance(svc.ledger, repo=repo, pr=int(pr), **common)
        elif kind == "conformance":
            framework = form.get("framework", "")
            if framework not in FRAMEWORKS:
                return forbidden(request, "Pick a framework.", 422)

            def make():  # type: ignore[no-untyped-def]
                return issue_conformance(svc.ledger, framework=framework, controls=svc.controls,
                                         project_name=proj["name"], **common)
        elif kind == "change-pack":
            try:
                start, end = (dt.datetime.strptime(form.get(k, ""), "%Y-%m-%d").strftime(TS_FORMAT)
                              for k in ("from", "to"))
            except ValueError:
                return forbidden(request, "Give the period as two dates (YYYY-MM-DD).", 422)

            def make():  # type: ignore[no-untyped-def]
                return issue_change_pack(svc.ledger, start=start, end=end, controls=svc.controls,
                                         project_name=proj["name"], **common)
        elif kind == "sbom":
            repo, sha = form.get("repo", ""), form.get("sha", "").strip().lower()
            if repo not in proj["repos"]:
                return forbidden(request, "Pick a repository connected to this project.", 422)

            def make():  # type: ignore[no-untyped-def]
                return issue_sbom_bundle(svc.ledger, repo=repo, sha=sha, project_name=proj["name"], **common)
        elif kind in ("poam", "overview"):
            fn = issue_poam if kind == "poam" else issue_overview

            def make():  # type: ignore[no-untyped-def]
                return fn(svc.ledger, controls=svc.controls, project_name=proj["name"], **common)
        elif kind == "ai-bom":
            def make():  # type: ignore[no-untyped-def]
                return issue_ai_bom(svc.ledger, project_name=proj["name"], **common)
        elif kind == "agents":
            def make():  # type: ignore[no-untyped-def]
                return issue_agent_inventory(svc.ledger, store=svc.store, project_name=proj["name"], **common)
        else:
            return forbidden(request, "Unknown document type.", 422)

        def run():  # type: ignore[no-untyped-def]
            with svc.issue_lock:
                return make()
        try:
            doc = await run_in_threadpool(run)
        except DocumentError as exc:
            return forbidden(request, str(exc), 422)
        except (PdfError, OSError) as exc:  # e.g. Pango missing on the host
            return forbidden(request, f"The document could not be rendered: {renderer_problem() or exc}", 503)
        return go(request, f"/projects/{project}/documents/{doc.doc_id}")

    def find_doc(svc, project: str, doc_id: str) -> dict[str, Any] | None:  # type: ignore[no-untyped-def]
        return next((r for r in issued_docs(svc, project) if r["attrs"].get("doc_id") == doc_id), None)

    @app.get("/projects/{project}/documents/{doc_id}", response_class=HTMLResponse)
    def document_page(project: str, doc_id: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return go(request, "/login")
        svc = svc_of(request)
        rec = find_doc(svc, project, doc_id)
        if rec is None:
            return forbidden(request, "No such document.", 404)
        held = len(svc.ledger.holds(project, holder=document_holder(doc_id, rec["attrs"]["version"])))
        return page(request, "document.html", {"project": project, "rec": rec, "held": held,
                                               "issuer": svc.ledger.actor_identity(rec["actor_ref"]),
                                               **signature_context(svc, project, rec, s[0]),
                                               "poam_items": assignable_items(svc, project, rec),
                                               "can_assign": s[0].has(*ASSIGN_ROLES)}, s)

    @app.get("/projects/{project}/documents/{doc_id}/files/{name}")
    def document_file(project: str, doc_id: str, name: str, request: Request) -> Response:
        if session(request) is None:
            return go(request, "/login")
        svc = svc_of(request)
        rec = find_doc(svc, project, doc_id)
        if rec is None or (name != "manifest" and name not in rec["attrs"].get("outputs", {})):
            return forbidden(request, "No such document file.", 404)
        path = stored_output(svc.cfg.docs_dir, project, rec["attrs"], name)  # never a link, in sound directories
        if path is None:
            return forbidden(request, "Document file is missing from storage.", 410)
        return FileResponse(path, media_type=DOC_FILES.get(name, "application/octet-stream"), filename=path.name)

    mount_poam(app, svc_of=svc_of, session=session, checked_form=checked_form, forbidden=forbidden,
               refresh_mfa=lambda request: svc_of(request).store.refresh_mfa(request.cookies[SESSION_COOKIE]))
    mount_cisa(app, svc_of=svc_of, session=session, checked_form=checked_form, forbidden=forbidden,
               refresh_mfa=lambda request: svc_of(request).store.refresh_mfa(request.cookies[SESSION_COOKIE]))
    mount_controls(app, svc_of=svc_of, session=session, page=page, checked_form=checked_form, forbidden=forbidden,
                   refresh_mfa=lambda request: svc_of(request).store.refresh_mfa(request.cookies[SESSION_COOKIE]))
    for mount in (mount_connect, mount_records, mount_ai, mount_audit):
        mount(app, svc_of=svc_of, session=session, page=page, checked_form=checked_form, forbidden=forbidden,
              refresh_mfa=lambda request: svc_of(request).store.refresh_mfa(request.cookies[SESSION_COOKIE]))
