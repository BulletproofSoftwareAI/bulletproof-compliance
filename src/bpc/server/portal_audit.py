"""Portal flow 7, the auditor workspace: population export, reproducible sampling, and the offline bundle.

Auditors, compliance officers, authorised officials and admins may use it;
developers may not. A population download is byte for byte what `bpcd
population` prints for the same inputs, so the two can be diffed. A sample is
a `sample.drawn` record that bpcd itself writes at `system` assurance (the
`bpcd` row of trust.CREDENTIALS): it is a computation anyone can repeat from
the recorded seed, not a human decision, so it needs the session, the role and
the CSRF token but no authenticator code, and the person is kept as the
record's actor. The bundle is `bpcd export --project P` for this project only,
written to a temporary file that is deleted once it has been sent.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

from ..controls.sampling import SAMPLE_TYPE, SamplingError, population, record_sample
from ..core.bundle import export_bundle
from ..core.ledger import IdempotencyConflict, LedgerError
from ..core.timefmt import TS_FORMAT, is_ts

AUDIT_ROLES = ("auditor", "compliance_officer", "authorised_official")  # admin passes User.has anyway
MAX_PERIOD_DAYS = 3660
MAX_SEED_BYTES = 32  # with the control id it must fit the ledger's 128-character idempotency key
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_HEX = re.compile(r"(?:[0-9a-f]{2})+")
_FILENAME_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")


def period_ts(value: str) -> str | None:
    """A ledger timestamp from YYYY-MM-DD (00:00 UTC that day) or the full TS form; None if neither."""
    value = value.strip()
    if is_ts(value):
        return value
    if not _DATE.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d").strftime(TS_FORMAT)
    except ValueError:
        return None


def period_problem(start: str | None, end: str | None) -> str | None:
    """Why [start, end) is not a period an auditor can ask for, or None."""
    if start is None or end is None:
        return "Give the period as two dates (YYYY-MM-DD) or full UTC timestamps."
    if start >= end:
        return "The period must end after it starts."
    span = datetime.strptime(end, TS_FORMAT) - datetime.strptime(start, TS_FORMAT)
    if span > timedelta(days=MAX_PERIOD_DAYS):
        return f"The period can be at most {MAX_PERIOD_DAYS} days long."
    return None


def population_body(project: str, control_id: str, start: str, end: str, items: list[dict[str, Any]]) -> str:
    """The JSON `bpcd population` prints (bpc.server.cli._sampling), character for character."""
    return json.dumps({"project": project, "control": control_id, "period_start": start, "period_end": end,
                       "items": items}, indent=2, sort_keys=True) + "\n"


def _filename(*parts: str) -> str:
    return "-".join(_FILENAME_UNSAFE.sub("_", p) for p in parts)


def mount_audit(app: FastAPI, *, svc_of: Callable, session: Callable, page: Callable, checked_form: Callable,
                forbidden: Callable, refresh_mfa: Callable) -> None:
    """Register the auditor workspace. No route records a human decision, so refresh_mfa is not used."""

    def samples(svc, project: str) -> list[dict[str, Any]]:  # type: ignore[no-untyped-def]
        out = []
        for r in svc.ledger.records(project):
            if r["type"] == SAMPLE_TYPE and r["assurance"] == "system":
                out.append({**r, "drawn_by": svc.ledger.actor_identity(r["actor_ref"]) if r["actor_ref"] else None})
        return out[::-1]

    def audit_page(request: Request, project: str, s, error: str | None = None, status: int = 200,  # type: ignore[no-untyped-def]
                   form: dict[str, str] | None = None) -> HTMLResponse:
        svc = svc_of(request)
        today = datetime.now(UTC).date()
        return page(request, "audit.html", {
            "project": svc.store.project(project), "controls": svc.controls.controls,
            "samples": samples(svc, project), "error": error, "form": form or {},
            "default_from": (today - timedelta(days=90)).isoformat(),
            "default_to": (today + timedelta(days=1)).isoformat(),
        }, s, status)

    def allowed(request: Request, project: str, s) -> Response | None:  # type: ignore[no-untyped-def]
        """The refusal for an unknown project or a role outside AUDIT_ROLES, or None."""
        if svc_of(request).store.project(project) is None:
            return forbidden(request, "No such project.", 404)
        if not s[0].has(*AUDIT_ROLES):
            return forbidden(request, "Only auditors, compliance officers, authorised officials and admins can "
                                      "use the auditor workspace.")
        return None

    @app.get("/projects/{project}/audit", response_class=HTMLResponse)
    def workspace(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return RedirectResponse("/login", status_code=303)
        return allowed(request, project, s) or audit_page(request, project, s)

    @app.get("/projects/{project}/audit/population")
    def population_export(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return RedirectResponse("/login", status_code=303)
        refused = allowed(request, project, s)
        if refused is not None:
            return refused
        svc = svc_of(request)
        q = request.query_params
        form = {k: q.get(k, "") for k in ("control", "from", "to")}
        control = svc.controls.get(form["control"])
        if control is None:
            return audit_page(request, project, s, "Choose one of the controls.", 422, form)
        start, end = period_ts(form["from"]), period_ts(form["to"])
        problem = period_problem(start, end)
        if problem is not None:
            return audit_page(request, project, s, problem, 422, form)
        try:
            items = population(svc.ledger, project, control, start=start, end=end)
        except (SamplingError, ValueError) as exc:
            return audit_page(request, project, s, str(exc), 422, form)
        name = _filename("population", project, control.id, start[:10], end[:10]) + ".json"
        return Response(population_body(project, control.id, start, end, items).encode(), media_type="application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @app.post("/projects/{project}/audit/samples")
    async def draw_sample(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        form = await checked_form(request, s[1])
        if form is None:
            return forbidden(request, "This sample was not requested from the portal.")
        refused = allowed(request, project, s)
        if refused is not None:
            return refused
        svc = svc_of(request)
        control = svc.controls.get(form.get("control", ""))
        if control is None:
            return audit_page(request, project, s, "Choose one of the controls.", 422, form)
        start, end = period_ts(form.get("from", "")), period_ts(form.get("to", ""))
        problem = period_problem(start, end)
        if problem is not None:
            return audit_page(request, project, s, problem, 422, form)
        size_text = form.get("size", "").strip()
        seed_text = form.get("seed", "").strip().lower()
        if seed_text and not (_HEX.fullmatch(seed_text) and len(seed_text) <= 2 * MAX_SEED_BYTES):
            return audit_page(request, project, s, f"The seed must be hex (an even number of digits, up to "
                                                   f"{MAX_SEED_BYTES} bytes), or empty for a new random draw.", 422,
                              form)
        items = await run_in_threadpool(population, svc.ledger, project, control, start=start, end=end)
        if not items:
            return audit_page(request, project, s, "Nothing in this period to sample: the population is empty.", 422,
                              form)
        if not (size_text.isdigit() and 1 <= int(size_text) <= len(items)):
            return audit_page(request, project, s, f"The sample size must be between 1 and the population size "
                                                   f"({len(items)}).", 422, form)
        try:
            await run_in_threadpool(lambda: record_sample(
                svc.ledger, project, control, start=start, end=end, size=int(size_text),
                seed=bytes.fromhex(seed_text) if seed_text else None, drawn_by=s[0].email))
        except IdempotencyConflict:
            return audit_page(request, project, s, "This seed was already recorded for this control with a different "
                                                   "period, size or person. The earlier draw is listed below; leave "
                                                   "the seed empty for a new draw.", 409, form)
        except (SamplingError, LedgerError) as exc:  # e.g. a custom control id too long for the key
            return audit_page(request, project, s, f"The sample could not be recorded: {exc}", 422, form)
        return RedirectResponse(f"/projects/{project}/audit", status_code=303)

    @app.post("/projects/{project}/audit/bundle")
    async def bundle(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        form = await checked_form(request, s[1])
        if form is None:
            return forbidden(request, "This export was not requested from the portal.")
        refused = allowed(request, project, s)
        if refused is not None:
            return refused
        svc = svc_of(request)
        with_documents, no_payloads = form.get("with_documents") == "on", form.get("no_payloads") == "on"
        # In the 0700 data directory, not the shared temp directory: the bundle holds evidence.
        fd, name = tempfile.mkstemp(prefix="bpc-bundle-", suffix=".tar", dir=svc.cfg.data_dir)
        os.close(fd)
        dest = Path(name)
        try:
            await run_in_threadpool(lambda: export_bundle(
                svc.ledger, dest, projects=[project], include_payloads=not no_payloads,
                docs_dir=svc.cfg.docs_dir if with_documents else None, timestamps=svc.store.timestamps()))
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        return FileResponse(dest, media_type="application/x-tar", filename=_filename("bpc-bundle", project, stamp)
                            + ".tar", background=BackgroundTask(dest.unlink, missing_ok=True))
