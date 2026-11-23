"""Portal flow: connect a project. Create it, mint its ingest token, show the setup to copy, confirm the first event.

Only an admin connects projects, the same people who run `bpcd project add` and
`bpcd token mint`. Minting is a credential, so it needs a fresh authenticator
code as well as the session's CSRF token. The token is shown once, in the
response to that POST, and never again: the store keeps only its hash. The
setup snippets are built from the real client: `bpc connect`, the variables
bpc.client.config reads, the `.bpc.json` it writes, and the inputs of
action/ingest. The status page reports the first record a client credential
delivered (an ingest token or GitHub OIDC), never the token.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from starlette.concurrency import run_in_threadpool

from .. import release
from ..core.record import PROJECT_RE, matches
from .frame import frame_of, go
from .stepup import totp_step_up
from .store import StoreError
from .trust import CREDENTIALS, HTTP_CREDENTIALS

CONNECT_ROLES = ("admin",)
MAX_NAME = 200
CLIENT_KINDS = frozenset(CREDENTIALS[c].actor_kind for c in HTTP_CREDENTIALS)
# Both are pinned to the published release's commit, never a branch or a tag: the job that runs the Action
# holds an OIDC token, and the package installs hooks on developer machines (see bpc.release).
ACTION = release.action("ingest")
# Not on PyPI: installed from the same repository the Action comes from.
PACKAGE = release.package()


def _new_project(form: dict[str, str]) -> tuple[str, str, list[str]] | str:
    """(id, name, repos) for `store.add_project`, or why not; the same rules, checked before a code is spent."""
    project_id = form.get("project_id", "").strip()
    name = " ".join(form.get("name", "").split())
    repos = sorted(set(form.get("repos", "").replace(",", " ").split()))
    if not matches(PROJECT_RE, project_id):
        return "The project id must be 1-63 lowercase letters, digits, dots, dashes or underscores, starting with a " \
               "letter or digit."
    if project_id.startswith("bpc."):
        return "Project ids starting with bpc. are reserved (bpc.org holds organisation records)."
    if not 0 < len(name) <= MAX_NAME:
        return f"Give the project a name (up to {MAX_NAME} characters)."
    for repo in repos:
        if repo.count("/") != 1 or not all(repo.split("/")):
            return f"Each repository must look like owner/name, got {repo!r}."
    return project_id, name, repos


def setup_snippets(cfg, project: dict[str, Any]) -> dict[str, Any]:  # type: ignore[no-untyped-def]
    """What a team copies to send this project's evidence, from the client code as it is."""
    server, pid = cfg.public_url, project["id"]
    workflow = None
    if project["repos"]:
        workflow = "\n".join([
            f"# In {' or '.join(project['repos'])}: the repository must be connected to project {pid}.",
            "# The server accepts CI evidence only from refs and workflows the project's CI policy trusts:",
            "# by default a workflow file of this repository running on main or master, so send on push,",
            "# not from pull requests (`bpcd project ci-policy` changes that).",
            "on:",
            "  push:",
            "    branches: [main]",
            "jobs:",
            "  test:",
            "    runs-on: ubuntu-latest",
            "    permissions:",
            "      contents: read",
            "      id-token: write",
            "    steps:",
            f"      - uses: {release.CHECKOUT}",
            "      # ... run your tests here, writing a JUnit report to junit.xml ...",
            f"      - uses: {ACTION}",
            "        with:",
            f"          server: {server}",
            f"          project: {pid}",
            "          type: test_run",
            "          name: pytest",
            "          status: passed",
            "          file: junit.xml",
        ])
    return {
        "connect": "\n".join([
            f"pip install '{PACKAGE}'",
            f"bpc connect {server} --project {pid} --repo .",
            f'bpc log "Connected {pid} to the compliance server"',
            "bpc status",
        ]),
        "env": "\n".join([f"BPC_SERVER={server}", f"BPC_PROJECT={pid}",
                          "BPC_TOKEN=<the ingest token, from your secrets manager>"]),
        "repo_file": json.dumps({"server": server, "project": pid}, indent=2),  # as bpc.client.config writes it
        "mcp": f"pip install '{release.package('mcp')}'",
        "workflow": workflow,
        "audience_mismatch": cfg.oidc_audience != cfg.public_url,
    }


def first_event(svc, project: str) -> dict[str, Any] | None:  # type: ignore[no-untyped-def]
    """The project's first record sent by a client (ingest token or GitHub OIDC), not by bpcd or the portal."""
    return next((r for r in svc.ledger.records(project) if r["actor_kind"] in CLIENT_KINDS), None)


def mount_connect(app: FastAPI, *, svc_of: Callable, session: Callable, page: Callable, checked_form: Callable,
                  forbidden: Callable, refresh_mfa: Callable) -> None:
    """Register the connect-a-project wizard: GET/POST /connect and GET /connect/{project}.

    In the identity mode (frame.py) all three answer 404: the product framing the portal connects its
    own projects, and the clients' API is not served at public_url there, so the wizard's instructions
    would point at an address that refuses them."""

    def hidden(request: Request) -> Response | None:
        if frame_of(request).identity_mode:
            return forbidden(request, "Projects are connected by the dashboard here, not in this portal.", 404)
        return None

    def connect_page(request: Request, s, form: dict[str, str] | None = None, error: str | None = None,  # type: ignore[no-untyped-def]
                     status: int = 200) -> HTMLResponse:
        form = form or {}
        return page(request, "connect.html", {
            "projects": svc_of(request).store.projects(), "error": error,
            "values": {k: form.get(k, "") for k in ("mode", "project_id", "name", "repos", "project")}}, s, status)

    @app.get("/connect", response_class=HTMLResponse)
    def connect(request: Request) -> Response:
        if (off := hidden(request)) is not None:
            return off
        s = session(request)
        if s is None:
            return go(request, "/login")
        if not s[0].has(*CONNECT_ROLES):
            return forbidden(request, "Only an admin can connect projects.")
        return connect_page(request, s)

    @app.post("/connect")
    async def mint(request: Request) -> Response:
        if (off := hidden(request)) is not None:
            return off
        s = session(request)
        if s is None:
            return forbidden(request, "Sign in first.", 401)
        user, sess = s
        form = await checked_form(request, sess)
        if form is None:
            return forbidden(request, "This request was not submitted from the portal.")
        if not user.has(*CONNECT_ROLES):
            return forbidden(request, "Only an admin can connect projects.")
        svc = svc_of(request)
        mode = form.get("mode")
        if mode == "new":
            built = _new_project(form)
            if isinstance(built, str):
                return connect_page(request, s, form, built, 422)
            project_id, name, repos = built
            if svc.store.project(project_id) is not None:
                return connect_page(request, s, form, f"Project {project_id} already exists. Pick it under "
                                                      "\"Another token for an existing project\".", 409)
        elif mode == "existing":
            project_id = form.get("project", "")
            if svc.store.project(project_id) is None:
                return forbidden(request, "No such project.", 404)
        else:
            return connect_page(request, s, form, "Choose a new project or an existing one.", 422)

        if await run_in_threadpool(totp_step_up, svc, user, form.get("totp", ""), request) is None:
            return connect_page(request, s, form, "That code is wrong or was already used. Enter the next code from "
                                                  "your authenticator.", 401)
        refresh_mfa(request)
        if mode == "new":
            try:
                svc.store.add_project(project_id, name, repos)
            except StoreError as exc:  # e.g. created by someone else since the check above
                msg = str(exc)
                return connect_page(request, s, form, f"{msg[:1].upper()}{msg[1:]}.", 409)
        token = svc.store.mint_ingest_token(project_id, f"portal:{user.email}")
        project = svc.store.project(project_id)
        resp = page(request, "connect_token.html", {"project": project, "token": token, "created": mode == "new",
                                                    "server": svc.cfg.public_url,
                                                    "snippets": setup_snippets(svc.cfg, project)}, s)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/connect/{project}", response_class=HTMLResponse)
    def connect_status(project: str, request: Request) -> Response:
        if (off := hidden(request)) is not None:
            return off
        s = session(request)
        if s is None:
            return go(request, "/login")
        if not s[0].has(*CONNECT_ROLES):
            return forbidden(request, "Only an admin can connect projects.")
        svc = svc_of(request)
        proj = svc.store.project(project)
        if proj is None:
            return forbidden(request, "No such project.", 404)
        return page(request, "connect_status.html", {"project": proj, "event": first_event(svc, project)}, s)
