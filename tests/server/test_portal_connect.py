"""Portal connect-a-project wizard: admin-only, CSRF plus fresh TOTP, token shown once, first-event status."""

import json
import re

import pytest
from fastapi.testclient import TestClient

from bpc import release
from bpc.server.portal_connect import ACTION, setup_snippets

from .conftest import PUBLIC_URL, REPO

ADMIN = "root@acme.test"
TOKEN_RE = re.compile(r"bpci_[A-Za-z0-9_-]{43}")


def client_for(server, email):
    c = TestClient(server.client.app, base_url=PUBLIC_URL)
    server.login(email, c)
    return c


def csrf(c, path="/connect"):
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


@pytest.fixture
def admin(server):
    server.add_user(ADMIN, "admin")
    return client_for(server, ADMIN)


def connect(server, c, email=ADMIN, code=None, token=None, **form):
    server.next_step()
    data = {"csrf": token if token is not None else csrf(c), "totp": code if code is not None else server.code(email),
            **form}
    return c.post("/connect", data=data, follow_redirects=False)


def new_project(server, c, **override):
    form = {"mode": "new", "project_id": "billing", "name": "Billing service",
            "repos": "acme/billing\nacme/billing-ui, acme/billing", **override}
    return connect(server, c, **form)


def test_admin_creates_a_project_and_the_token_works_until_the_first_event(server, admin):
    form = admin.get("/connect")
    assert form.status_code == 200 and "New project" in form.text and "Payments API" in form.text
    r = new_project(server, admin)
    assert r.status_code == 200, r.text[:400]
    assert r.headers["cache-control"] == "no-store"
    tokens = set(TOKEN_RE.findall(r.text))
    assert len(tokens) == 1
    token = tokens.pop()
    assert server.svc.store.project("billing") == {"id": "billing", "name": "Billing service",
                                                   "repos": ["acme/billing", "acme/billing-ui"]}
    assert server.svc.store.project_for_ingest_token(token) == "billing"
    label = server.svc.store._q("SELECT label FROM ingest_tokens WHERE project = 'billing'")[0]["label"]
    assert label == f"portal:{ADMIN}"
    # the setup to copy names this server and project, from the real client and Action
    for text in (f"bpc connect {PUBLIC_URL} --project billing --repo .", "BPC_SERVER=" + PUBLIC_URL,
                 "BPC_PROJECT=billing", "BPC_TOKEN=", f"uses: {ACTION}", "id-token: write", "project: billing",
                 "&#34;project&#34;: &#34;billing&#34;",
                 "pip install &#39;bulletproof-compliance @ git+https://github.com/BulletproofSoftwareAI/"
                 f"bulletproof-compliance@{release.RELEASE_COMMIT}&#39;",
                 "pip install &#39;bulletproof-compliance[mcp] @ git+https://github.com/BulletproofSoftwareAI/"
                 f"bulletproof-compliance@{release.RELEASE_COMMIT}&#39;"):
        assert text in r.text, text
    # nothing a team copies names a branch or a tag: the job holds an OIDC token, the package installs hooks
    assert "@main" not in r.text and "checkout@v" not in r.text
    assert f"uses: {release.CHECKOUT}" in r.text
    assert "is not its public URL" not in r.text

    status = admin.get("/connect/billing")
    assert status.status_code == 200 and "Waiting for the first event" in status.text
    assert "First event received" not in status.text and token not in status.text
    assert "bpci_" not in status.text

    ok = server.post_record({"type": "log", "idempotency_key": "first", "attrs": {"message": "hello"}},
                            token=token, project="billing")
    assert ok.status_code == 201, ok.text
    status = admin.get("/connect/billing")
    assert "First event received ✓" in status.text and "Waiting" not in status.text
    assert "<code>log</code>" in status.text and ok.json()["record"]["received_ts"] in status.text
    assert 'href="/projects/billing"' in status.text and token not in status.text
    assert server.post_record({"type": "log", "idempotency_key": "k", "attrs": {}}, token=token).status_code == 403  # not another project


def test_another_token_for_an_existing_project(server, admin):
    r = connect(server, admin, mode="existing", project="api")
    assert r.status_code == 200, r.text[:400]
    token = TOKEN_RE.findall(r.text)[0]
    assert server.svc.store.project_for_ingest_token(token) == "api"
    assert server.svc.store.project_for_ingest_token(server.token) == "api"  # the old one still works
    assert "Created project" not in r.text
    assert server.post_record({"type": "log", "idempotency_key": "k", "attrs": {}}, token=token).status_code == 201


def test_bpcd_and_portal_records_are_not_a_first_event(server, admin):
    from bpc.server.trust import CREDENTIALS, authorise

    new_project(server, admin, repos="")
    server.svc.ledger.append("billing", type="gate_decision", actor=ADMIN,
                             actor_kind=CREDENTIALS["portal_mfa"].actor_kind,
                             assurance=authorise("portal_mfa", "gate_decision"), idempotency_key="d",
                             attrs={"decision": "approved"})
    assert "Waiting for the first event" in admin.get("/connect/billing").text


def test_ci_evidence_counts_as_a_first_event(server, admin):
    new_project(server, admin, project_id="ci", repos="acme/ci")
    tok = server.issuer.token(aud=PUBLIC_URL, repository="acme/ci", sha="ab" * 20)
    assert server.post_record({"type": "test_run", "idempotency_key": "t", "attrs": {"name": "pytest"}},
                              token=tok, project="ci").status_code == 201
    page = admin.get("/connect/ci").text
    assert "First event received ✓" in page and "<code>test_run</code>" in page and "ci_verified" in page


def test_a_project_without_repositories_gets_no_workflow(server, admin):
    r = new_project(server, admin, repos="")
    assert r.status_code == 200
    assert ACTION not in r.text and "refuses CI evidence" in r.text
    assert server.svc.store.project("billing")["repos"] == []


def test_snippets_follow_the_client_and_warn_on_an_audience_mismatch(server):
    proj = server.svc.store.project("api")
    s = setup_snippets(server.cfg, proj)
    assert json.loads(s["repo_file"]) == {"server": PUBLIC_URL, "project": "api"}
    assert f"# In {REPO}" in s["workflow"] and not s["audience_mismatch"]
    server.cfg.oidc_audience = "https://elsewhere.test"
    assert setup_snippets(server.cfg, proj)["audience_mismatch"]


# ── refusals ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("email", ["co@acme.test", "ao@acme.test", "dev@acme.test"])
def test_only_admins_connect_projects(server, email):
    c = client_for(server, email)
    assert c.get("/connect").status_code == 403
    assert c.get("/connect/api").status_code == 403
    r = connect(server, c, email=email, token=csrf(c, "/"), mode="new", project_id="x", name="X")
    assert r.status_code == 403
    r = connect(server, c, email=email, token=csrf(c, "/"), mode="existing", project="api")
    assert r.status_code == 403 and "bpci_" not in r.text
    assert server.svc.store.project("x") is None


def test_signed_out_users_are_sent_to_login_or_refused(server):
    c = TestClient(server.client.app, base_url=PUBLIC_URL)
    for path in ("/connect", "/connect/api"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"
    assert c.post("/connect", data={"mode": "existing", "project": "api"}).status_code == 401


def test_minting_needs_the_session_csrf_token_and_same_origin(server, admin):
    assert connect(server, admin, token="forged", mode="existing", project="api").status_code == 403
    assert connect(server, admin, token="", mode="new", project_id="x", name="X").status_code == 403
    server.next_step()
    r = admin.post("/connect", data={"csrf": csrf(admin), "totp": server.code(ADMIN), "mode": "existing",
                                     "project": "api"}, headers={"origin": "https://evil.test"})
    assert r.status_code == 403 and "bpci_" not in r.text
    assert server.svc.store.project("x") is None


def test_minting_needs_a_fresh_unused_code(server, admin):
    r = connect(server, admin, code="000000", mode="new", project_id="billing", name="Billing")
    assert r.status_code == 401 and "wrong or was already used" in r.text and "bpci_" not in r.text
    assert server.svc.store.project("billing") is None
    assert connect(server, admin, code="", mode="existing", project="api").status_code == 401
    ok = connect(server, admin, mode="existing", project="api")
    assert ok.status_code == 200
    code = server.code(ADMIN)  # same step, already accepted
    replay = admin.post("/connect", data={"csrf": csrf(admin), "totp": code, "mode": "existing", "project": "api"})
    assert replay.status_code == 401 and "bpci_" not in replay.text
    # a wrong code keeps what was typed, so the form can be corrected
    again = connect(server, admin, code="000000", mode="new", project_id="kept", name="Kept name", repos="acme/k")
    assert 'value="kept"' in again.text and 'value="Kept name"' in again.text and "acme/k" in again.text


def test_minting_refreshes_the_session_mfa_time(server, admin, monkeypatch):
    calls = []
    store = server.svc.store
    real = store.refresh_mfa
    monkeypatch.setattr(store, "refresh_mfa", lambda sid: (calls.append(sid), real(sid)))
    assert connect(server, admin, code="000000", mode="existing", project="api").status_code == 401
    assert calls == []
    assert connect(server, admin, mode="existing", project="api").status_code == 200
    assert len(calls) == 1


@pytest.mark.parametrize("override, message", [
    ({"project_id": "Billing"}, "project id must be"),
    ({"project_id": ""}, "project id must be"),
    ({"project_id": "-billing"}, "project id must be"),
    ({"project_id": "a" * 64}, "project id must be"),
    ({"project_id": "bpc.billing"}, "reserved"),
    ({"name": "   "}, "Give the project a name"),
    ({"name": "n" * 201}, "Give the project a name"),
    ({"repos": "acme"}, "owner/name"),
    ({"repos": "acme/billing/extra"}, "owner/name"),
    ({"repos": "/billing"}, "owner/name"),
    ({"repos": "acme/"}, "owner/name"),
])
def test_new_projects_are_validated_like_bpcd_project_add(server, admin, override, message):
    before = server.svc.store.projects()
    r = new_project(server, admin, **override)
    assert r.status_code == 422 and message in r.text and "bpci_" not in r.text, r.text[:400]
    assert server.svc.store.projects() == before


def test_invalid_input_does_not_spend_the_code(server, admin):
    server.next_step()
    code = server.code(ADMIN)
    bad = admin.post("/connect", data={"csrf": csrf(admin), "totp": code, "mode": "new", "project_id": "Bad",
                                       "name": "Bad"})
    assert bad.status_code == 422
    good = admin.post("/connect", data={"csrf": csrf(admin), "totp": code, "mode": "new", "project_id": "good",
                                        "name": "Good"})
    assert good.status_code == 200 and TOKEN_RE.search(good.text)


def test_duplicate_project_ids_are_refused_before_the_code_is_spent(server, admin):
    server.next_step()
    code = server.code(ADMIN)
    r = admin.post("/connect", data={"csrf": csrf(admin), "totp": code, "mode": "new", "project_id": "api",
                                     "name": "Another"})
    assert r.status_code == 409 and "already exists" in r.text and "bpci_" not in r.text
    assert server.svc.store.project("api")["name"] == "Payments API"
    ok = admin.post("/connect", data={"csrf": csrf(admin), "totp": code, "mode": "existing", "project": "api"})
    assert ok.status_code == 200 and TOKEN_RE.search(ok.text)


def test_a_project_created_meanwhile_is_reported_not_crashed(server, admin, monkeypatch):
    store = server.svc.store
    real = store.add_project

    def racing(pid, name, repos=None):
        real(pid, "created elsewhere")
        return real(pid, name, repos)

    monkeypatch.setattr(store, "add_project", racing)
    r = new_project(server, admin)
    assert r.status_code == 409 and "already exists" in r.text and "bpci_" not in r.text


def test_unknown_projects_and_modes(server, admin):
    assert admin.get("/connect/nope").status_code == 404
    r = connect(server, admin, mode="existing", project="nope")
    assert r.status_code == 404 and "bpci_" not in r.text
    r = connect(server, admin, mode="delete", project="api")
    assert r.status_code == 422 and "bpci_" not in r.text


def test_user_input_is_escaped(server, admin):
    r = new_project(server, admin, name="<script>alert(1)</script>")
    assert r.status_code == 200 and "<script>alert" not in r.text and "&lt;script&gt;" in r.text


def test_every_setup_snippet_is_pinned_to_a_full_commit(server):
    snippets = setup_snippets(server.cfg, {"id": "api", "name": "API", "repos": [REPO]})
    pinned = re.compile("@" + "[0-9a-f]" * 40 + r"\b")
    uses = [ln for ln in snippets["workflow"].splitlines() if "uses:" in ln]
    assert len(uses) == 2 and all(pinned.search(ln) for ln in uses), uses
    for key in ("connect", "mcp"):
        assert pinned.search(snippets[key].splitlines()[0]), snippets[key]
    assert len(release.RELEASE_COMMIT) == 40 and set(release.RELEASE_COMMIT) <= set("0123456789abcdef")
    assert release.RELEASE_COMMIT in ACTION


def test_step_up_failures_are_limited_when_minting_a_token(server, admin):
    for _ in range(5):
        r = new_project(server, admin, code="000000")
        assert r.status_code == 401
    # the fifth wrong code ended the session; a correct code can no longer be tried with it
    assert admin.get("/connect", follow_redirects=False).status_code == 303
    assert server.svc.store.project("billing") is None
