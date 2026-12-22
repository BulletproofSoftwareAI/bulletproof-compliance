"""Portal: TOTP sign-in, gate decisions with step-up, document issuing, and the end-to-end slice."""

import re
import uuid

import pytest
from fastapi.testclient import TestClient

from bpc.core.bundle import export_bundle
from bpc.core.verify import verify_bundle
from bpc.docs.pdf import validate_seal
from bpc.server.app import run_sync_once

from .conftest import PASSWORD, PUBLIC_URL, REPO


def fresh_client(server) -> TestClient:
    return TestClient(server.client.app, base_url=PUBLIC_URL)


def login_form(server, client, email, password=PASSWORD, code=None):
    page = client.get("/login")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return client.post("/login", data={"email": email, "password": password, "csrf": csrf,
                                       "totp": code if code is not None else server.code(email)},
                       follow_redirects=False)


def open_gate(server, actor="dev@acme.test"):
    r = server.post_record({"type": "gate_request", "idempotency_key": uuid.uuid4().hex, "actor": actor,
                            "attrs": {"title": "Ship payments v2", "repo": REPO, "pr": 7}})
    assert r.status_code == 201, r.text
    return r.json()["gate_id"]


def decide(server, gid, decision="approved", code=None, email="ao@acme.test",
           reason="Reviewed the change and the test evidence"):
    server.next_step()
    data = {"decision": decision, "reason": reason, "totp": code if code is not None else server.code(email),
            "csrf": server.csrf(f"/gates/{gid}")}
    return server.client.post(f"/gates/{gid}/decide", data=data, follow_redirects=False)


# ── sign-in ──────────────────────────────────────────────────────────────────


def test_signed_out_users_are_sent_to_login(server):
    for path in ("/", "/gates", "/projects/api"):
        r = server.client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login"


def test_login_with_password_and_totp(server):
    server.login("dev@acme.test")
    page = server.client.get("/")
    assert page.status_code == 200 and "dev@acme.test" in page.text and "Payments API" in page.text
    cookie = next(c for c in server.client.cookies.jar if c.name == "bpc_session")
    assert cookie.secure


@pytest.mark.parametrize("case", ["bad-password", "bad-code", "unknown-user"])
def test_login_failures_look_identical(server, case):
    c = fresh_client(server)
    server.next_step()
    email = "nobody@acme.test" if case == "unknown-user" else "dev@acme.test"
    password = "wrong password!!" if case == "bad-password" else PASSWORD
    code = "000000" if case == "bad-code" else (server.code(email) if case != "unknown-user" else "123456")
    r = login_form(server, c, email, password, code)
    assert r.status_code == 401 and "Email, password or code is incorrect." in r.text
    assert "bpc_session" not in c.cookies


def test_a_totp_code_works_only_once(server):
    server.next_step()
    code = server.code("dev@acme.test")
    assert login_form(server, fresh_client(server), "dev@acme.test", code=code).status_code == 303
    assert login_form(server, fresh_client(server), "dev@acme.test", code=code).status_code == 401


def test_repeated_failures_are_throttled_even_with_the_right_password(server):
    c = fresh_client(server)
    for _ in range(5):
        assert login_form(server, c, "dev@acme.test", code="000000").status_code == 401
    server.next_step()
    assert login_form(server, c, "dev@acme.test").status_code == 429


def test_login_needs_the_form_token(server):
    c = fresh_client(server)
    server.next_step()
    r = c.post("/login", data={"email": "dev@acme.test", "password": PASSWORD,
                               "totp": server.code("dev@acme.test"), "csrf": "forged"}, follow_redirects=False)
    assert r.status_code == 403


def test_logout_ends_the_session(server):
    server.login("dev@acme.test")
    sid = server.client.cookies["bpc_session"]
    r = server.client.post("/logout", data={"csrf": server.csrf()}, follow_redirects=False)
    assert r.status_code == 303
    assert server.svc.store.session(sid) is None
    stale = fresh_client(server)
    stale.cookies.set("bpc_session", sid, domain="bpcd.test")
    assert stale.get("/", follow_redirects=False).status_code == 303


# ── gates ────────────────────────────────────────────────────────────────────


def test_authorised_official_approves_a_gate_with_a_fresh_code(server):
    gid = open_gate(server)
    server.login("ao@acme.test")
    assert "Record decision" in server.client.get(f"/gates/{gid}").text
    r = decide(server, gid)
    assert r.status_code == 303, r.text
    gate = server.svc.store.gate(gid)
    assert gate["status"] == "approved" and gate["decided_by"] == "ao@acme.test"
    rec = server.svc.ledger.get("api", gate["decision_seq"])
    assert (rec["type"], rec["assurance"], rec["actor_kind"]) == ("gate_decision", "human_mfa", "human")
    assert rec["attrs"]["decision"] == "approved" and rec["attrs"]["pr"] == 7
    assert server.svc.ledger.actor_identity(rec["actor_ref"]) == "ao@acme.test"
    st = server.client.get(f"/v1/projects/api/gates/{gid}", headers={"Authorization": f"Bearer {server.token}"})
    assert st.json()["status"] == "approved"
    assert decide(server, gid).status_code == 409  # cannot be decided twice


def test_developers_cannot_decide_gates(server):
    gid = open_gate(server, actor="agent@acme.test")  # not the decider, so only the role check can refuse
    server.login("dev@acme.test")
    assert "Record decision" not in server.client.get(f"/gates/{gid}").text
    r = decide(server, gid, email="dev@acme.test")
    assert r.status_code == 403 and "Your role cannot decide gates." in r.text
    assert server.svc.store.gate(gid)["status"] == "open"


def test_open_gate_page_names_who_can_decide(server):
    """DECIDE_ROLES or admin (User.has), never the requester: the page says so, like controls.html."""
    gid = open_gate(server, actor="agent@acme.test")
    server.login("dev@acme.test")
    page = server.client.get(f"/gates/{gid}").text
    assert ("Waiting for an authorised official or compliance officer (or an admin) "
            "other than the requester.") in page, page[-800:]


def test_requester_cannot_decide_their_own_gate(server):
    gid = open_gate(server, actor="ao@acme.test")
    server.login("ao@acme.test")
    r = decide(server, gid)
    assert r.status_code == 403 and "someone else" in r.text


def test_decision_needs_an_unused_code(server):
    gid = open_gate(server)
    server.login("ao@acme.test")
    login_code = server.code("ao@acme.test")  # the step used to sign in
    r = server.client.post(f"/gates/{gid}/decide", data={
        "decision": "approved", "reason": "ok", "totp": login_code, "csrf": server.csrf(f"/gates/{gid}")})
    assert r.status_code == 401
    assert decide(server, gid, code="123456").status_code == 401
    assert server.svc.store.gate(gid)["status"] == "open"


def test_decision_needs_the_session_csrf_token_and_same_origin(server):
    gid = open_gate(server)
    server.login("ao@acme.test")
    server.next_step()
    base = {"decision": "approved", "reason": "ok", "totp": server.code("ao@acme.test")}
    assert server.client.post(f"/gates/{gid}/decide", data={**base, "csrf": "forged"}).status_code == 403
    r = server.client.post(f"/gates/{gid}/decide", data={**base, "csrf": server.csrf(f"/gates/{gid}")},
                           headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert server.svc.store.gate(gid)["status"] == "open"


def test_decision_input_is_validated(server):
    gid = open_gate(server)
    server.login("ao@acme.test")
    assert decide(server, gid, decision="maybe").status_code == 422
    assert decide(server, gid, reason="   ").status_code == 422


# ── documents and the end-to-end slice ──────────────────────────────────────


def test_end_to_end_sync_ci_gate_issue_download_verify(server, tmp_path):
    reports = run_sync_once(server.svc)
    assert reports[0].appended == 3 and not reports[0].errors  # change, approval, merge
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO, sha="c2" * 20)
    assert server.post_record({"type": "test_run", "idempotency_key": "run-1",
                               "attrs": {"name": "pytest", "status": "passed"}}, token=tok).status_code == 201
    server.post_record({"type": "agent_session", "idempotency_key": "s1", "actor": "dev@acme.test",
                        "attrs": {"repo": REPO, "branch": "feat/rl", "model": "claude-opus-5-5"}})
    gid = open_gate(server)
    server.login("ao@acme.test")
    assert decide(server, gid).status_code == 303

    co = fresh_client(server)
    server.login("co@acme.test", co)
    page = co.get("/projects/api")
    assert "Issue AI provenance record" in page.text
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    r = co.post("/projects/api/documents", data={"csrf": csrf, "repo": REPO, "pr": "7"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    doc_page = co.get(r.headers["location"])
    ledger = server.svc.ledger
    ledger.place_hold("api", 1, holder="litigation:case-7", reason="unrelated hold")  # not this document's
    doc_page = co.get(r.headers["location"])
    doc_rec = next(x for x in ledger.records("api") if x["type"] == "document.issued")
    mine = len(ledger.holds("api", holder=f"doc:{doc_rec['attrs']['doc_id']}:v1"))
    assert 0 < mine < len(ledger.holds("api"))
    assert doc_page.status_code == 200 and f"{mine} under legal hold for this document" in doc_page.text
    pdf = co.get(r.headers["location"] + "/files/pdf")
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    (tmp_path / "doc.pdf").write_bytes(pdf.content)
    assert validate_seal(pdf.content, cert_path=server.cfg.seal_cert).ok
    md = co.get(r.headers["location"] + "/files/md").text
    assert "Ship payments v2" in md and "human_mfa" in md and "ci_verified" in md
    assert "**satisfied**" in md and "not-satisfied" not in md
    assert co.get(r.headers["location"] + "/files/../../etc").status_code == 404

    report = verify_bundle(export_bundle(server.svc.ledger, tmp_path / "bundle.tar"),
                           anchor_public_key=server.svc.signer.public_key)
    assert report.ok, report.errors


def test_only_compliance_officers_issue_documents(server):
    run_sync_once(server.svc)
    server.login("dev@acme.test")
    page = server.client.get("/projects/api")
    assert "Issue AI provenance record" not in page.text
    r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), "repo": REPO, "pr": "7"})
    assert r.status_code == 403


def test_issue_rejects_repos_outside_the_project(server):
    run_sync_once(server.svc)
    server.login("co@acme.test")
    r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), "repo": "acme/web", "pr": "7"})
    assert r.status_code == 422
    r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), "repo": REPO, "pr": "99"})
    assert r.status_code == 422 and "no change records" in r.text


def test_document_files_need_a_session(server):
    run_sync_once(server.svc)
    server.login("co@acme.test")
    r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), "repo": REPO, "pr": "7"},
                           follow_redirects=False)
    anon = fresh_client(server)
    assert anon.get(r.headers["location"] + "/files/pdf", follow_redirects=False).status_code == 303


def test_render_failure_is_a_clear_503_not_a_crash(server, monkeypatch):
    from bpc.docs import issue as issue_mod
    from bpc.docs.pdf import PdfError

    def broken(_html):
        raise PdfError("renderer unavailable")

    monkeypatch.setattr(issue_mod, "render_pdf", broken)
    run_sync_once(server.svc)
    server.login("co@acme.test")
    r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), "repo": REPO, "pr": "7"})
    assert r.status_code == 503 and "could not be rendered" in r.text


def test_compliance_officer_issues_a_conformance_report_and_downloads_it(server):
    run_sync_once(server.svc)
    server.login("co@acme.test")
    page = server.client.get("/projects/api")
    assert 'value="nist-ssdf-1.1"' in page.text and "change-management pack" in page.text
    r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), "kind": "conformance",
                                                            "framework": "nist-ssdf-1.1"}, follow_redirects=False)
    assert r.status_code == 303, r.text
    doc_page = server.client.get(r.headers["location"])
    assert "NIST SP 800-218 Secure Software Development Framework v1.1: conformance report" in doc_page.text
    oscal = server.client.get(r.headers["location"] + "/files/oscal.json")
    assert oscal.status_code == 200 and "assessment-results" in oscal.json()
    assert server.client.get(r.headers["location"] + "/files/vex.json").status_code == 404  # not an output here
    listing = server.client.get("/projects/api").text
    assert "conformance report v1" in listing


def test_change_pack_needs_an_ended_period_and_valid_dates(server):
    run_sync_once(server.svc)
    server.login("co@acme.test")

    def post(**form):
        return server.client.post("/projects/api/documents",
                                  data={"csrf": server.csrf(), "kind": "change-pack", **form}, follow_redirects=False)

    assert post(**{"from": "2026-10-01", "to": "2999-01-01"}).status_code == 422
    assert post(**{"from": "yesterday", "to": "today"}).status_code == 422
    r = post(**{"from": "2026-01-01", "to": "2026-02-01"})
    assert r.status_code == 303, r.text
    md = server.client.get(r.headers["location"] + "/files/md").text
    assert "No changes were merged in the period." in md


def test_unknown_report_kinds_and_frameworks_are_refused(server):
    server.login("co@acme.test")
    for form in ({"kind": "nope"}, {"kind": "conformance", "framework": "iso-9001"}):
        r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), **form})
        assert r.status_code == 422, form
    server.login("dev@acme.test")
    r = server.client.post("/projects/api/documents", data={"csrf": server.csrf(), "kind": "conformance",
                                                            "framework": "nist-ssdf-1.1"})
    assert r.status_code == 403


def test_wrong_step_up_codes_are_counted_and_end_the_session(server):
    """A session cookie alone must not allow unlimited guesses at the six-digit code (5 per 15 minutes)."""
    gid = open_gate(server)
    server.login("ao@acme.test")
    token = server.csrf(f"/gates/{gid}")
    form = {"decision": "approved", "reason": "ok", "csrf": token}
    for attempt in range(5):
        r = server.client.post(f"/gates/{gid}/decide", data={**form, "totp": "000000"}, follow_redirects=False)
        assert r.status_code == 401, attempt
    # the fifth failure ended the session: even the right code is refused now, and the gate stays open
    server.next_step()
    r = server.client.post(f"/gates/{gid}/decide", data={**form, "totp": server.code("ao@acme.test")},
                           follow_redirects=False)
    assert r.status_code == 401 and "Sign in first" in r.text
    assert server.svc.store.gate(gid)["status"] == "open"
    # signing in again does not reset the count: step-ups stay refused until the failures age out
    server.login("ao@acme.test")
    assert decide(server, gid).status_code == 401
    assert server.svc.store.gate(gid)["status"] == "open"
    assert server.client.get("/", follow_redirects=False).status_code == 303  # that attempt ended this session too


def test_step_up_lockout_expires_and_does_not_touch_other_users(server):
    gid = open_gate(server)
    throttle = server.svc.step_up_throttle
    now = [1000.0]
    throttle._clock = lambda: now[0]
    server.login("ao@acme.test")
    for _ in range(4):
        assert decide(server, gid, code="000000").status_code == 401
    assert decide(server, gid).status_code == 303  # four failures are under the limit
    gid2 = open_gate(server)
    assert decide(server, gid2, code="000000").status_code == 401  # the fifth within the window
    co = TestClient(server.client.app, base_url=PUBLIC_URL)
    server.login("co@acme.test", co)  # another user is not affected
    server.next_step()
    token = re.search(r'name="csrf" value="([^"]+)"', co.get(f"/gates/{gid2}").text).group(1)
    r = co.post(f"/gates/{gid2}/decide", data={"decision": "approved", "reason": "ok", "csrf": token,
                                               "totp": server.code("co@acme.test")}, follow_redirects=False)
    assert r.status_code == 303
    now[0] += 901  # the window has passed
    gid3 = open_gate(server)
    server.login("ao@acme.test")
    assert decide(server, gid3).status_code == 303


def test_a_law_that_no_control_speaks_to_can_still_be_reported(server, monkeypatch):
    from dataclasses import replace

    from bpc.controls.frameworks import FRAMEWORKS

    law = replace(FRAMEWORKS["gdpr-2016-679"], id="utopia-1", title="Privacy Act of Utopia")
    monkeypatch.setitem(FRAMEWORKS, "utopia-1", law)
    co = fresh_client(server)
    server.login("co@acme.test", co)
    assert "Privacy Act of Utopia" in co.get("/projects/api").text
