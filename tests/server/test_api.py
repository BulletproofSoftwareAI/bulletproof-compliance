"""The ingest API: the credential decides what may be written and at what assurance."""

import base64
import uuid

import pytest
from fastapi.testclient import TestClient

from bpc.server.app import SingleProcessError, create_app

from .conftest import PUBLIC_URL, REPO


def body(**kw):
    return {"type": "agent_action", "idempotency_key": uuid.uuid4().hex, "actor": "dev@acme.test",
            "attrs": {"repo": REPO, "tool": "Edit"}, **kw}


def test_ingest_token_writes_declared_agent_records_with_a_receipt(server):
    r = server.post_record(body(payload_b64=base64.b64encode(b"diff --git").decode()))
    assert r.status_code == 201, r.text
    rec = r.json()["record"]
    assert (rec["assurance"], rec["actor_kind"], rec["project"]) == ("declared", "agent", "api")
    assert r.json()["receipt"]["payloadType"] == "application/vnd.bpc.receipt.v1+json"
    assert server.svc.ledger.read_payload("api", rec["seq"]) == b"diff --git"


def test_replay_is_idempotent_and_a_conflicting_replay_is_409(server):
    b = body()
    first, again = server.post_record(b), server.post_record(b)
    assert (first.status_code, again.status_code) == (201, 200)
    assert again.json()["replayed"] and again.json()["record"] == first.json()["record"]
    assert server.post_record({**b, "attrs": {"tool": "Bash"}}).status_code == 409


@pytest.mark.parametrize("rtype", ["review", "approval", "merge", "gate_decision", "test_run", "risk_acceptance",
                                   "document.issued", "erasure", "legal_hold.placed"])
def test_ingest_token_cannot_write_verified_record_types(server, rtype):
    r = server.post_record(body(type=rtype))
    assert r.status_code == 403, r.text


@pytest.mark.parametrize("field,value", [("assurance", "platform_verified"), ("assurance", "declared"),
                                         ("actor_kind", "human")])
def test_callers_cannot_choose_assurance_or_actor_kind(server, field, value):
    r = server.post_record(body(**{field: value}))
    assert r.status_code == 403 and "the server sets them" in r.json()["error"]


def test_credentials_are_checked(server):
    assert server.post_record(body(), token=server.other_token).status_code == 403  # other project's token
    assert server.post_record(body(), token="bpci_" + "x" * 43).status_code == 401
    assert server.client.post("/v1/projects/api/records", json=body()).status_code == 401
    assert server.post_record(body(), token="garbage").status_code == 401
    server.svc.store.revoke_ingest_token(server.token)
    assert server.post_record(body()).status_code == 401


@pytest.mark.parametrize("b,status", [
    ({"type": "agent_action", "idempotency_key": "k", "surprise": 1}, 422),
    ({"type": 5, "idempotency_key": "k"}, 422),
    ({"type": "agent_action"}, 422),
    ({"type": "agent_action", "idempotency_key": "k", "attrs": []}, 422),
    ({"type": "agent_action", "idempotency_key": "k", "payload_b64": "!!!"}, 422),
    ({"type": "agent_action", "idempotency_key": "k", "client_ts": "yesterday"}, 422),
    ({"type": "agent_action", "idempotency_key": "k", "classification": "secret"}, 422),
])
def test_malformed_bodies_are_rejected(server, b, status):
    assert server.post_record(b).status_code == status


def test_non_object_and_oversized_bodies(server):
    h = {"Authorization": f"Bearer {server.token}", "Content-Type": "application/json"}
    assert server.client.post("/v1/projects/api/records", content=b"[1]", headers=h).status_code == 422
    assert server.client.post("/v1/projects/api/records", content=b"{not json", headers=h).status_code == 422
    server.cfg.max_body_bytes = 1000
    big = body(payload_b64=base64.b64encode(b"x" * 2000).decode())
    assert server.post_record(big).status_code == 413


def test_github_oidc_token_writes_ci_verified_records_with_server_set_ci_context(server):
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO, sha="c2" * 20)
    r = server.post_record({"type": "test_run", "idempotency_key": "run-42",
                            "attrs": {"name": "pytest", "status": "passed"}}, token=tok)
    assert r.status_code == 201, r.text
    rec = r.json()["record"]
    assert (rec["assurance"], rec["actor_kind"]) == ("ci_verified", "ci")
    assert rec["attrs"]["ci"]["sha"] == "c2" * 20 and rec["attrs"]["ci"]["repository"] == REPO
    actor = server.svc.ledger.actor_identity(rec["actor_ref"])
    assert actor.startswith(f"github-actions:{REPO}/.github/workflows/ci.yml")


def test_ci_evidence_sent_twice_is_stored_once(server):
    """What action/ingest and action/resend rely on: a try repeated in one run attempt gets the stored record
    back, and the same evidence sent from a later attempt gets 409 when the first try had arrived after all."""
    body = {"type": "test_run", "idempotency_key": "gha:71:1:tests:pytest:test_run:0f",
            "attrs": {"name": "pytest", "status": "passed"}, "payload_b64": "PHRlc3RzdWl0ZS8+"}
    kept = {**body, "client_ts": "2026-12-22T09:00:00.000000Z"}

    def post(record, attempt):
        return server.post_record(record, token=server.issuer.token(aud=PUBLIC_URL, repository=REPO, run_id="71",
                                                                    run_attempt=attempt))
    first, again = post(body, "1"), post(body, "1")
    assert (first.status_code, again.status_code) == (201, 200), again.text
    assert again.json()["replayed"] is True and again.json()["record"] == first.json()["record"]
    # The first record names no time, so nothing shows that it is as old as the kept one says.
    for sent, attempt, same in ((body, "2", True), (kept, "1", False), (kept, "2", False)):
        conflict = post(sent, attempt)
        assert conflict.status_code == 409 and conflict.json()["already_stored"] is same, conflict.text
    # Not arrived before: the kept record is stored with the time it was made and the same run and commit.
    late = post({**kept, "idempotency_key": "gha:71:1:image:grype:scan"}, "2")
    assert late.status_code == 201 and late.json()["record"]["client_ts"] == kept["client_ts"], late.text
    assert late.json()["record"]["attrs"]["ci"]["sha"] == first.json()["record"]["attrs"]["ci"]["sha"]


KEPT = {"type": "test_run", "idempotency_key": "gha:71:1:tests:pytest:test_run:0f",
        "attrs": {"name": "pytest", "status": "passed"}, "payload_b64": "PHRlc3RzdWl0ZS8+"}


@pytest.mark.parametrize("first,claims", [
    ({"attrs": {"name": "pytest", "status": "failed"}}, {}), ({"type": "scan"}, {}),
    ({"attrs": {**KEPT["attrs"], "count": 1}}, {}), ({"payload_b64": "PGEvPg=="}, {}),
    ({"payload_b64": None}, {}), ({"classification": "public"}, {}), ({}, {"run_id": "70"}), ({}, {"sha": "b2" * 20})])
def test_a_conflict_with_another_record_does_not_say_the_evidence_is_stored(server, first, claims):
    def post(record, **more):
        return server.post_record(record, token=server.issuer.token(**{"aud": PUBLIC_URL, "repository": REPO, "run_id": "71", **more}))
    stored = post({**KEPT, **first}, **claims)
    assert stored.status_code == 201, stored.text
    r = post(KEPT, run_attempt="2")
    assert r.status_code == 409 and r.json()["already_stored"] is False, r.text
    assert set(r.json()) == {"error", "already_stored"}  # nothing of the record that has the key
    assert stored.json()["record"]["hash"] not in r.text and "failed" not in r.text


@pytest.mark.parametrize("assurance", ["ci_verified", "declared", "platform_verified"])
def test_only_a_ci_verified_record_is_said_to_be_the_evidence(server, assurance):
    """One an ingest token wrote under such a key before the server refused that, alike in all but its assurance."""
    def post(attempt):
        return server.post_record(KEPT, token=server.issuer.token(aud=PUBLIC_URL, repository=REPO, run_id="71", run_attempt=attempt))
    ci = post("1").json()["record"]["attrs"]["ci"]
    server.svc.ledger.append("api", type="test_run", actor_kind="ci", assurance=assurance, idempotency_key="gha:71:1:other",
                             payload=base64.b64decode(KEPT["payload_b64"]), attrs={**KEPT["attrs"], "ci": ci})
    r = server.post_record({**KEPT, "idempotency_key": "gha:71:1:other"},
                           token=server.issuer.token(aud=PUBLIC_URL, repository=REPO, run_id="71", run_attempt="2"))
    assert r.status_code == 409 and r.json()["already_stored"] is (assurance == "ci_verified"), r.text


@pytest.mark.parametrize("stored,sent,same", [
    ("2026-12-27T09:00:00.000000Z", "2026-10-01T09:00:00.000000Z", False),
    ("2026-10-01T09:00:00.000000Z", "2026-12-27T09:00:00.000000Z", False),
    ("2026-10-01T09:00:00.000000Z", "2026-10-01T09:00:00.000000Z", True),
    (None, "2026-10-01T09:00:00.000000Z", False), ("2026-10-01T09:00:00.000000Z", None, True)])
def test_evidence_made_at_another_time_is_other_evidence(server, stored, sent, same):
    def post(client_ts, attempt):
        return server.post_record({**KEPT, "client_ts": client_ts}, token=server.issuer.token(
            aud=PUBLIC_URL, repository=REPO, run_id="71", run_attempt=attempt))
    assert post(stored, "1").status_code == 201
    r = post(sent, "2")
    assert r.status_code == 409 and r.json()["already_stored"] is same, r.text


@pytest.mark.parametrize("attempt", ["1", "2"])
def test_a_record_whose_stored_file_is_damaged_is_not_delivered(server, attempt):
    def post(attempt):
        return server.post_record(KEPT, token=server.issuer.token(aud=PUBLIC_URL, repository=REPO, run_id="71", run_attempt=attempt))
    path = server.svc.ledger.blob_path("api", post("1").json()["record"]["payload_ref"])
    assert post("1").status_code == 200
    path.chmod(0o600)
    path.write_bytes(path.read_bytes()[:-len("<testsuite/>")])  # only the salt is left
    r = post(attempt)
    assert r.status_code == 409 and r.json()["already_stored"] is False, r.text


def test_an_erased_file_is_not_said_to_be_stored(server):
    def post(attempt):
        return server.post_record(KEPT, token=server.issuer.token(aud=PUBLIC_URL, repository=REPO, run_id="71", run_attempt=attempt))
    seq = post("1").json()["record"]["seq"]
    server.svc.ledger.erase("api", seq, reason="subject request", legal_basis="GDPR Art. 17")
    assert post("2").json()["already_stored"] is False


def test_an_ingest_token_learns_nothing_more_from_a_conflict(server):
    b = body(idempotency_key="shared")
    assert server.post_record(b).status_code == 201
    r = server.post_record({**b, "client_ts": "2026-12-22T09:00:00.000000Z"})
    assert r.status_code == 409 and set(r.json()) == {"error"}


@pytest.mark.parametrize("key", ["gha:71:1:tests:pytest:test_run:0f", "gha:", "gh:acme/api#7@" + "a1" * 20])
def test_an_ingest_token_cannot_take_a_key_of_ci_or_of_the_github_sync(server, key):
    r = server.post_record(body(idempotency_key=key))
    assert r.status_code == 403 and "idempotency_key" in r.json()["error"], r.text
    assert not any(x["idempotency_key"] == key for x in server.svc.ledger.records("api"))
    for other in (f"x{key}", "gh-7", "gate:7"):
        assert server.post_record(body(idempotency_key=other)).status_code == 201


def test_ci_cannot_take_a_key_of_the_github_sync(server):
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO)
    r = server.post_record({**KEPT, "idempotency_key": f"gh:{REPO}#7:merge"}, token=tok)
    assert r.status_code == 403 and "idempotency_key" in r.json()["error"], r.text


def test_oidc_callers_cannot_forge_ci_context_or_actor(server):
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO)
    forged = {"type": "test_run", "idempotency_key": "x", "attrs": {"ci": {"sha": "f" * 40}}}
    assert server.post_record(forged, token=tok).status_code == 422
    assert server.post_record({"type": "test_run", "idempotency_key": "y", "actor": "ceo"},
                              token=tok).status_code == 422


def test_oidc_tokens_are_scoped_to_connected_repos_and_record_types(server):
    other_repo = server.issuer.token(aud=PUBLIC_URL, repository="evil/fork")
    assert server.post_record({"type": "test_run", "idempotency_key": "a"}, token=other_repo).status_code == 403
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO)
    assert server.post_record({"type": "approval", "idempotency_key": "b"}, token=tok).status_code == 403
    assert server.post_record({"type": "test_run", "idempotency_key": "c"}, token=tok, project="web").status_code == 403


def test_spoofed_oidc_tokens_are_rejected(server):
    from cryptography.hazmat.primitives.asymmetric import rsa

    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    for tok in (server.issuer.token(aud=PUBLIC_URL, repository=REPO, key=other),
                server.issuer.token(aud="https://other", repository=REPO)):
        assert server.post_record({"type": "test_run", "idempotency_key": "z"}, token=tok).status_code == 401


def test_gate_request_opens_one_gate_and_reports_status(server):
    b = body(type="gate_request", attrs={"title": "Deploy payments v2", "repo": REPO, "pr": 7})
    first, again = server.post_record(b), server.post_record(b)
    assert first.status_code == 201 and first.json()["gate_id"] == again.json()["gate_id"]
    gid = first.json()["gate_id"]
    st = server.client.get(f"/v1/projects/api/gates/{gid}", headers={"Authorization": f"Bearer {server.token}"})
    assert st.json()["status"] == "open" and st.json()["title"] == "Deploy payments v2"
    other = server.client.get(f"/v1/projects/web/gates/{gid}",
                              headers={"Authorization": f"Bearer {server.other_token}"})
    assert other.status_code == 404
    assert server.post_record(body(type="gate_request", attrs={})).status_code == 422


def test_public_endpoints_and_security_headers(server):
    h = server.client.get("/healthz")
    assert h.json()["ok"] and "projects" not in h.json()
    assert "default-src 'self'" in h.headers["content-security-policy"]
    assert h.headers["x-frame-options"] == "DENY"
    jwk = server.client.get("/.well-known/jwks.json").json()["keys"][0]
    assert jwk["kid"] == server.svc.signer.kid and jwk["crv"] == "Ed25519"
    server.post_record(body())
    server.svc.ledger.checkpoint()
    cps = server.client.get("/v1/checkpoints/latest").json()
    assert cps["global"]["size"] == 1 and list(cps) == ["global"]
    assert server.client.get("/docs").status_code == 404 and server.client.get("/openapi.json").status_code == 404


def test_a_second_server_on_the_same_data_dir_refuses_to_start(server):
    app = create_app(server.cfg, run_jobs=False)
    with pytest.raises(SingleProcessError, match="exactly one worker"):
        with TestClient(app, base_url=PUBLIC_URL):
            pass


def test_multiple_workers_are_refused(server, monkeypatch):
    monkeypatch.setenv("WEB_CONCURRENCY", "2")
    with pytest.raises(SingleProcessError, match="WEB_CONCURRENCY"):
        with TestClient(create_app(server.cfg, run_jobs=False), base_url=PUBLIC_URL):
            pass


def test_background_jobs_checkpoint_and_sync(server):
    import time

    server.cfg.checkpoint_interval_s = 1
    server.cfg.sync_interval_s = 1
    server.client.__exit__(None, None, None)  # release the data-dir lock held by the fixture's app
    app = create_app(server.cfg, github_client_factory=server.github.client, run_jobs=True)
    with TestClient(app, base_url=PUBLIC_URL) as c:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            svc = c.app.state.svc
            if svc.ledger.size("api") >= 3 and any(cp["project"] == "api" for cp in svc.ledger.checkpoints()):
                break
            time.sleep(0.2)
        assert svc.ledger.size("api") >= 3, "sync job did not run"
        assert any(cp["project"] == "api" for cp in svc.ledger.checkpoints()), "checkpoint job did not run"
        assert svc.last_sync["acme/api"]["errors"] == []


# ── CI policy: which refs and workflows may send ci_verified evidence ────────


def _ci(server, key, **claims):
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO, **claims)
    return server.post_record({"type": "test_run", "idempotency_key": key,
                               "attrs": {"name": "pytest", "status": "passed"}}, token=tok)


@pytest.mark.parametrize("claims", [
    # a pushed feature branch: the pusher wrote the workflow
    {"ref": "refs/heads/feature/x", "workflow_ref": f"{REPO}/.github/workflows/evil.yml@refs/heads/feature/x"},
    # a pull request
    {"ref": "refs/pull/7/merge", "workflow_ref": f"{REPO}/.github/workflows/ci.yml@refs/pull/7/merge",
     "event_name": "pull_request"},
    # a tag anyone with push access can create
    {"ref": "refs/tags/v9", "workflow_ref": f"{REPO}/.github/workflows/ci.yml@refs/tags/v9"},
    # main, but the workflow that started the run is from another ref or another repository
    {"workflow_ref": f"{REPO}/.github/workflows/ci.yml@refs/heads/feature/x"},
    {"workflow_ref": "evil/fork/.github/workflows/ci.yml@refs/heads/main"},
    {"workflow_ref": f"{REPO}/.github/workflows/sub/dir.yml@refs/heads/main"},
    # a trusted caller is not enough when the job is defined in an untrusted reusable workflow, or the reverse
    {"job_workflow_ref": "evil/shared/.github/workflows/ci.yml@refs/heads/main"},
    {"job_workflow_ref": f"{REPO}/.github/workflows/ci.yml@refs/heads/feature/x"},
])
def test_oidc_tokens_from_untrusted_refs_or_workflows_are_not_ci_verified(server, claims):
    before = server.svc.ledger.size("api")
    r = _ci(server, "untrusted", **claims)
    assert r.status_code == 403 and "CI policy" in r.json()["error"], r.text
    assert server.svc.ledger.size("api") == before  # nothing stored, at any assurance
    # the read endpoints refuse the same token
    tok = server.issuer.token(aud=PUBLIC_URL, repository=REPO, **claims)
    assert server.client.get("/v1/projects/api/status",
                             headers={"Authorization": f"Bearer {tok}"}).status_code == 403


def test_default_ci_policy_trusts_the_repositorys_own_workflow_on_main_or_master(server):
    assert _ci(server, "main").status_code == 201
    r = _ci(server, "master", ref="refs/heads/master",
            workflow_ref=f"{REPO}/.github/workflows/ci.yml@refs/heads/master",
            job_workflow_ref=f"{REPO}/.github/workflows/ci.yml@refs/heads/master")
    assert r.status_code == 201 and r.json()["record"]["assurance"] == "ci_verified"


def test_an_admin_can_trust_more_refs_and_named_workflows(server):
    store = server.svc.store
    tag = {"ref": "refs/tags/v9", "workflow_ref": f"{REPO}/.github/workflows/release.yml@refs/tags/v9"}
    assert _ci(server, "tag-1", **tag).status_code == 403
    store.set_ci_policy("api", refs=["refs/heads/main", "refs/tags/v*"])
    assert _ci(server, "tag-2", **tag).status_code == 201
    assert _ci(server, "branch", ref="refs/heads/dev",
               workflow_ref=f"{REPO}/.github/workflows/ci.yml@refs/heads/dev").status_code == 403
    # naming workflows replaces the own-repository rule: a shared reusable workflow can be trusted by name
    shared = "acme/shared/.github/workflows/ci.yml@refs/heads/main"
    assert _ci(server, "shared-1", job_workflow_ref=shared).status_code == 403
    store.set_ci_policy("api", workflows=[f"{REPO}/.github/workflows/ci.yml@refs/heads/main", shared])
    assert _ci(server, "shared-2", job_workflow_ref=shared).status_code == 201
    assert _ci(server, "other-file", workflow_ref=f"{REPO}/.github/workflows/other.yml@refs/heads/main"
               ).status_code == 403
    # the other project's policy is untouched
    assert store.ci_policy("web") == {"refs": [], "workflows": [], "repository_ids": {}}


def test_a_repository_that_only_reuses_the_name_is_refused(server):
    assert _ci(server, "first").status_code == 201  # records repository_id "1"
    assert server.svc.store.ci_policy("api")["repository_ids"] == {REPO: "1"}
    r = _ci(server, "recreated", repository_id="999")
    assert r.status_code == 403 and "id this project recorded" in r.json()["error"]
    assert _ci(server, "same").status_code == 201
    server.svc.store.set_ci_policy("api", forget_repository_ids=True)
    assert _ci(server, "after-transfer", repository_id="999").status_code == 201
    assert _ci(server, "old-id-again").status_code == 403


def test_one_hostile_agent_record_cannot_break_evaluation_or_the_portal(server):
    """An ingest token is the lowest-trust credential and the ledger is append-only (review finding H5)."""
    from bpc.controls.engine import evaluate
    from bpc.docs.provenance import CheckpointRef, build_model
    from bpc.server.app import run_sync_once

    run_sync_once(server.svc)  # PR 7 of acme/api is merged, so its provenance model is built on every evaluation
    hostile = [{"commit": []}, {"commit": {"a": 1}}, {"commit": ["c2" * 20]}, {"pr": [7]}, {"pr": {"n": 7}},
               {"branch": ["feat/rl"]}, {"branch": {"x": 1}}, {"pr": True}, {"model": ["m"], "tool": {"t": 1}},
               {"commit": 7, "pr": "7", "branch": 3}]
    for i, attrs in enumerate(hostile):
        for rtype in ("agent_action", "agent_session", "model_use"):
            r = server.post_record({"type": rtype, "idempotency_key": f"hostile-{rtype}-{i}",
                                    "attrs": {"repo": REPO, **attrs}})
            assert r.status_code == 201, r.text
    results = evaluate(server.svc.ledger, "api", server.svc.controls)
    assert len(results) == len(server.svc.controls.controls)
    assert not [r.detail for r in results if "could not be" in r.detail]  # tolerated at the root, not just caught
    h = {"Authorization": f"Bearer {server.token}"}
    assert server.client.get("/v1/projects/api/controls", headers=h).status_code == 200
    server.login("co@acme.test")
    assert server.client.get("/").status_code == 200
    assert server.client.get("/projects/api/controls").status_code == 200
    # none of the hostile records is counted as related to the pull request
    size = server.svc.ledger.size("api")
    model = build_model(server.svc.ledger, project="api", repo=REPO, pr=7,
                        checkpoint=CheckpointRef(size=size, root="", time=""), org_name="")
    assert model["ai"]["cite"] == []
