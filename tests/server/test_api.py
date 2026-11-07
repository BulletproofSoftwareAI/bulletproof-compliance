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
    assert h.json()["ok"] and h.json()["projects"] == 2
    assert "default-src 'self'" in h.headers["content-security-policy"]
    assert h.headers["x-frame-options"] == "DENY"
    jwk = server.client.get("/.well-known/jwks.json").json()["keys"][0]
    assert jwk["kid"] == server.svc.signer.kid and jwk["crv"] == "Ed25519"
    server.post_record(body())
    server.svc.ledger.checkpoint()
    cps = server.client.get("/v1/checkpoints/latest").json()
    assert cps["project/api"]["size"] == 1 and "global" in cps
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
