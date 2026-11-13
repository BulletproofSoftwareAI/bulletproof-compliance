"""The two endpoints that take no credential say nothing about the projects on the server.

`/healthz` carried the number of projects, and `/v1/checkpoints/latest` listed every project's id
with its record count, tree root and last checkpoint time. Witnesses need only the global checkpoint;
a project's own checkpoint is in `/v1/projects/{project}/status`, which takes that project's credential.
"""

from .test_api import body


def test_healthz_does_not_count_projects(server):
    h = server.client.get("/healthz")
    assert h.status_code == 200
    assert h.json() == {"ok": True, "origin": server.cfg.origin}


def test_latest_checkpoints_without_a_credential_is_the_global_checkpoint_only(server):
    assert server.post_record(body()).status_code == 201
    assert server.post_record(body(), token=server.other_token, project="web").status_code == 201
    server.svc.ledger.checkpoint()
    r = server.client.get("/v1/checkpoints/latest")
    assert r.status_code == 200
    cps = r.json()
    assert list(cps) == ["global"]
    assert cps["global"]["size"] == 2 and cps["global"]["note"]
    for project in ("api", "web"):
        assert f"project/{project}" not in r.text


def test_a_projects_checkpoint_still_needs_its_credential(server):
    assert server.post_record(body()).status_code == 201
    server.svc.ledger.checkpoint()
    assert server.client.get("/v1/projects/api/status").status_code == 401
    wrong = server.client.get("/v1/projects/api/status", headers={"Authorization": f"Bearer {server.other_token}"})
    assert wrong.status_code == 403
    own = server.client.get("/v1/projects/api/status", headers={"Authorization": f"Bearer {server.token}"})
    assert own.status_code == 200 and own.json()["checkpoint"]["size"] == 1
