"""health/v1 conformance (bulletproof-marketplace contracts/health-v1.md).

GET /health: the shape; 503 only when the ledger (required) is down; timestamping (optional) is
off when unconfigured and degraded, never down, when it fails; public, uncached, the same for every
caller; no project, path or URL in any detail. /healthz and /readyz stay as they are.
"""

import re

from bpc.server.app import checkpoint_job

from ..fake_tsa import FakeTsa
from .test_api import body

SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.-]+)?$")
SNAKE = re.compile(r"^[a-z][a-z0-9_]*$")
# A detail carries counts, versions and error class names only.
LEAKS = re.compile(r"://|(?:^|\s)/[A-Za-z]|\\|@|token|secret|password|EXAMPLE-", re.I)


def assert_health_v1(payload: dict, code: int) -> None:
    assert payload["contract"] == "health/v1"
    assert payload["name"] == "compliance-server"
    assert SEMVER.match(payload["version"]), payload["version"]
    assert payload["status"] in ("ok", "degraded", "down")
    assert isinstance(payload["checks"], list) and payload["checks"]
    seen = set()
    for c in payload["checks"]:
        assert set(c) == {"name", "status", "detail"}, c
        assert SNAKE.match(c["name"]) and c["name"] not in seen, c
        seen.add(c["name"])
        assert c["status"] in ("ok", "degraded", "down", "off"), c
        assert isinstance(c["detail"], str) and c["detail"] and not LEAKS.search(c["detail"]), c
    ranks = {"ok": 0, "degraded": 1, "down": 2}
    worst = max((ranks[c["status"]] for c in payload["checks"] if c["status"] != "off"), default=0)
    assert ranks[payload["status"]] == worst
    assert code == (503 if payload["status"] == "down" else 200)


def checks(r) -> dict:
    return {c["name"]: c for c in r.json()["checks"]}


def test_ok_with_timestamping_off(server):
    r = server.client.get("/health")
    assert_health_v1(r.json(), r.status_code)
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["content-type"].startswith("application/json")
    assert checks(r)["ledger"]["status"] == "ok"
    assert checks(r)["timestamping"]["status"] == "off"


def test_public_and_names_no_project(server):
    assert server.post_record(body()).status_code == 201
    server.svc.ledger.checkpoint()
    anon = server.client.get("/health", headers={"Authorization": "Bearer nope"})
    plain = server.client.get("/health")
    assert anon.status_code == plain.status_code == 200 and anon.json() == plain.json()
    for project in ("api", "web", "Payments API"):
        assert f'"{project}"' not in plain.text
    assert str(server.cfg.data_dir) not in plain.text and server.cfg.origin not in plain.text


def test_down_when_the_ledger_cannot_be_read(server):
    from bpc.core.ledger import Ledger

    svc = server.svc
    closed = Ledger(server.cfg.ledger_db, server.cfg.blob_dir, signer=svc.signer, origin=server.cfg.origin)
    closed.close()
    real, svc.ledger = svc.ledger, closed
    try:
        r = server.client.get("/health")
        assert_health_v1(r.json(), r.status_code)
        assert r.status_code == 503
        assert checks(r)["ledger"]["status"] == "down"
        assert checks(r)["ledger"]["detail"].startswith("unreadable (")
        assert server.client.get("/healthz").status_code == 200  # unchanged
    finally:
        svc.ledger = real


def test_down_when_the_ledger_origin_differs(server, monkeypatch):
    monkeypatch.setattr(server.svc.ledger, "meta", lambda: {"origin": "elsewhere.test/x"})
    r = server.client.get("/health")
    assert_health_v1(r.json(), r.status_code)
    assert checks(r)["ledger"] == {"name": "ledger", "status": "down",
                                   "detail": "origin is not the configured one"}
    assert "elsewhere" not in r.text


def test_timestamping_ok_then_degraded_never_down(server):
    svc = server.svc
    svc.tsa_stamper = FakeTsa()
    r = server.client.get("/health")
    assert_health_v1(r.json(), r.status_code)
    assert checks(r)["timestamping"] == {"name": "timestamping", "status": "ok",
                                         "detail": "no timestamp requested yet"}

    assert server.post_record(body()).status_code == 201
    checkpoint_job(svc)
    r = server.client.get("/health")
    assert_health_v1(r.json(), r.status_code)
    assert checks(r)["timestamping"]["detail"] == "last timestamp stored"

    class Broken:
        async def async_timestamp(self, *_a, **_k):
            raise ConnectionError("tsa.example.test unreachable")

    svc.tsa_stamper = Broken()
    assert server.post_record(body(), token=server.other_token, project="web").status_code == 201
    checkpoint_job(svc)  # logs and carries on
    r = server.client.get("/health")
    assert_health_v1(r.json(), r.status_code)
    assert r.status_code == 200 and r.json()["status"] == "degraded"
    assert checks(r)["timestamping"] == {"name": "timestamping", "status": "degraded",
                                         "detail": "last timestamp request failed"}
    assert "example" not in r.text


def test_healthz_and_readyz_unchanged(server):
    assert server.client.get("/healthz").json() == {"ok": True, "origin": server.cfg.origin}
    assert server.client.get("/readyz").json()["ledger"] == "readable"
