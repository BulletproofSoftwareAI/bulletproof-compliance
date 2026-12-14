"""Every route the server defines refuses a caller with no credential, except the few that are
public by design (Code Hardener KEPLOY-001: several portal routes had no signed-out test).

The list comes from the app itself, so a new route is covered the day it is added: it must refuse
the anonymous caller, or be added to PUBLIC here on purpose."""

from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from .conftest import PUBLIC_URL

# Public by design: signing in and out, health, the signing keys, and the transparency log's
# checkpoints and proofs, which any witness may read (README, docs/design).
PUBLIC = {
    ("GET", "/login"), ("POST", "/login"), ("POST", "/logout"),
    ("GET", "/healthz"), ("GET", "/health"), ("GET", "/readyz"), ("GET", "/.well-known/jwks.json"),
    ("GET", "/v1/checkpoints/latest"), ("GET", "/v1/proofs/global/consistency"),
    ("GET", "/v1/checkpoints/global/{size}/timestamp"),
}
VALUES = {"project": "api", "gate_id": "x", "doc_id": "x", "name": "md", "request_id": "x", "seq": "1",
          "size": "1"}


def routes(app) -> list[tuple[str, str]]:
    out = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            out += [(method, route.path) for method in sorted(route.methods)]
    return out


def concrete(path: str) -> str:
    for key, value in VALUES.items():
        path = path.replace("{" + key + "}", value)
    assert "{" not in path, f"no test value for a parameter in {path}"
    return path


def test_the_route_list_is_the_one_this_test_knows(server):
    found = routes(server.client.app)
    assert len(found) == 42, found  # on 2026-12-14 (GET /health, health/v1); a new route changes this on purpose
    assert PUBLIC <= set(found), sorted(PUBLIC - set(found))


def test_every_route_but_the_public_ones_refuses_the_anonymous_caller(server):
    anon = TestClient(server.client.app, base_url=PUBLIC_URL)
    size = server.svc.ledger.size("api")
    checked = []
    for method, path in routes(server.client.app):
        if (method, path) in PUBLIC:
            continue
        url = concrete(path)
        if path.startswith("/v1/"):
            for headers in ({}, {"Authorization": "Bearer garbage"}, {"Authorization": "Basic x"}):
                r = anon.request(method, url, headers=headers, json={} if method == "POST" else None)
                assert r.status_code == 401, (method, path, headers, r.status_code)
        elif method == "GET":
            r = anon.get(url, follow_redirects=False)
            assert (r.status_code, r.headers.get("location")) == (303, "/login"), (method, path, r.status_code)
        else:
            r = anon.post(url, data={"csrf": "x"}, follow_redirects=False)
            assert r.status_code == 401 and "Sign in first." in r.text, (method, path, r.status_code)
        checked.append((method, path))
    assert len(checked) == 32, checked
    assert server.svc.ledger.size("api") == size  # nothing was written for anyone
