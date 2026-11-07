import re
from dataclasses import dataclass, field

import pytest
from fastapi.testclient import TestClient

from bpc.server.app import create_app
from bpc.server.auth import hash_password, new_totp_secret, totp_at
from bpc.server.cli import init_server
from bpc.server.config import ServerConfig
from bpc.server.oidc import GitHubOidc

from ..fake_github import API, FakeGitHub, FakeOidcIssuer, FakePR, commit, review

PUBLIC_URL = "https://bpcd.test"
REPO = "acme/api"
PASSWORD = "correct horse battery"


class Clock:
    """Stands in for the time module inside bpc.server.auth, so tests choose the TOTP step."""

    def __init__(self) -> None:
        self.t = 1_900_000_000.0

    def time(self) -> float:
        return self.t


@dataclass
class Server:
    client: TestClient
    cfg: ServerConfig
    issuer: FakeOidcIssuer
    github: FakeGitHub
    clock: Clock
    token: str
    other_token: str
    secrets: dict[str, bytes] = field(default_factory=dict)

    @property
    def svc(self):
        return self.client.app.state.svc

    def code(self, email: str) -> str:
        return totp_at(self.secrets[email], int(self.clock.t))

    def next_step(self) -> None:
        self.clock.t += 30

    def add_user(self, email: str, *roles: str) -> None:
        secret = new_totp_secret()
        self.svc.store.add_user(email, hash_password(PASSWORD), secret, set(roles))
        self.secrets[email] = secret

    def login(self, email: str, client: TestClient | None = None) -> TestClient:
        c = client or self.client
        page = c.get("/login")
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        self.next_step()
        resp = c.post("/login", data={"email": email, "password": PASSWORD, "totp": self.code(email), "csrf": csrf},
                      follow_redirects=False)
        assert resp.status_code == 303, resp.text
        return c

    def csrf(self, path: str = "/") -> str:
        return re.search(r'name="csrf" value="([^"]+)"', self.client.get(path).text).group(1)

    def post_record(self, body: dict, token: str | None = None, project: str = "api"):
        return self.client.post(f"/v1/projects/{project}/records", json=body,
                                headers={"Authorization": f"Bearer {token or self.token}"})


def sample_pr() -> FakePR:
    head = "c2" * 20
    return FakePR(7, "Add rate limiter", "alice", head, head_ref="feat/rl",
                  commits=[commit("c1" * 20, "feat\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"),
                           commit(head, "tests", date="2026-10-24T09:10:00Z")],
                  reviews=[review(2, "bob", "APPROVED", head)],
                  merged_at="2026-10-24T10:00:00Z", merged_by="bob", merge_commit_sha="m1" * 20)


@pytest.fixture
def server(tmp_path, monkeypatch):
    clock = Clock()
    monkeypatch.setattr("bpc.server.auth.time", clock)
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    cfg = ServerConfig(data_dir=tmp_path / "bpcd", origin="bpcd.test/acme", org_name="Acme Ltd",
                       public_url=PUBLIC_URL, checkpoint_interval_s=0, sync_interval_s=0, tsa_url="")
    admin_secret = new_totp_secret()
    init_server(cfg, admin_email="admin@acme.test", password=PASSWORD, totp_secret=admin_secret)
    issuer = FakeOidcIssuer()
    github = FakeGitHub()
    github.add(REPO, sample_pr())
    from bpc.server.store import Store

    store = Store(cfg.store_db)
    store.add_project("api", "Payments API", [REPO])
    store.add_project("web", "Web app", ["acme/web"])
    token, other = store.mint_ingest_token("api", "laptop"), store.mint_ingest_token("web", "laptop")
    app = create_app(cfg, oidc=GitHubOidc(PUBLIC_URL, fetch_jwks=issuer.fetch),
                     github_client_factory=github.client, run_jobs=False)
    with TestClient(app, base_url=PUBLIC_URL) as client:
        srv = Server(client, cfg, issuer, github, clock, token, other, {"admin@acme.test": admin_secret})
        srv.add_user("dev@acme.test", "developer")
        srv.add_user("ao@acme.test", "authorised_official")
        srv.add_user("co@acme.test", "compliance_officer")
        yield srv


__all__ = ["API", "PUBLIC_URL", "REPO", "Server"]
