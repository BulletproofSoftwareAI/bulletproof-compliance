"""A real bpcd (uvicorn in a thread, on 127.0.0.1) for exercising the client over real HTTP."""

import socket
import threading
import time
from dataclasses import dataclass

import pytest
import uvicorn

from bpc.server.app import create_app
from bpc.server.auth import new_totp_secret
from bpc.server.cli import init_server
from bpc.server.config import ServerConfig
from bpc.server.oidc import GitHubOidc
from bpc.server.store import Store

from ..fake_github import FakeOidcIssuer
from ..fake_tsa import FakeTsa

REPO = "acme/api"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Live:
    url: str
    token: str
    other_token: str
    cfg: ServerConfig
    app: object
    issuer: FakeOidcIssuer
    tsa: FakeTsa

    @property
    def svc(self):
        return self.app.state.svc


@pytest.fixture
def live(tmp_path, monkeypatch):
    monkeypatch.setenv("BPC_CONFIG_DIR", str(tmp_path / "client-config"))
    monkeypatch.setenv("BPC_STATE_DIR", str(tmp_path / "client-state"))
    for var in ("BPC_SERVER", "BPC_PROJECT", "BPC_TOKEN", "WEB_CONCURRENCY"):
        monkeypatch.delenv(var, raising=False)
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    cfg = ServerConfig(data_dir=tmp_path / "bpcd", origin="bpcd.test/acme", org_name="Acme Ltd", public_url=url,
                       cookie_secure=False, checkpoint_interval_s=0, sync_interval_s=0, tsa_url="")
    init_server(cfg, admin_email="admin@acme.test", password="correct horse battery", totp_secret=new_totp_secret())
    store = Store(cfg.store_db)
    store.add_project("api", "Payments API", [REPO])
    store.add_project("web", "Web", ["acme/web"])
    token, other = store.mint_ingest_token("api", "test"), store.mint_ingest_token("web", "test")
    issuer, tsa = FakeOidcIssuer(), FakeTsa()
    app = create_app(cfg, oidc=GitHubOidc(url, fetch_jwks=issuer.fetch), tsa_stamper=tsa, run_jobs=False)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="on"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        if time.monotonic() > deadline or not thread.is_alive():
            raise RuntimeError("test bpcd did not start")
        time.sleep(0.05)
    yield Live(url, token, other, cfg, app, issuer, tsa)
    server.should_exit = True
    thread.join(15)
