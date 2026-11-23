"""`bpcd serve` behind a reverse proxy: the client address comes from X-Forwarded-For only via the named proxy."""

import asyncio
import logging
import logging.config
import re

import pytest
import uvicorn
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from bpc.server.auth import new_totp_secret
from bpc.server.cli import init_server, main
from bpc.server.config import ServerConfig


@pytest.fixture
def served(tmp_path, monkeypatch):
    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="")
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.append(kw))

    def serve(*extra):
        calls.clear()
        assert main(["--data-dir", str(cfg.data_dir), "serve", *extra]) == 0
        return calls[0]

    return serve


def client_seen(kw, peer, forwarded):
    """The client address an app behind uvicorn's proxy-header handling sees, as `bpcd serve` configures it."""
    seen = {}

    async def app(scope, receive, send):
        seen["client"] = scope["client"][0]

    wrapped = ProxyHeadersMiddleware(app, trusted_hosts=kw["forwarded_allow_ips"]) if kw["proxy_headers"] else app
    scope = {"type": "http", "scheme": "http", "client": (peer, 5000),
             "headers": [(b"x-forwarded-for", forwarded.encode())]}
    asyncio.run(wrapped(scope, None, None))
    return seen["client"]


def test_without_a_trusted_proxy_forwarded_headers_are_ignored(served):
    kw = served()
    assert kw["proxy_headers"] is False and kw["workers"] == 1 and kw["server_header"] is False
    assert client_seen(kw, "127.0.0.1", "203.0.113.9") == "127.0.0.1"


def test_only_the_named_proxy_may_supply_the_client_address(served):
    kw = served("--trusted-proxy", "127.0.0.1")
    assert kw["proxy_headers"] is True and kw["forwarded_allow_ips"] == ["127.0.0.1"]
    assert client_seen(kw, "127.0.0.1", "203.0.113.9") == "203.0.113.9"  # via Caddy in the same network namespace
    assert client_seen(kw, "198.51.100.7", "203.0.113.9") == "198.51.100.7"  # anyone else: header ignored
    two = served("--trusted-proxy", "10.0.0.2", "--trusted-proxy", "10.0.0.3")
    assert two["forwarded_allow_ips"] == ["10.0.0.2", "10.0.0.3"]
    assert client_seen(two, "10.0.0.3", "203.0.113.9") == "203.0.113.9"
    assert client_seen(two, "127.0.0.1", "203.0.113.9") == "127.0.0.1"


def test_serve_logs_bpcds_info_lines_with_their_time(served, capfd):
    """bpcd's own INFO lines (e.g. "signed in") reach stderr under `bpcd serve`, with time, level and logger;
    uvicorn alone configures only its own loggers (review ch-compliance, MEDIUM 1)."""
    config = served()["log_config"]
    names = [*config["loggers"], "bpcd.portal"]
    saved = {n: (logging.getLogger(n).handlers[:], logging.getLogger(n).level, logging.getLogger(n).propagate,
                 logging.getLogger(n).disabled) for n in names}
    try:
        logging.config.dictConfig(config)
        logging.getLogger("bpcd.portal").info("signed in: %r from %r", "a@acme.test", "127.0.0.1")
        logging.getLogger("bpcd.portal").debug("not shown")
        err = capfd.readouterr().err
    finally:
        for n, (handlers, level, propagate, disabled) in saved.items():
            lg = logging.getLogger(n)
            lg.handlers[:], lg.level, lg.propagate, lg.disabled = handlers, level, propagate, disabled
    assert re.search(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} INFO bpcd\.portal: signed in: 'a@acme\.test' "
                     r"from '127\.0\.0\.1'$", err, re.M), err
    assert "not shown" not in err
    assert {"uvicorn", "uvicorn.access", "uvicorn.error"} <= set(config["loggers"])  # uvicorn's own stay
