"""`bpcd serve` behind a reverse proxy: the client address comes from X-Forwarded-For only via the named proxy."""

import asyncio
import re
import subprocess
import sys

import pytest
import uvicorn
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from bpc.server.auth import new_totp_secret
import bpc.server.cli
from bpc.server.cli import init_server, main, serve_log_config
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


_LOG_CHILD = """
import logging, logging.config
import bpc.server.cli
from bpc.server.cli import serve_log_config
print(bpc.server.cli.__file__)
logging.config.dictConfig(serve_log_config())
logging.getLogger("bpcd.portal").info("signed in: user %r (ref %s) from %r", "0" * 32, "a" * 12, "127.0.0.1")
logging.getLogger("bpcd.portal").debug("not shown")
logging.getLogger("bpc.controls").warning("control file skipped: %s", "x.yaml")
"""


def test_serve_logs_bpcds_info_lines_with_their_time(served):
    """bpcd's own INFO lines (e.g. "signed in") and bpc's (e.g. bpc.controls) reach stderr under `bpcd serve`,
    with time, level and logger; uvicorn alone configures only its own loggers (review ch-compliance, MEDIUM 1).
    The configuration is applied in a child process: dictConfig closes every live handler, pytest's included
    (review ch-compliance r2, LOW 4)."""
    config = served()["log_config"]
    assert config == serve_log_config()
    proc = subprocess.run([sys.executable, "-c", _LOG_CHILD], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    stamp = r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} "
    assert re.search(stamp + r"INFO bpcd\.portal: signed in: user '0{32}' \(ref a{12}\) from '127\.0\.0\.1'$", proc.stderr,
                     re.M), proc.stderr
    assert re.search(stamp + r"WARNING bpc\.controls: control file skipped: x\.yaml$", proc.stderr, re.M), proc.stderr
    assert "not shown" not in proc.stderr
    assert proc.stdout == bpc.server.cli.__file__ + "\n"  # the child ran the same bpc as this test


def test_serve_log_config_leaves_uvicorns_own_unchanged():
    """Only bpcd's formatter, handler and two loggers are added; uvicorn's part equals its own LOGGING_CONFIG
    (review ch-compliance r2, LOW 1)."""
    from uvicorn.config import LOGGING_CONFIG

    config = serve_log_config()
    assert "bpcd" not in LOGGING_CONFIG["formatters"] and "bpcd" not in LOGGING_CONFIG["handlers"]  # a deep copy:
    assert "bpcd" not in LOGGING_CONFIG["loggers"] and "bpc" not in LOGGING_CONFIG["loggers"]  # checked before the pops
    assert config["formatters"].pop("bpcd") == {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}
    assert config["handlers"].pop("bpcd") == {"class": "logging.StreamHandler", "formatter": "bpcd",
                                              "stream": "ext://sys.stderr"}
    for name in ("bpcd", "bpc"):
        assert config["loggers"].pop(name) == {"handlers": ["bpcd"], "level": "INFO", "propagate": False}
    assert config == LOGGING_CONFIG
