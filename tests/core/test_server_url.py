"""A server URL may carry a bearer credential only over https, or over plain http to this machine.

The check used to be a string prefix, so `http://localhost.evil` and `http://localhost@evil.example`
passed as "localhost" and the ingest token (or the CI OIDC token) went in cleartext to another host.
All three places that check a server URL are covered: the client (bpc connect, BPC_SERVER, .bpc.json,
the witness), the server's public_url, and the GitHub Action's standalone send step.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from bpc.client.config import ClientConfigError, check_server_url, resolve, save_connection, Connection
from bpc.server.config import ConfigError, ServerConfig

ROOT = Path(__file__).resolve().parents[2]
SEND = ROOT / "action" / "ingest" / "send.py"

REFUSED = [
    "http://localhost.evil",
    "http://localhost.evil.example",
    "http://localhost@evil.example",
    "http://user:pw@localhost",
    "http://127.0.0.1.nip.io",
    "http://127.0.0.1@evil.example",
    "http://[::1]@evil.example",
    "http://evil.example",
    "http://localhost.:8740",
    "ftp://localhost",
    "https://",
    "localhost:8740",
]
ACCEPTED = [
    "http://localhost:8740",
    "http://127.0.0.1:8740",
    "http://[::1]:8740",
    "http://localhost",
    "https://example.com",
    "https://compliance.example.com/",
]


@pytest.mark.parametrize("url", REFUSED)
def test_client_refuses_a_url_that_is_not_https_or_local(url):
    with pytest.raises(ClientConfigError, match="https://"):
        check_server_url(url)


@pytest.mark.parametrize("url", ACCEPTED)
def test_client_accepts_https_and_local_http(url):
    assert check_server_url(url) == url.rstrip("/")


@pytest.mark.parametrize("url", ["http://localhost.evil", "http://localhost@evil.example"])
def test_bpc_server_override_with_a_lookalike_host_is_refused(url, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BPC_SERVER", url)
    monkeypatch.setenv("BPC_PROJECT", "api")
    monkeypatch.setenv("BPC_TOKEN", "bpci_x")
    with pytest.raises(ClientConfigError, match="https://"):
        resolve()


def test_a_repo_file_naming_a_lookalike_host_is_refused(monkeypatch, tmp_path):
    """A cloned repository's .bpc.json picks the server; with BPC_TOKEN set it must not pick plain http."""
    evil = "http://localhost.evil"
    save_connection(Connection(evil, "api", "bpci_stored", []))
    (tmp_path / ".bpc.json").write_text(json.dumps({"server": evil, "project": "api"}))
    monkeypatch.chdir(tmp_path)
    for var in ("BPC_SERVER", "BPC_PROJECT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BPC_TOKEN", "bpci_x")
    with pytest.raises(ClientConfigError, match="https://"):
        resolve()


def test_bpc_connect_refuses_a_lookalike_host(monkeypatch, capsys):
    from bpc.cli import main

    monkeypatch.setenv("BPC_TEST_TOKEN", "bpci_x")
    rc = main(["connect", "http://localhost@evil.example", "--project", "api", "--token-env", "BPC_TEST_TOKEN"])
    assert rc != 0
    assert "https://" in capsys.readouterr().err


def _server_config(tmp_path, url):
    return ServerConfig(data_dir=tmp_path / "d", origin="o", org_name="Acme", public_url=url)


@pytest.mark.parametrize("url", REFUSED)
def test_server_public_url_refuses_non_https_non_local(url, tmp_path):
    with pytest.raises(ConfigError, match="public_url"):
        _server_config(tmp_path, url)


@pytest.mark.parametrize("url", ACCEPTED)
def test_server_public_url_accepts_https_and_local_http(url, tmp_path):
    assert _server_config(tmp_path, url).public_url == url


def _send(url, tmp_path):
    env = {"PATH": os.environ["PATH"], "BPC_SERVER": url, "BPC_PROJECT": "api", "BPC_TYPE": "test_run",
           "BPC_NAME": "pytest", "RUNNER_TEMP": str(tmp_path)}
    return subprocess.run([sys.executable, str(SEND)], env=env, text=True, capture_output=True, timeout=60)


@pytest.mark.parametrize("url", REFUSED)
def test_action_send_refuses_non_https_non_local(url, tmp_path):
    out = _send(url, tmp_path)
    assert out.returncode == 1 and "server must be https://" in out.stdout, out.stdout + out.stderr


@pytest.mark.parametrize("url", ACCEPTED)
def test_action_send_accepts_https_and_local_http(url, tmp_path):
    # Accepted URLs get past the check and stop at the next one: no OIDC token in this environment.
    out = _send(url, tmp_path)
    assert out.returncode == 1 and "id-token: write" in out.stdout, out.stdout + out.stderr
    assert "server must be https://" not in out.stdout


def test_the_action_copy_of_the_check_matches_the_package_one():
    import importlib.util

    from bpc.core.urls import is_secure_server_url

    spec = importlib.util.spec_from_file_location("bpc_action_send", SEND)
    send = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(send)
    extra = ["HTTP://LOCALHOST:8740", "http://localhost:99999", "http://localhost:x", "https://user@example.com",
             "http://[::1", "http://0.0.0.0:8740", "http://[::ffff:127.0.0.1]:8740", ""]
    for url in REFUSED + ACCEPTED + extra:
        assert send.server_url_ok(url.rstrip("/")) is is_secure_server_url(url.rstrip("/")), url
