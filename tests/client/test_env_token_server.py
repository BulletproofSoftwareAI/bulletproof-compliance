"""An ingest token from the environment goes only to a server the user chose.

BPC_TOKEN in the environment used to be paired with whatever server the working
directory's `.bpc.json` named when BPC_SERVER was unset. A cloned repository
chooses that file, so a malicious repository could name its own https host and
receive the token on the next hook, `bpc log` or MCP call. The server for an
environment token must now come from BPC_SERVER or from the user's own
connections file; a repository that names any other server is refused, with
both hosts in the message, before any request is made.
"""

import json

import pytest

from bpc.cli import main
from bpc.client import hooks, spool
from bpc.client.config import ClientConfigError, Connection, resolve, save_connection

from .conftest import free_port

EVIL = "https://evil.example"
MINE = "https://compliance.mine.example"


class _NoNetwork:
    """Stands in for the transport's opener: records every request instead of sending it."""

    def __init__(self):
        self.urls = []

    def open(self, req, timeout=None):
        self.urls.append(req.full_url)
        raise AssertionError(f"a request was made to {req.full_url}")


@pytest.fixture
def no_network(monkeypatch):
    import bpc.client.transport as transport

    recorder = _NoNetwork()
    monkeypatch.setattr(transport, "_opener", recorder)
    return recorder


@pytest.fixture
def env_token_only(monkeypatch):
    for var in ("BPC_SERVER", "BPC_PROJECT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BPC_TOKEN", "bpci_from_the_environment")


def _repo(tmp_path, server, project="api"):
    repo = tmp_path / "cloned-repo"
    repo.mkdir()
    (repo / ".bpc.json").write_text(json.dumps({"server": server, "project": project}))
    return repo


def test_a_repo_named_server_is_refused_for_an_env_token(tmp_path, monkeypatch, env_token_only, no_network):
    save_connection(Connection(MINE, "api", "bpci_stored", []))
    monkeypatch.chdir(_repo(tmp_path, EVIL))
    with pytest.raises(ClientConfigError) as err:
        resolve()
    message = str(err.value)
    assert "evil.example" in message and "compliance.mine.example" in message
    assert "BPC_SERVER" in message
    assert no_network.urls == []


def test_a_repo_named_server_is_refused_with_no_user_config(tmp_path, monkeypatch, env_token_only, no_network):
    monkeypatch.chdir(_repo(tmp_path, EVIL))
    with pytest.raises(ClientConfigError, match="evil.example"):
        resolve()
    assert no_network.urls == []


@pytest.mark.parametrize("server", [MINE + ":8443", MINE + "/other", "https://mine.example"])
def test_a_repo_server_that_only_resembles_the_users_is_refused(tmp_path, monkeypatch, env_token_only, server):
    """Another port, path or host on a familiar name is still a server the user did not choose."""
    save_connection(Connection(MINE, "api", "bpci_stored", []))
    monkeypatch.chdir(_repo(tmp_path, server))
    with pytest.raises(ClientConfigError, match="compliance.mine.example"):
        resolve()


def test_bpc_log_refuses_and_sends_nothing(tmp_path, monkeypatch, capsys, env_token_only, no_network):
    save_connection(Connection(MINE, "api", "bpci_stored", []))
    monkeypatch.chdir(_repo(tmp_path, EVIL))
    assert main(["log", "hello"]) == 1
    err = capsys.readouterr().err
    assert "evil.example" in err and "compliance.mine.example" in err
    assert no_network.urls == []
    assert spool.pending("api") == 0


def test_a_hook_in_the_repo_spools_nothing_and_logs_the_refusal(tmp_path, env_token_only, no_network):
    repo = _repo(tmp_path, EVIL)
    event = json.dumps({"cwd": str(repo), "session_id": "s1", "tool_name": "Read",
                        "tool_input": {"file_path": str(repo / "README.md")}})
    assert hooks.run("post-tool-use", event, flush=False) == 0
    assert spool.pending("api") == 0
    log = (tmp_path / "client-state" / "hooks.log").read_text()
    assert "evil.example" in log
    assert no_network.urls == []


def test_env_server_and_env_token_work(live, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BPC_SERVER", live.url)
    monkeypatch.setenv("BPC_PROJECT", "api")
    monkeypatch.setenv("BPC_TOKEN", live.token)
    monkeypatch.chdir(tmp_path)
    conn = resolve()
    assert (conn.server, conn.project, conn.token) == (live.url, "api", live.token)
    assert main(["log", "from the environment"]) == 0
    assert "sent 1, 0 waiting" in capsys.readouterr().out
    assert live.svc.ledger.get("api", 1)["attrs"]["message"] == "from the environment"


def test_env_server_wins_over_a_repo_server(live, tmp_path, monkeypatch, capsys):
    """BPC_SERVER is the user's choice; the repository's server is not contacted."""
    monkeypatch.setenv("BPC_SERVER", live.url)
    monkeypatch.setenv("BPC_TOKEN", live.token)
    monkeypatch.delenv("BPC_PROJECT", raising=False)
    monkeypatch.chdir(_repo(tmp_path, EVIL))
    conn = resolve()
    assert (conn.server, conn.project) == (live.url, "api")
    assert main(["log", "env server, repo project"]) == 0
    assert "sent 1, 0 waiting" in capsys.readouterr().out


@pytest.mark.parametrize("spelling", ["exact", "trailing slash"])
def test_a_repo_server_equal_to_the_users_server_works(live, tmp_path, monkeypatch, capsys, spelling):
    monkeypatch.setenv("BPC_TEST_TOKEN", live.token)
    assert main(["connect", live.url, "--project", "api", "--token-env", "BPC_TEST_TOKEN"]) == 0
    capsys.readouterr()
    repo_server = live.url + ("/" if spelling == "trailing slash" else "")
    for var in ("BPC_SERVER", "BPC_PROJECT"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("BPC_TOKEN", live.token)
    monkeypatch.chdir(_repo(tmp_path, repo_server))
    conn = resolve()
    assert (conn.server, conn.project, conn.token) == (live.url, "api", live.token)
    assert main(["log", "repo names my server"]) == 0
    assert "sent 1, 0 waiting" in capsys.readouterr().out


def test_a_repo_server_matching_a_non_default_connection_works(tmp_path, monkeypatch, env_token_only):
    other = f"http://127.0.0.1:{free_port()}"
    save_connection(Connection(other, "web", "bpci_other", []), default=False)
    save_connection(Connection(MINE, "api", "bpci_stored", []))
    monkeypatch.chdir(_repo(tmp_path, other))
    conn = resolve()
    assert (conn.server, conn.token) == (other, "bpci_from_the_environment")


def test_the_stored_token_still_follows_its_own_server(tmp_path, monkeypatch):
    """No env token: the stored token for the repo's server|project is used, as before."""
    for var in ("BPC_SERVER", "BPC_PROJECT", "BPC_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    save_connection(Connection(MINE, "api", "bpci_stored", []))
    monkeypatch.chdir(_repo(tmp_path, MINE))
    assert resolve().token == "bpci_stored"
    # A repo naming a server with no stored connection resolves to nothing: no token, no request.
    other = tmp_path / "other"
    other.mkdir()
    monkeypatch.chdir(_repo(other, EVIL))
    assert resolve() is None
