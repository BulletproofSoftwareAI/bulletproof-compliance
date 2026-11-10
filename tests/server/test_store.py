"""Server store and bpcd CLI."""

import os
import stat

import pytest

from bpc.server.auth import hash_token, new_totp_secret
from bpc.server.cli import CliError, init_server, main
from bpc.server.config import ConfigError, ServerConfig
from bpc.server.store import Store, StoreError


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "s.sqlite")
    s.add_project("api", "API", ["acme/api"])
    return s


def test_projects_and_repo_mapping(store):
    assert store.project("api")["repos"] == ["acme/api"]
    assert store.project_for_repo("acme/api") == "api" and store.project_for_repo("acme/x") is None
    with pytest.raises(StoreError, match="already exists"):
        store.add_project("api", "again")
    for bad in ("API", "-x", "a" * 64, "a/b"):
        with pytest.raises(StoreError, match="invalid project id"):
            store.add_project(bad, "x")
    for reserved in ("bpc.org", "bpc.anything"):
        with pytest.raises(StoreError, match="reserved"):
            store.add_project(reserved, "x")
    for repo in ("noslash", "a/b/c", "/b", "a/"):
        with pytest.raises(StoreError, match="owner/name"):
            store.add_project("p2", "x", [repo])


def test_ingest_tokens_are_stored_hashed_and_revocable(store, tmp_path):
    tok = store.mint_ingest_token("api", "ci")
    raw = b"".join(f.read_bytes() for f in tmp_path.glob("s.sqlite*"))  # main file and WAL
    assert tok.encode() not in raw and hash_token(tok).encode() in raw
    assert store.project_for_ingest_token(tok) == "api"
    store.revoke_ingest_token(tok)
    assert store.project_for_ingest_token(tok) is None
    with pytest.raises(StoreError, match="no project"):
        store.mint_ingest_token("nope", "x")


def test_users_roles_and_totp_replay_guard(store):
    u = store.add_user("Alice@Acme.test", "h", new_totp_secret(), {"developer"})
    assert u.email == "alice@acme.test" and store.user(u.id).has("developer")
    assert not u.has("compliance_officer")
    assert store.add_user("root@acme.test", "h", b"s", {"admin"}).has("compliance_officer")  # admin implies all
    with pytest.raises(StoreError, match="roles"):
        store.add_user("b@acme.test", "h", b"s", {"superuser"})
    with pytest.raises(StoreError, match="roles"):
        store.add_user("b@acme.test", "h", b"s", set())
    with pytest.raises(StoreError, match="already exists"):
        store.add_user("alice@acme.test", "h", b"s", {"developer"})
    assert store.accept_totp_step(u.id, 100) and not store.accept_totp_step(u.id, 100)
    assert not store.accept_totp_step(u.id, 99) and store.accept_totp_step(u.id, 101)


def test_sessions_expire(store):
    u = store.add_user("a@acme.test", "h", b"s", {"developer"})
    store.create_session(u.id, expires_ts="2000-01-01T00:00:00.000000Z", session_id="old", csrf="c")
    store.create_session(u.id, expires_ts="2999-01-01T00:00:00.000000Z", session_id="new", csrf="c")
    assert store.session("old") is None and store.session("new")["user_id"] == u.id


def test_gates_decide_once(store):
    gid = store.open_gate("api", "Ship", 3)
    assert store.open_gate("api", "Ship", 3) == gid
    assert store.decide_gate(gid, status="approved", decision_seq=4, decided_by="a")
    assert not store.decide_gate(gid, status="rejected", decision_seq=5, decided_by="b")
    assert store.gate(gid)["status"] == "approved"
    assert store.gates(status="open") == [] and len(store.gates(project="api")) == 1
    with pytest.raises(StoreError):
        store.decide_gate(gid, status="maybe", decision_seq=1, decided_by="a")


def cfg(tmp_path, **kw):
    return ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme",
                        public_url="https://x.test", **{"tsa_url": "", **kw})


def test_init_creates_private_keys_and_refuses_to_reinitialise(tmp_path):
    c = cfg(tmp_path)
    init_server(c, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    assert stat.S_IMODE(os.stat(c.data_dir).st_mode) == 0o700
    for key in (c.ledger_key, c.seal_key):
        assert stat.S_IMODE(os.stat(key).st_mode) == 0o600
    assert ServerConfig.load(c.data_dir).origin == "x.test/acme"
    with pytest.raises(CliError, match="already initialised"):
        init_server(c, admin_email="a@acme.test", password="long enough pw", totp_secret=b"s")


def test_init_rejects_short_passwords(tmp_path):
    with pytest.raises(CliError, match="at least 12"):
        init_server(cfg(tmp_path), admin_email="a@acme.test", password="short", totp_secret=b"s")


def test_config_validation(tmp_path):
    with pytest.raises(ConfigError, match="https"):
        ServerConfig(data_dir=tmp_path, origin="o", org_name="n", public_url="http://example.com")
    assert cfg(tmp_path).oidc_audience == "https://x.test"
    with pytest.raises(ConfigError, match="bpcd init"):
        ServerConfig.load(tmp_path / "missing")
    c = cfg(tmp_path)
    c.save()
    (c.data_dir / "bpcd.json").write_text('{"origin": "o", "org_name": "n", "public_url": "https://x", "bogus": 1}')
    with pytest.raises(ConfigError, match="unknown settings"):
        ServerConfig.load(c.data_dir)


def test_cli_project_and_token_commands(tmp_path, capsys):
    c = cfg(tmp_path)
    init_server(c, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    d = str(c.data_dir)
    assert main(["--data-dir", d, "project", "add", "api", "--name", "API", "--repo", "acme/api"]) == 0
    assert main(["--data-dir", d, "token", "mint", "api", "--label", "laptop"]) == 0
    token = capsys.readouterr().out.strip().splitlines()[-1]
    assert token.startswith("bpci_") and Store(c.store_db).project_for_ingest_token(token) == "api"
    assert main(["--data-dir", d, "project", "add", "api", "--name", "dup"]) == 1
    assert "already exists" in capsys.readouterr().err
    assert main(["--data-dir", str(tmp_path / "nothing"), "project", "add", "x", "--name", "x"]) == 1


def test_cli_sync_without_a_token_explains_what_to_set(tmp_path, capsys, monkeypatch):
    c = cfg(tmp_path)
    init_server(c, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    monkeypatch.delenv("BPC_GITHUB_TOKEN", raising=False)
    assert main(["--data-dir", str(c.data_dir), "sync"]) == 1
    assert "BPC_GITHUB_TOKEN" in capsys.readouterr().err


def test_cli_init_and_user_add_enrol_totp_interactively(tmp_path, capsys, monkeypatch):
    from bpc.server import cli
    from bpc.server.auth import totp_at

    secrets_seen = []
    real_uri = cli.totp_uri

    def spy_uri(secret, **kw):
        secrets_seen.append(secret)
        return real_uri(secret, **kw)

    monkeypatch.setattr(cli, "totp_uri", spy_uri)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "long enough pw")
    answers = iter(["000000"])  # one wrong code first, then the right one

    def fake_input(prompt=""):
        try:
            return next(answers)
        except StopIteration:
            import time
            return totp_at(secrets_seen[-1], int(time.time()))

    monkeypatch.setattr("builtins.input", fake_input)
    d = str(tmp_path / "d")
    assert main(["--data-dir", d, "init", "--origin", "x.test/acme", "--org", "Acme",
                 "--public-url", "https://x.test/", "--admin-email", "a@acme.test"]) == 0
    out = capsys.readouterr().out
    assert "otpauth://totp/" in out and "did not match" in out and "Back up" in out
    assert ServerConfig.load(d).public_url == "https://x.test"
    assert main(["--data-dir", d, "user", "add", "ao@acme.test", "--role", "authorised_official"]) == 0
    assert Store(ServerConfig.load(d).store_db).user_auth_row("ao@acme.test") is not None


def test_cli_issue_writes_a_document(tmp_path, capsys):
    from bpc.server.app import open_services
    from bpc.server.github import GitHubSync

    from ..fake_github import API, FakeGitHub
    from .conftest import sample_pr

    c = cfg(tmp_path)
    init_server(c, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    Store(c.store_db).add_project("api", "API", ["acme/api"])
    gh = FakeGitHub()
    gh.add("acme/api", sample_pr())
    svc = open_services(c)
    GitHubSync(svc.ledger, client=gh.client(), api=API).sync_repo("api", "acme/api")
    svc.ledger.close()
    assert main(["--data-dir", str(c.data_dir), "issue", "api", "acme/api", "7"]) == 0
    out = capsys.readouterr().out
    assert "Issued" in out and "independent-approval: satisfied" in out
    assert any(c.docs_dir.rglob("*.pdf"))


def test_ci_policy_defaults_validation_and_migration_of_an_older_database(tmp_path):
    import sqlite3

    from bpc.server.store import Store, StoreError

    old = tmp_path / "old.db"
    con = sqlite3.connect(old)
    con.execute("CREATE TABLE projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, repos TEXT NOT NULL DEFAULT '[]', "
                "created_ts TEXT NOT NULL)")
    con.execute("INSERT INTO projects VALUES ('api', 'API', '[\"acme/api\"]', '2026-01-01T00:00:00.000000Z')")
    con.commit()
    con.close()
    store = Store(old)  # a database from before the CI policy gains the column, with the safe default
    assert store.project("api") == {"id": "api", "name": "API", "repos": ["acme/api"]}
    assert store.ci_policy("api") == {"refs": [], "workflows": [], "repository_ids": {}}
    assert store.set_ci_policy("api", refs=["refs/tags/v*", "refs/heads/main"])["refs"] == ["refs/heads/main",
                                                                                           "refs/tags/v*"]
    store.bind_repository_id("api", "acme/api", "42")
    store.bind_repository_id("api", "acme/api", "43")  # never overwritten
    assert store.set_ci_policy("api", workflows=[])["repository_ids"] == {"acme/api": "42"}
    assert Store(old).ci_policy("api")["refs"] == ["refs/heads/main", "refs/tags/v*"]  # reopening keeps it
    for bad in ("", " refs/heads/main", "x" * 301):
        with pytest.raises(StoreError):
            store.set_ci_policy("api", refs=[bad])
    with pytest.raises(StoreError):
        store.set_ci_policy("nope", refs=["refs/heads/main"])


def test_cli_ci_policy_shows_sets_and_resets(tmp_path, capsys):
    c = cfg(tmp_path)
    init_server(c, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    d = str(c.data_dir)
    assert main(["--data-dir", d, "project", "add", "api", "--name", "API", "--repo", "acme/api"]) == 0
    capsys.readouterr()
    assert main(["--data-dir", d, "project", "ci-policy", "api"]) == 0
    out = capsys.readouterr().out
    assert "refs/heads/main, refs/heads/master (default)" in out and "of the repository itself" in out
    assert main(["--data-dir", d, "project", "ci-policy", "api", "--ref", "refs/heads/main", "--ref", "refs/tags/v*",
                 "--workflow", "acme/api/.github/workflows/ci.yml@refs/heads/main"]) == 0
    out = capsys.readouterr().out
    assert "refs/heads/main, refs/tags/v*" in out and "(default)" not in out
    assert Store(c.store_db).ci_policy("api")["workflows"] == ["acme/api/.github/workflows/ci.yml@refs/heads/main"]
    assert main(["--data-dir", d, "project", "ci-policy", "api", "--default-refs"]) == 0  # workflows are kept
    policy = Store(c.store_db).ci_policy("api")
    assert policy["refs"] == [] and len(policy["workflows"]) == 1
    assert main(["--data-dir", d, "project", "ci-policy", "api", "--ref", "x", "--default-refs"]) == 1
    assert main(["--data-dir", d, "project", "ci-policy", "nope"]) == 1
    assert "no project" in capsys.readouterr().err
