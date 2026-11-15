"""A read-only credential for a cross-project summary, for a dashboard that shows every project.

Off unless `summary_token_file` in bpcd.json names a file holding a `bpcr_` token. The token opens
`GET /v1/summary` and nothing else: on every other route it gets what an anonymous caller gets. It
can write nothing, it is compared in constant time against the file's hash, and it is never logged.
"""

import base64
import logging
import os
import re
import stat
import uuid

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from bpc.controls.engine import evaluate
from bpc.server import app as app_module
from bpc.server.app import create_app
from bpc.server.cli import main
from bpc.server.config import ConfigError, ServerConfig

from .conftest import PUBLIC_URL

SUMMARY_RE = re.compile(r"bpcr_[A-Za-z0-9_-]{43}")
STATUSES = ("satisfied", "risk_accepted", "stale", "failing", "no_population")


@pytest.fixture
def summary_file(tmp_path):
    path = tmp_path / "summary-token"
    assert main(["token", "generate", "--kind", "summary", "--out", str(path)]) == 0
    return path


@pytest.fixture
def summary(server, summary_file):
    """The `server` fixture's data directory, served again with the summary credential configured."""
    cfg = server.cfg
    cfg.summary_token_file = str(summary_file)
    cfg.save()
    server.client.__exit__(None, None, None)  # one server per data directory
    app = create_app(ServerConfig.load(cfg.data_dir), run_jobs=False)
    with TestClient(app, base_url=PUBLIC_URL) as client:
        yield client, summary_file.read_text(), server
    server.client.__enter__()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_generate_writes_a_summary_token_to_a_0600_file(summary_file):
    assert SUMMARY_RE.fullmatch(summary_file.read_text())
    assert stat.S_IMODE(os.stat(summary_file).st_mode) == 0o600


def test_off_by_default(server, summary_file):
    assert ServerConfig.__dataclass_fields__["summary_token_file"].default == ""
    assert server.cfg.summary_token_file == ""
    for headers in ({}, bearer(summary_file.read_text()), bearer(server.token)):
        assert server.client.get("/v1/summary", headers=headers).status_code == 401


def test_the_summary_counts_controls_and_open_gates_across_projects(summary):
    client, token, server = summary
    for title in ("Deploy v2", "Rotate keys"):
        r = client.post("/v1/projects/api/records", headers=bearer(server.token),
                        json={"type": "gate_request", "idempotency_key": uuid.uuid4().hex, "attrs": {"title": title}})
        assert r.status_code == 201, r.text
    r = client.get("/v1/summary", headers=bearer(token))
    assert r.status_code == 200, r.text
    out = r.json()
    svc = client.app.state.svc
    assert [p["id"] for p in out["projects"]] == ["api", "web"]
    api = out["projects"][0]
    assert api["name"] == "Payments API" and api["records"] == 2 and api["open_gates"] == 2
    results = evaluate(svc.ledger, "api", svc.controls)
    assert api["controls"]["total"] == len(results) == len(svc.controls.controls)
    for status in STATUSES:
        assert api["controls"][status] == sum(r.status == status for r in results)
    assert api["controls"]["with_current_evidence"] == api["controls"]["satisfied"]
    assert out["totals"]["projects"] == 2 and out["totals"]["open_gates"] == 2 and out["totals"]["records"] == 2
    assert out["totals"]["controls"]["total"] == 2 * len(results)
    assert out["controls_version"] == svc.controls.version


def counting_evaluate(monkeypatch):
    calls = []
    real = app_module.evaluate

    def counted(ledger, project, controls, *a, **k):
        calls.append(project)
        return real(ledger, project, controls, *a, **k)

    monkeypatch.setattr(app_module, "evaluate", counted)
    return calls


def test_rapid_summary_calls_evaluate_the_controls_once(summary, monkeypatch):
    client, token, _server = summary
    assert client.app.state.svc.cfg.summary_cache_seconds == 30  # the default
    calls = counting_evaluate(monkeypatch)
    bodies = [client.get("/v1/summary", headers=bearer(token)).json() for _ in range(10)]
    assert sorted(calls) == ["api", "web"]  # one evaluation per project, for all ten calls
    assert all(b == bodies[0] for b in bodies)


def test_concurrent_summary_calls_share_one_computation(summary, monkeypatch):
    import threading

    client, token, _server = summary
    calls = counting_evaluate(monkeypatch)
    results, start = [], threading.Barrier(8)

    def call():
        start.wait()
        results.append(client.get("/v1/summary", headers=bearer(token)).status_code)

    threads = [threading.Thread(target=call) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert results == [200] * 8
    assert sorted(calls) == ["api", "web"]


def test_the_summary_is_computed_again_once_the_cache_expires(summary, monkeypatch):
    client, token, _server = summary
    calls = counting_evaluate(monkeypatch)
    now = [1000.0]
    monkeypatch.setattr(app_module, "_monotonic", lambda: now[0])
    client.get("/v1/summary", headers=bearer(token))
    now[0] += 29
    client.get("/v1/summary", headers=bearer(token))
    assert len(calls) == 2
    now[0] += 2  # 31 s after the first computation
    client.get("/v1/summary", headers=bearer(token))
    assert len(calls) == 4


def test_an_unauthenticated_call_does_no_ledger_work(summary, monkeypatch):
    client, _token, _server = summary
    calls = counting_evaluate(monkeypatch)
    for _ in range(5):
        assert client.get("/v1/summary", headers=bearer("bpcr_" + "Q" * 43)).status_code == 401
    assert calls == []


def test_the_summary_token_gets_nothing_anywhere_else(summary):
    client, token, _server = summary
    checked = 0
    for route in client.app.routes:
        if not isinstance(route, APIRoute) or route.path == "/v1/summary":
            continue
        path = re.sub(r"\{[^}]+\}", lambda m: "1" if m.group(0) in ("{seq}", "{size}", "{n}") else "api", route.path)
        for method in sorted(route.methods - {"HEAD"}):
            anonymous = client.request(method, path, params={"old": 1}, follow_redirects=False)
            with_token = client.request(method, path, params={"old": 1}, headers=bearer(token),
                                        follow_redirects=False)
            assert with_token.status_code == anonymous.status_code, (method, path)
            assert token not in with_token.text
            checked += 1
    assert checked >= 40  # every API and portal route and method (40 when this was written)


def test_the_summary_token_cannot_write(summary):
    client, token, server = summary
    svc = client.app.state.svc
    before = svc.ledger.size("api")
    r = client.post("/v1/projects/api/records", headers=bearer(token),
                    json={"type": "log", "idempotency_key": uuid.uuid4().hex, "attrs": {"message": "x"}})
    assert r.status_code == 401
    assert client.post("/v1/summary", headers=bearer(token)).status_code == 405
    assert svc.ledger.size("api") == before


def test_other_credentials_and_wrong_tokens_do_not_open_the_summary(summary):
    client, token, server = summary
    wrong = "bpcr_" + ("A" * 43 if not token.endswith("A" * 43) else "B" * 43)
    for headers in ({}, bearer(server.token), bearer(wrong), {"Authorization": f"Basic {token}"},
                    bearer(token + "x"), bearer(token[:-1]), {"Authorization": token}):
        r = client.get("/v1/summary", headers=headers)
        assert r.status_code == 401, headers
        assert token not in r.text


def test_the_comparison_is_constant_time_on_hashes(summary, monkeypatch):
    client, token, _server = summary
    calls = []
    real = app_module.hmac.compare_digest

    def spy(a, b):
        calls.append((a, b))
        return real(a, b)

    monkeypatch.setattr(app_module.hmac, "compare_digest", spy)
    assert client.get("/v1/summary", headers=bearer(token)).status_code == 200
    assert client.get("/v1/summary", headers=bearer("bpcr_" + "Z" * 43)).status_code == 401
    assert len(calls) == 2
    for a, b in calls:
        assert len(a) == len(b) == 32 and token.encode() not in (a, b)


def test_the_token_is_never_logged(summary, caplog):
    client, token, _server = summary
    with caplog.at_level(logging.DEBUG):
        client.get("/v1/summary", headers=bearer(token))
        client.get("/v1/summary", headers=bearer(token[:-1] + "Q"))
        client.get("/v1/projects/api/status", headers=bearer(token))
    for record in caplog.records:
        assert token not in record.getMessage() and token[:-1] not in record.getMessage()


@pytest.mark.parametrize("content", ["bpci_" + "A" * 43, "bpcr_short", ""])
def test_a_bad_summary_token_file_stops_the_server_naming_the_file(tmp_path, content):
    f = tmp_path / "bad"
    f.write_text(content)
    os.chmod(f, 0o600)
    cfg = ServerConfig(data_dir=tmp_path / "x", origin="o.test/a", org_name="A", public_url=PUBLIC_URL,
                       summary_token_file=str(f))
    with pytest.raises(ConfigError) as exc:
        create_app(cfg, run_jobs=False)
    assert str(f) in str(exc.value)
    if content:
        assert content not in str(exc.value)
    missing = ServerConfig(data_dir=tmp_path / "x", origin="o.test/a", org_name="A", public_url=PUBLIC_URL,
                           summary_token_file=str(tmp_path / "missing"))
    with pytest.raises(ConfigError, match="missing"):
        create_app(missing, run_jobs=False)


def test_init_sets_the_summary_token_file(tmp_path, summary_file, capsys):
    (tmp_path / "pw").write_text("a long admin password")
    (tmp_path / "totp").write_text(base64.b32encode(os.urandom(20)).decode())
    for name in ("pw", "totp"):
        os.chmod(tmp_path / name, 0o600)
    d = tmp_path / "d"
    args = ["--data-dir", str(d), "init", "--origin", "x.test/acme", "--org", "Acme", "--public-url",
            "https://x.test", "--admin-email", "a@acme.test", "--admin-password-file", str(tmp_path / "pw"),
            "--totp-secret-file", str(tmp_path / "totp"), "--summary-token-file", str(summary_file)]
    assert main(args) == 0
    assert ServerConfig.load(d).summary_token_file == str(summary_file.resolve())
    assert summary_file.read_text() not in (d / "bpcd.json").read_text()
    assert main(args) == 0  # rerun: same setting, no-op
    ingest = tmp_path / "ingest"
    assert main(["token", "generate", "--out", str(ingest)]) == 0
    capsys.readouterr()
    other = [*args[:-1], str(ingest)]
    other[1] = str(tmp_path / "d2")
    assert main(other) == 1  # an ingest token is not a summary token
    err = capsys.readouterr().err
    assert str(ingest) in err and ingest.read_text() not in err
