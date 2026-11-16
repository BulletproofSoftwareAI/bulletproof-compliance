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
def summary(server, summary_file, request):
    """The `server` fixture's data directory, served again with the summary credential configured
    (and, when parametrised indirectly, with that summary_cache_seconds)."""
    cfg = server.cfg
    cfg.summary_token_file = str(summary_file)
    if hasattr(request, "param"):
        cfg.summary_cache_seconds = request.param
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


def blocking_evaluate(monkeypatch):
    """An evaluation that waits until released, standing in for a slow one over a large ledger."""
    import threading

    calls, entered, release = [], threading.Event(), threading.Event()
    real = app_module.evaluate

    def slow(ledger, project, controls, *a, **k):
        calls.append(project)
        entered.set()
        release.wait(60)
        return real(ledger, project, controls, *a, **k)

    monkeypatch.setattr(app_module, "evaluate", slow)
    return calls, entered, release


def wait_for(predicate, timeout=10.0):
    import time

    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.02)
    return True


def test_concurrent_first_calls_run_one_computation_and_never_wait_for_it(summary, monkeypatch):
    import threading

    client, token, _server = summary
    calls, entered, release = blocking_evaluate(monkeypatch)
    starter = []
    t = threading.Thread(target=lambda: starter.append(client.get("/v1/summary", headers=bearer(token))))
    t.start()
    assert entered.wait(10)
    try:
        for _ in range(5):  # while it computes, with no earlier result: 503 at once, never a wait
            r = client.get("/v1/summary", headers=bearer(token))
            assert r.status_code == 503 and int(r.headers["retry-after"]) > 0
    finally:
        release.set()
    t.join(30)
    assert starter[0].status_code == 200
    assert sorted(calls) == ["api", "web"]


def test_a_slow_summary_does_not_starve_readyz_or_ingest(summary, monkeypatch):
    """More concurrent summary calls than the server has worker threads (40), while one evaluation is slow."""
    import threading
    import uuid

    client, token, server = summary
    calls, entered, release = blocking_evaluate(monkeypatch)
    results = []

    def call():
        results.append(client.get("/v1/summary", headers=bearer(token)).status_code)

    callers = [threading.Thread(target=call, daemon=True) for _ in range(60)]
    try:
        for c in callers:
            c.start()
        assert entered.wait(10)
        answered = {}

        def probe():
            answered["readyz"] = client.get("/readyz").status_code
            answered["ingest"] = client.post(
                "/v1/projects/api/records", headers=bearer(server.token),
                json={"type": "log", "idempotency_key": uuid.uuid4().hex, "attrs": {"message": "m"}}).status_code

        p = threading.Thread(target=probe, daemon=True)
        p.start()
        p.join(5)
        assert answered == {"readyz": 200, "ingest": 201}, "the summary held the server's workers"
    finally:
        release.set()
        for c in callers:
            c.join(60)
    assert sorted(calls) == ["api", "web"]  # exactly one computation
    assert set(results) <= {200, 503} and results.count(200) >= 1


def test_an_expired_summary_is_served_stale_while_one_refresh_runs(summary, monkeypatch):
    client, token, _server = summary
    now = [1000.0]
    monkeypatch.setattr(app_module, "_monotonic", lambda: now[0])
    first = client.get("/v1/summary", headers=bearer(token)).json()
    calls, entered, release = blocking_evaluate(monkeypatch)
    now[0] += 29
    assert client.get("/v1/summary", headers=bearer(token)).json() == first and calls == []  # still fresh
    now[0] += 2  # 31 s after the first computation
    try:
        for _ in range(3):
            r = client.get("/v1/summary", headers=bearer(token))
            assert r.status_code == 200 and r.json() == {**first, "stale": True}  # the previous result, at once
        assert entered.wait(10)
    finally:
        release.set()
    assert wait_for(lambda: len(calls) == 2)
    assert wait_for(lambda: client.get("/v1/summary", headers=bearer(token)).json()["as_of"] != first["as_of"])
    assert client.get("/v1/summary", headers=bearer(token)).json()["stale"] is False
    assert sorted(calls) == ["api", "web"]  # one refresh, not one per call


def test_a_stale_summary_is_not_served_past_ten_times_the_ttl(summary, monkeypatch):
    """Recomputation keeps failing: the old result is served marked stale up to 10 x 30 s, then 503."""
    client, token, _server = summary
    now = [1000.0]
    monkeypatch.setattr(app_module, "_monotonic", lambda: now[0])
    first = client.get("/v1/summary", headers=bearer(token)).json()
    assert first["stale"] is False

    def broken(*_a, **_k):
        raise RuntimeError("the ledger is unhappy")

    monkeypatch.setattr(app_module, "evaluate", broken)
    for at in (31, 150, 299):
        now[0] = 1000.0 + at
        r = client.get("/v1/summary", headers=bearer(token))
        assert r.status_code == 200 and r.json() == {**first, "stale": True}, at
    now[0] = 1000.0 + 301
    for _ in range(3):
        r = client.get("/v1/summary", headers=bearer(token))
        assert r.status_code == 503 and r.headers["retry-after"] == "5"


def test_the_maximum_stale_age_is_at_least_a_minute(summary):
    from bpc.server.app import SummaryCache

    assert SummaryCache(30).max_stale_s == 300
    assert SummaryCache(2).max_stale_s == 60
    assert SummaryCache(0).max_stale_s == 0  # with no cache nothing old is ever served


def test_a_computation_that_never_returns_is_bounded_and_then_replaced(summary, monkeypatch):
    import threading

    client, token, _server = summary
    monkeypatch.setattr(app_module, "SUMMARY_COMPUTE_TIMEOUT_S", 0.5)
    release, calls = threading.Event(), []
    real = app_module.evaluate

    def first_one_hangs(ledger, project, controls, *a, **k):
        calls.append(project)
        if len(calls) == 1:
            release.wait(60)
        return real(ledger, project, controls, *a, **k)

    monkeypatch.setattr(app_module, "evaluate", first_one_hangs)
    finished, real_summary = [], app_module.cross_project_summary

    def summary_then_count(svc):
        try:
            return real_summary(svc)
        finally:
            finished.append(True)

    monkeypatch.setattr(app_module, "cross_project_summary", summary_then_count)
    out = []
    try:
        t = threading.Thread(target=lambda: out.append(client.get("/v1/summary", headers=bearer(token))),
                             daemon=True)
        t.start()
        t.join(5)
        assert out, "the caller that started a stuck computation waited for it without a limit"
        assert out[0].status_code == 503 and out[0].headers["retry-after"] == "5"
        import time

        time.sleep(0.6)  # past the deadline: the stuck computation is abandoned, a new one may start
        r = client.get("/v1/summary", headers=bearer(token))
        assert r.status_code == 200 and r.json()["stale"] is False
        assert calls[1:] == ["api", "web"]  # the replacement; the stuck one is still on its first project
    finally:
        release.set()
        # The stuck computation resumes and reads the ledger: let it finish before the fixture shuts the
        # app down, so the test never depends on the shutdown waiting for it.
        assert wait_for(lambda: len(finished) == 2, timeout=30)
    assert calls == ["api", "api", "web", "web"]


@pytest.mark.parametrize("ttl", [30, 0])
def test_a_result_that_arrives_after_its_deadline_is_discarded(monkeypatch, ttl):
    """Re-review LOW: the computation outlives SUMMARY_COMPUTE_TIMEOUT_S (its caller gets 503), then
    returns before the next request. That request must not be served the late result: it was abandoned."""
    import asyncio
    import time

    monkeypatch.setattr(app_module, "SUMMARY_COMPUTE_TIMEOUT_S", 0.2)
    cache = app_module.SummaryCache(ttl)

    def late():
        time.sleep(0.5)  # past the deadline
        return {"which": "late"}

    def fresh():
        return {"which": "fresh"}

    async def scenario():
        with pytest.raises(app_module.ApiError) as timed_out:
            await cache.get(late)
        assert timed_out.value.status == 503
        await asyncio.sleep(0.6)  # the late computation has returned; no request came in meanwhile
        return await cache.get(fresh)

    out = asyncio.run(scenario())
    assert out == {"which": "fresh", "stale": False}


@pytest.mark.parametrize("summary", [0], indirect=True)
def test_with_no_cache_a_call_during_a_computation_gets_503_and_the_next_one_computes(summary, monkeypatch):
    """summary_cache_seconds 0, as documented: nothing cached, nothing old served, 503 while one runs."""
    import threading

    client, token, _server = summary
    assert client.app.state.svc.cfg.summary_cache_seconds == 0
    calls, entered, release = blocking_evaluate(monkeypatch)
    out = []
    t = threading.Thread(target=lambda: out.append(client.get("/v1/summary", headers=bearer(token))), daemon=True)
    t.start()
    assert entered.wait(10)
    try:
        r = client.get("/v1/summary", headers=bearer(token))
        assert r.status_code == 503 and r.headers["retry-after"] == "5"
    finally:
        release.set()
    t.join(30)
    assert out[0].status_code == 200 and out[0].json()["stale"] is False
    again = client.get("/v1/summary", headers=bearer(token))
    assert again.status_code == 200 and again.json()["stale"] is False
    assert len(calls) == 4  # computed again: nothing is cached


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
