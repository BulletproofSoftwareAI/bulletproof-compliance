"""The GitHub Action when bpcd cannot be reached: a few short tries, then a failed step or a kept record.

action/ingest/send.py made one try and ended in a traceback when bpcd did not answer, and the evidence
was gone. It now tries three times. With `on-unreachable: warn` it keeps the record as a file for a build
artifact, and action/resend sends kept records from another job of the same run. Only a server that
cannot be reached is treated this way: an answer that refuses the record is a failure in both modes.

Every server here is a real socket on 127.0.0.1, as in test_action_redirects.py.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import importlib.util
import json
import os
import random
import re
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from .test_action_redirects import ACCEPTED, JWT_MARK, REQUEST_MARK, SEND, Server, oidc_ok, servers, tls  # noqa: F401

yaml = pytest.importorskip("yaml")
ROOT = Path(__file__).resolve().parents[2]


def closed_port() -> int:
    """A port that refuses connections. It is below the range the system hands out for port 0 (from 32768 on
    Linux, from 49152 on macOS), so a server started later can never be given it."""
    for port in random.sample(range(20000, 30000), 50):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == errno.ECONNREFUSED:
                return port
    raise RuntimeError("no closed port found")


def load_send():
    spec = importlib.util.spec_from_file_location("send_under_test", SEND)
    send = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(send)
    return send


def step(tmp_path: Path, server_url: str, oidc_url: str, *args: str, **env_extra: str):
    """Run send.py as a step of job `test`; returns (result, the step's outputs)."""
    out_file = tmp_path / "github-output"
    out_file.write_text("")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BPC_", "ACTIONS_", "GITHUB_", "RUNNER_"))}
    env.update(BPC_SERVER=server_url, BPC_PROJECT="p", BPC_TYPE="test_run", BPC_NAME="pytest", BPC_STATUS="passed",
               BPC_FILE="", ACTIONS_ID_TOKEN_REQUEST_URL=f"{oidc_url}/token",
               ACTIONS_ID_TOKEN_REQUEST_TOKEN=REQUEST_MARK, GITHUB_RUN_ID="71", GITHUB_RUN_ATTEMPT="1",
               GITHUB_JOB="test", GITHUB_REPOSITORY="acme/api", GITHUB_SHA="a1" * 20, GITHUB_OUTPUT=str(out_file),
               RUNNER_TEMP=str(tmp_path), BPC_RETRY_WAITS="0,0", BPC_REGION_URL="")
    env.update(env_extra)
    result = subprocess.run([sys.executable, str(SEND), *args], env=env, cwd=tmp_path, capture_output=True,
                            text=True, timeout=60)
    return result, dict(line.split("=", 1) for line in out_file.read_text().splitlines())


def annotations(result, level: str) -> list[str]:
    return [line for line in result.stdout.splitlines() if line.startswith(f"::{level}::")]


def keep(tmp_path: Path, servers, name: str = "pytest", **env: str):  # noqa: F811
    """Keep one record because nothing listens; returns (its file, its hash)."""
    result, out = step(tmp_path, f"http://127.0.0.1:{closed_port()}", servers(oidc_ok).url,
                       BPC_ON_UNREACHABLE="warn", BPC_NAME=name, **env)
    assert result.returncode == 0, result.stdout + result.stderr
    return Path(out["kept-file"]), out["kept"]


def posts(server: Server) -> int:
    return sum(r["method"] == "POST" for r in server.requests)


# ── tries ────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("code", [502, 503, 504, 520, 522, 524, 530])
def test_a_short_outage_is_bridged(code, servers, tmp_path):  # noqa: F811
    answers = iter([code, code, 200])
    bpcd = servers(lambda m, p: ((status := next(answers)), {}, ACCEPTED if status == 200 else {"error": "down"}))
    result, out = step(tmp_path, bpcd.url, servers(oidc_ok).url)
    assert result.returncode == 0, result.stdout + result.stderr
    assert posts(bpcd) == 3 and "recorded test_run as p#1" in result.stdout
    assert out == {} and not annotations(result, "warning")


@pytest.mark.parametrize("mode", [{}, {"BPC_ON_UNREACHABLE": ""}, {"BPC_ON_UNREACHABLE": "fail"}])
def test_by_default_an_unreachable_server_fails_the_step_and_keeps_nothing(mode, servers, tmp_path):  # noqa: F811
    port = closed_port()
    result, out = step(tmp_path, f"http://127.0.0.1:{port}", servers(oidc_ok).url, **mode)
    text = result.stdout + result.stderr
    assert result.returncode == 1 and "Traceback" not in text, text
    assert len(annotations(result, "error")) == 1 and "ConnectionRefusedError" in text and "3 tries" in text
    assert out == {} and not list(tmp_path.rglob("*bpc-unsent*"))


@pytest.mark.parametrize("mode", ["fail", "warn"])
@pytest.mark.parametrize("code", [400, 401, 403, 409, 422, 429, 500])
def test_a_refused_record_fails_in_both_modes_after_one_try(code, mode, servers, tmp_path):  # noqa: F811
    bpcd = servers(lambda m, p: (code, {}, {"error": "no"}))
    result, out = step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_ON_UNREACHABLE=mode)
    assert result.returncode == 1 and f"HTTP {code}" in result.stdout, result.stdout + result.stderr
    assert posts(bpcd) == 1 and out == {}


def test_a_proxys_page_is_never_shown(servers, tmp_path):  # noqa: F811
    page = {"page": "compliance.example.com | blocked", "error": {"host": "compliance.example.com"}}
    bpcd = servers(lambda m, p: (403, {}, page))
    result, _ = step(tmp_path, bpcd.url, servers(oidc_ok).url)
    assert result.returncode == 1 and "HTTP 403" in result.stdout and "example.com" not in result.stdout + result.stderr


def test_a_servers_text_cannot_start_a_workflow_command(servers, tmp_path):  # noqa: F811
    bpcd = servers(lambda m, p: (422, {}, {"error": "no\n::set-output name=x::y"}))
    result, _ = step(tmp_path, bpcd.url, servers(oidc_ok).url)
    assert result.returncode == 1 and [x for x in result.stdout.splitlines() if x.startswith("::")][1:] \
        == annotations(result, "error"), result.stdout


@pytest.mark.parametrize("answer", [{}, [], {"record": {}}, {"record": 1, "receipt": {}}])
def test_an_answer_that_names_no_record_is_a_failure(answer, servers, tmp_path):  # noqa: F811
    bpcd = servers(lambda m, p: (200, {}, answer))
    result, out = step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_ON_UNREACHABLE="warn")
    assert result.returncode == 1 and len(annotations(result, "error")) == 1 and out == {}, result.stdout
    assert "Traceback" not in result.stderr


def test_a_wrong_setting_is_not_an_outage(servers, tmp_path):  # noqa: F811
    bpcd = servers(lambda m, p: (404, {}, {"error": "no such project"}))
    result, out = step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_ON_UNREACHABLE="warn", BPC_PROJECT="my proj/x")
    assert result.returncode == 1 and out == {} and "no such project" in result.stdout, result.stdout + result.stderr
    assert bpcd.requests[0]["path"] == "/v1/projects/my%20proj%2Fx/records"
    result, out = step(tmp_path, "http://127.0.0.1:1/a b", servers(oidc_ok).url, BPC_ON_UNREACHABLE="warn")
    assert result.returncode == 1 and out == {} and "setting" in annotations(result, "error")[0], result.stdout


def test_a_missing_result_file_is_a_wrong_setting(servers, tmp_path):  # noqa: F811
    bpcd = servers(lambda m, p: (201, {}, ACCEPTED))
    result, out = step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_ON_UNREACHABLE="warn", BPC_FILE="none.xml")
    assert result.returncode == 1 and out == {} and not bpcd.requests, result.stdout
    assert "none.xml" in annotations(result, "error")[0] and "Traceback" not in result.stderr, result.stderr


@pytest.mark.parametrize("name", ["EAI_NONAME", "EAI_AGAIN"])
def test_a_failed_name_lookup_is_named_by_its_own_kind(name):
    """Lookup errors have numbers of their own; read as system errors they get a wrong name or none."""
    error = socket.gaierror(getattr(socket, name), "lookup of secret.example failed")
    assert load_send()._cause(urllib.error.URLError(error)) == f"gaierror ({name})"


def test_each_try_has_thirty_seconds(monkeypatch):
    send, limits = load_send(), []

    def no_answer(req, timeout):
        limits.append(timeout)
        raise TimeoutError

    monkeypatch.setattr(send._opener, "open", no_answer)
    monkeypatch.setenv("BPC_RETRY_WAITS", "0,0")
    with pytest.raises(send.Unreachable):
        send.request(urllib.request.Request("http://127.0.0.1:1/"), "bpcd")
    assert limits == [30, 30, 30]


def test_a_refusal_whose_body_stalls_is_still_a_refusal(monkeypatch):
    """The status came, the text did not: not an outage, so no second try and nothing kept."""
    send = load_send()
    monkeypatch.setattr(send, "TRY_TIMEOUT", 0.3)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(10)
        calls = []

        def answer_and_stall():
            conn, _ = listener.accept()
            calls.append(conn)
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 422 Unprocessable\r\nContent-Length: 50\r\n\r\n{")

        thread = threading.Thread(target=answer_and_stall)
        thread.start()
        with pytest.raises(send.Refused, match="^HTTP 422$") as refused:
            send.request(urllib.request.Request(f"http://127.0.0.1:{listener.getsockname()[1]}/"), "bpcd")
        thread.join()
        assert refused.value.code == 422 and len(calls) == 1
        calls[0].close()


@pytest.mark.parametrize("status", [503, None])
def test_an_outage_of_githubs_token_endpoint_keeps_the_record_too(status, servers, tmp_path):  # noqa: F811
    url = servers(lambda m, p: (status, {}, {})).url if status else f"http://127.0.0.1:{closed_port()}"
    bpcd = servers(lambda m, p: (200, {}, ACCEPTED))
    result, out = step(tmp_path, bpcd.url, url, BPC_ON_UNREACHABLE="warn")
    assert result.returncode == 0 and out["kept"] and bpcd.requests == [], result.stdout + result.stderr
    assert "GitHub OIDC token endpoint" in annotations(result, "warning")[0]


def test_an_untrusted_certificate_is_never_only_a_warning(servers, tls, tmp_path):  # noqa: F811
    ctx, _ = tls
    bpcd = servers(lambda m, p: (200, {}, ACCEPTED), tls=ctx)
    result, out = step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_ON_UNREACHABLE="warn")
    assert result.returncode == 1 and "certificate" in annotations(result, "error")[0], result.stdout
    assert out == {} and bpcd.requests == []


def test_an_unknown_mode_is_refused(servers, tmp_path):  # noqa: F811
    bpcd = servers(lambda m, p: (200, {}, ACCEPTED))
    result, _ = step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_ON_UNREACHABLE="ignore")
    assert result.returncode == 1 and "on-unreachable" in annotations(result, "error")[0]
    assert bpcd.requests == []


# ── the kept record ──────────────────────────────────────────────────────────


def test_warn_keeps_a_complete_record_and_says_one_is_missing(servers, tmp_path):  # noqa: F811
    (tmp_path / "junit.xml").write_bytes(b"<testsuite/>")
    region = servers(lambda m, p: (200, {}, "westus2"))
    port = closed_port()
    result, out = step(tmp_path, f"http://localhost:{port}", servers(oidc_ok).url, BPC_ON_UNREACHABLE="warn",
                       BPC_FILE="junit.xml", BPC_REGION_URL=region.url)
    assert result.returncode == 0, result.stdout + result.stderr
    [warning] = annotations(result, "warning")
    assert "1 evidence record" in warning and "is missing on the server" in warning and "test_run" in warning
    raw = Path(out["kept-file"]).read_bytes()
    assert out["kept"] == hashlib.sha256(raw).hexdigest() and out["artifact"] == f"bpc-unsent-{out['kept'][:16]}"
    kept = json.loads(raw)
    assert set(kept) == {"bpc_unsent", "origin", "failure", "record"} and kept["bpc_unsent"] == 1
    assert kept["origin"] == {"project": "p", "repository": "acme/api", "run_id": "71", "sha": "a1" * 20}
    assert kept["failure"]["error"] == "bpcd: ConnectionRefusedError (ECONNREFUSED)" and kept["failure"]["tries"] == 3
    assert kept["failure"]["runner_region"] == "westus2"
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z", kept["failure"]["utc"])
    record = kept["record"]
    assert re.fullmatch("gha:71:1:test:pytest:test_run:[0-9a-f]{24}", record["idempotency_key"])
    assert record["attrs"] == {"name": "pytest", "status": "passed", "file": "junit.xml"}
    assert base64.b64decode(record["payload_b64"]) == b"<testsuite/>" and record["client_ts"] == kept["failure"]["utc"]
    # The log and the artifact of a public repository can be read by anyone.
    for text in (result.stdout + result.stderr, raw.decode()):
        assert "localhost" not in text and "127.0.0.1" not in text and str(port) not in text, text
    assert JWT_MARK not in raw.decode() and REQUEST_MARK not in raw.decode()


@pytest.mark.parametrize("answer", [(404, {}, {}), (200, {}, "no\n::error::region"), None])
def test_an_unknown_region_is_named_unknown(answer, servers, tmp_path):  # noqa: F811
    url = servers(lambda m, p: answer).url if answer else f"http://127.0.0.1:{closed_port()}"
    kept, _ = keep(tmp_path, servers, BPC_REGION_URL=url)
    assert json.loads(kept.read_text())["failure"]["runner_region"] == "unknown"


# ── sending it later ─────────────────────────────────────────────────────────


def resend(tmp_path, server_url, servers, hashes, **env):  # noqa: F811
    return step(tmp_path, server_url, servers(oidc_ok).url, "--kept", str(tmp_path / "bpc-unsent"),
                BPC_KEPT=" ".join(hashes), GITHUB_JOB="resend", GITHUB_RUN_ATTEMPT="2", **env)


def recording(servers, status=201):  # noqa: F811
    """A bpcd that keeps the bodies it is sent."""
    bodies: list[dict] = []
    server = servers(lambda m, p: (status, {}, ACCEPTED if status < 400 else {"error": "used"}))
    handler = server.httpd.RequestHandlerClass
    original = handler._handle

    def handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        bodies.append(json.loads(raw))
        del self.headers["Content-Length"]
        original(self)

    handler.do_POST = handle
    return server, bodies


def test_kept_records_are_sent_as_they_were(servers, tmp_path):  # noqa: F811
    first, h1 = keep(tmp_path, servers)
    second, h2 = keep(tmp_path, servers, name="grype", BPC_TYPE="scan")
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, [h1, h2])
    assert result.returncode == 0, result.stdout + result.stderr
    assert bodies == [json.loads(first.read_text())["record"], json.loads(second.read_text())["record"]]
    assert "2 of 2" in result.stdout and not annotations(result, "warning")


def test_a_record_the_server_already_has_is_not_missing(servers, tmp_path):  # noqa: F811
    """The first try can have arrived although its answer did not. A later attempt then gets 409."""
    _, h = keep(tmp_path, servers)
    bpcd = servers(lambda m, p: (409, {}, {"error": "used", "already_stored": True}))
    result, _ = resend(tmp_path, bpcd.url, servers, [h])
    assert result.returncode == 0 and "already" in result.stdout, result.stdout + result.stderr


@pytest.mark.parametrize("mode", ["fail", "warn"])
@pytest.mark.parametrize("more,says", [
    ({"already_stored": False}, "is not on the server as it was kept"), ({}, "does not say"), ({"already_stored": None}, "does not say"),
    ({"already_stored": "true"}, "does not say"), ({"already_stored": 1}, "does not say")])
def test_a_key_used_before_is_no_proof_of_delivery(more, says, mode, servers, tmp_path):  # noqa: F811
    """Without the server's word that it holds this evidence, as from a server up to 0.4.1, it is not counted."""
    kept, h = keep(tmp_path, servers)
    bpcd = servers(lambda m, p: (409, {}, {"error": "used", **more}))
    result, _ = resend(tmp_path, bpcd.url, servers, [h], BPC_ON_UNREACHABLE=mode)
    assert result.returncode == 1 and "0 of 1" in result.stdout, result.stdout + result.stderr
    error, = annotations(result, "error")
    assert says in error and h[:16] in error and json.loads(kept.read_text())["record"]["idempotency_key"] in error


@pytest.mark.parametrize("name", ["not among", "is not a record of", "is not among the downloaded files"])
def test_the_total_does_not_depend_on_what_a_record_is_called(name, servers, tmp_path):  # noqa: F811
    _, h = keep(tmp_path, servers, name=name)
    bpcd = servers(lambda m, p: (409, {}, {"error": f"used by {name}", "already_stored": False}))
    result, _ = resend(tmp_path, bpcd.url, servers, [h])
    assert result.returncode == 1 and "0 of 1 kept records" in result.stdout, result.stdout + result.stderr
    result, _ = resend(tmp_path, bpcd.url, servers, [h, "e" * 64])
    assert result.returncode == 1 and "0 of 2 kept records" in result.stdout, result.stdout + result.stderr


def test_two_results_under_one_name_are_two_records(servers, tmp_path):  # noqa: F811
    """The legs of a matrix share job id, name and type. One key for both would drop the second result."""
    hashes = [keep(tmp_path, servers, BPC_STATUS=s)[1] for s in ("passed", "failed", "passed")]
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, ["all"])
    assert result.returncode == 0, result.stdout
    assert {b["attrs"]["status"] for b in bodies} == {"passed", "failed"}
    keys = {(b["attrs"]["status"], b["idempotency_key"]) for b in bodies}
    assert len(keys) == 2 and len(set(hashes)) == 3, keys  # the same result twice has one key


def test_two_files_with_the_same_status_are_two_records(servers, tmp_path):  # noqa: F811
    report, bodies = tmp_path / "junit.xml", []
    for text in ("<a/>", "<b/>"):
        report.write_text(text)
        bpcd, sent = recording(servers)
        assert step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_FILE=str(report))[0].returncode == 0
        bodies += sent
    assert len({b["idempotency_key"] for b in bodies}) == 2, [b["idempotency_key"] for b in bodies]


def test_a_long_name_still_makes_a_valid_key(servers, tmp_path):  # noqa: F811
    bpcd, bodies = recording(servers)
    for name in ("x" * 200 + "a", "x" * 200 + "b"):
        assert step(tmp_path, bpcd.url, servers(oidc_ok).url, BPC_NAME=name)[0].returncode == 0
    keys = [b["idempotency_key"] for b in bodies]
    assert len(set(keys)) == 2 and all(k.startswith("gha:71:1:") and len(k) <= 128 for k in keys), keys


def test_all_sends_what_an_earlier_attempt_kept(servers, tmp_path):  # noqa: F811
    keep(tmp_path, servers, BPC_STATUS="failed")
    keep(tmp_path, servers, GITHUB_RUN_ATTEMPT="2")
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, ["all"])
    assert result.returncode == 0 and len(bodies) == 2 and "2 of 2" in result.stdout, result.stdout


def test_all_with_nothing_kept_needs_no_server(servers, tmp_path):  # noqa: F811
    result, _ = resend(tmp_path, f"http://127.0.0.1:{closed_port()}", servers, ["all"])
    assert result.returncode == 0 and not annotations(result, "warning"), result.stdout + result.stderr
    assert "no kept record was found" in result.stdout and "expired" in result.stdout, result.stdout


@pytest.mark.parametrize("other", [{"BPC_PROJECT": "q"}, {"GITHUB_SHA": "b2" * 20}, {"GITHUB_RUN_ID": "72"},
                                   {"GITHUB_REPOSITORY": "acme/web"}])
def test_a_record_of_another_run_commit_or_project_is_refused(other, servers, tmp_path):  # noqa: F811
    keep(tmp_path, servers)
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, ["all"], BPC_ON_UNREACHABLE="warn", **other)
    assert result.returncode == 1 and bodies == [] and "0 of 1" in result.stdout, result.stdout


@pytest.mark.parametrize("text", ["{", "[]", "{}", '{"origin": 1}'])
def test_a_file_that_is_no_record_is_refused(text, servers, tmp_path):  # noqa: F811
    _, h = keep(tmp_path, servers)
    (tmp_path / "bpc-unsent" / "other.json").write_text(text)
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, ["all"])
    assert result.returncode == 1 and len(bodies) == 1 and "1 of 2" in result.stdout, result.stdout + result.stderr


def test_an_outage_midway_counts_only_what_is_missing(servers, tmp_path):  # noqa: F811
    """A record an earlier resend delivered is not reported as missing because another try fails first."""
    for n in ("a", "b", "c"):
        keep(tmp_path, servers, name=n)
    answers = iter([503, 503, 503, 409, 201])
    bpcd = servers(lambda m, p: ((s := next(answers)), {}, ACCEPTED if s == 201 else {"error": "x", "already_stored": True}))
    result, _ = resend(tmp_path, bpcd.url, servers, ["all"], BPC_ON_UNREACHABLE="warn")
    assert result.returncode == 0 and "2 of 3" in result.stdout, result.stdout
    assert "1 evidence record is missing" in annotations(result, "warning")[0]


def test_a_file_no_job_vouches_for_is_never_sent(servers, tmp_path):  # noqa: F811
    """Any job of the run can upload an artifact. Only a hash from a job's output makes it evidence."""
    kept, h = keep(tmp_path, servers)
    planted = json.loads(kept.read_text())
    planted["record"]["attrs"]["status"] = "passed (planted)"
    (kept.parent / "planted.json").write_text(json.dumps(planted))
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, [h])
    assert result.returncode == 0 and len(bodies) == 1 and bodies[0]["attrs"]["status"] == "passed", result.stdout


@pytest.mark.parametrize("mode", ["fail", "warn"])
def test_a_kept_record_that_is_gone_or_changed_fails(mode, servers, tmp_path):  # noqa: F811
    kept, h = keep(tmp_path, servers)
    kept.write_text(kept.read_text().replace("passed", "failed"))
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, [h], BPC_ON_UNREACHABLE=mode)
    assert result.returncode == 1 and bodies == [] and h[:16] in annotations(result, "error")[0], result.stdout


@pytest.mark.parametrize("value", ["", " ", "  \n "])
@pytest.mark.parametrize("mode", ["fail", "warn"])
def test_empty_outputs_of_a_healthy_run_pass(value, mode, servers, tmp_path):  # noqa: F811
    """action/ingest leaves `kept` empty when the record is on the server. The server is not asked again."""
    result, _ = resend(tmp_path, f"http://127.0.0.1:{closed_port()}", servers, [value], BPC_ON_UNREACHABLE=mode)
    assert result.returncode == 0 and "Traceback" not in result.stderr, result.stdout + result.stderr
    assert "`kept` is empty and no kept record" in result.stdout, result.stdout
    assert not annotations(result, "warning") and not annotations(result, "error"), result.stdout


@pytest.mark.parametrize("mode", ["fail", "warn"])
@pytest.mark.parametrize("other", [{}, {"BPC_PROJECT": "q"}])
def test_an_empty_list_cannot_hide_a_kept_record(other, mode, servers, tmp_path):  # noqa: F811
    """A mistyped output name arrives empty too. The records are counted, also under a wrong project, and not sent."""
    for name in ("a", "b"):
        keep(tmp_path, servers, name=name)
    bpcd, _ = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, [], BPC_ON_UNREACHABLE=mode, **other)
    assert result.returncode == 1 and bpcd.requests == [], result.stdout + result.stderr
    [error] = annotations(result, "error")
    assert "2 kept records of this run were found" in error and "`kept` does not list" in error, error


@pytest.mark.parametrize("text", ["{", "[]", '{"origin": 1}', "another run"])
def test_with_an_empty_list_a_file_that_is_no_record_of_this_run_is_named(text, servers, tmp_path):  # noqa: F811
    if text == "another run":
        keep(tmp_path, servers, GITHUB_RUN_ID="72")
    else:
        (tmp_path / "bpc-unsent").mkdir()
        (tmp_path / "bpc-unsent" / "other.json").write_text(text)
    bpcd, _ = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, [])
    assert result.returncode == 0 and bpcd.requests == [], result.stdout + result.stderr
    [warning] = annotations(result, "warning")
    assert "1 downloaded file" in warning and "not a kept record of this run" in warning, warning


def spoil(folder: Path, kind: str) -> None:
    """Put one entry that cannot be read as a record beside the kept ones."""
    folder.mkdir(exist_ok=True)
    path = folder / "secret-name.json"
    if kind == "deep":
        path.write_text("[" * 200_000)
    elif kind == "dangling":
        path.symlink_to(folder / "nowhere")
    elif kind == "loop":
        path.symlink_to(path)
    elif kind == "pipe":
        os.mkfifo(path)
    elif kind == "folder":
        path.mkdir()
    elif kind == "linked":
        (folder.parent / "elsewhere").mkdir()
        (folder / "linked").symlink_to(folder.parent / "elsewhere")
    else:
        (folder / "locked").mkdir(mode=0)


UNREADABLE = ["deep", "dangling", "loop", "pipe", "folder", "linked", "locked"]


@pytest.fixture
def unlock(tmp_path):
    yield
    if (locked := tmp_path / "bpc-unsent" / "locked").exists():
        locked.chmod(0o700)


@pytest.mark.parametrize("kind", UNREADABLE)
@pytest.mark.parametrize("kept_too", [False, True])
def test_with_an_empty_list_an_unreadable_file_is_counted(kind, kept_too, servers, tmp_path, unlock):  # noqa: F811
    if kind == "locked" and os.geteuid() == 0:
        pytest.skip("root can read every folder")
    if kept_too:
        keep(tmp_path, servers)
    spoil(tmp_path / "bpc-unsent", kind)
    bpcd, _ = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, [])
    text = result.stdout + result.stderr
    assert result.returncode == int(kept_too) and bpcd.requests == [], text
    assert "Traceback" not in text and "secret-name" not in text and "[[" not in text, text[-2000:]
    [warning] = annotations(result, "warning")
    assert "1 downloaded file" in warning and "cannot be read" in warning, warning
    assert len(annotations(result, "error")) == int(kept_too), text


@pytest.mark.parametrize("kind", UNREADABLE)
def test_an_unreadable_file_fails_all_but_not_the_records_beside_it(kind, servers, tmp_path, unlock):  # noqa: F811
    if kind == "locked" and os.geteuid() == 0:
        pytest.skip("root can read every folder")
    _, h = keep(tmp_path, servers)
    spoil(tmp_path / "bpc-unsent", kind)
    for listed, code, count in ((["all"], 1, "1 of 2"), ([h], 0, "1 of 1")):
        bpcd, bodies = recording(servers)
        result, _ = resend(tmp_path, bpcd.url, servers, listed, BPC_ON_UNREACHABLE="warn")
        text = result.stdout + result.stderr
        assert result.returncode == code and len(bodies) == 1 and count in result.stdout, text[-2000:]
        assert "Traceback" not in text and "secret-name" not in text and "[[" not in text, text[-2000:]
        assert len(annotations(result, "error")) == code, text


@pytest.mark.parametrize("kind", ["deep", "loop"])
def test_a_listed_record_that_became_unreadable_fails(kind, servers, tmp_path):  # noqa: F811
    kept, h = keep(tmp_path, servers)
    kept.unlink()
    spoil(kept.parent, kind)
    (kept.parent / "secret-name.json").rename(kept)
    if kind == "deep":  # its own hash is listed: found, but no record
        h = hashlib.sha256(kept.read_bytes()).hexdigest()
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, [h], BPC_ON_UNREACHABLE="warn")
    assert result.returncode == 1 and bodies == [] and "Traceback" not in result.stderr, result.stderr[-2000:]
    [error] = annotations(result, "error")
    assert h[:16] in error and "0 of 1" in result.stdout, result.stdout


def test_a_deep_record_never_ends_in_a_traceback(monkeypatch, tmp_path):
    """A text can be shallow enough to read and too deep to write again. Every depth is a record or a problem."""
    send = load_send()
    for name, value in (("BPC_PROJECT", "p"), ("BPC_KEPT", "all")):
        monkeypatch.setenv(name, value)
    head = json.dumps({"origin": send.origin()})[:-1]
    for depth in [*range(100, 1100, 9), *range(1100, 60_000, 997)]:
        deep = "[" * depth + "]" * depth
        (tmp_path / "x.json").write_text(f'{head}, "record": {{"client_ts": {deep}}}}}')
        records, problems = send.kept_records(str(tmp_path))
        assert len(records) + len(problems) == 1
        for record in records.values():
            json.dumps(record)


@pytest.mark.parametrize("hashes", [["not-a-hash"], ["../" + "a" * 61], ["all", "a" * 64]])
def test_malformed_hashes_are_refused(hashes, servers, tmp_path):  # noqa: F811
    keep(tmp_path, servers)
    bpcd, bodies = recording(servers)
    result, _ = resend(tmp_path, bpcd.url, servers, hashes)
    assert result.returncode == 1 and bodies == [], result.stdout


def test_a_refusal_fails_but_the_other_records_are_still_sent(servers, tmp_path):  # noqa: F811
    hashes = [keep(tmp_path, servers, name=n)[1] for n in ("a", "b")]
    answers = iter([422, 201])
    bpcd = servers(lambda m, p: ((s := next(answers)), {}, ACCEPTED if s == 201 else {"error": "no"}))
    result, _ = resend(tmp_path, bpcd.url, servers, hashes, BPC_ON_UNREACHABLE="warn")
    assert result.returncode == 1 and posts(bpcd) == 2 and "HTTP 422" in result.stdout, result.stdout


@pytest.mark.parametrize("mode,code,level", [("warn", 0, "warning"), ("fail", 1, "error")])
def test_still_unreachable_names_the_number_and_the_command(mode, code, level, servers, tmp_path):  # noqa: F811
    hashes = [keep(tmp_path, servers, name=n)[1] for n in ("a", "b", "c")]
    port = closed_port()
    result, _ = resend(tmp_path, f"http://127.0.0.1:{port}", servers, hashes, BPC_ON_UNREACHABLE=mode)
    assert result.returncode == code, result.stdout + result.stderr
    [note] = annotations(result, level)
    assert "3 evidence records" in note and "gh run rerun" in note and "71" in note and '"resend"' in note
    assert str(port) not in result.stdout + result.stderr


# ── the wiring ───────────────────────────────────────────────────────────────


def test_the_repository_keeps_and_resends_every_record_it_sends():
    wf = yaml.safe_load((ROOT / ".github/workflows/compliance.yml").read_text())
    jobs = wf["jobs"]
    job = jobs["resend-evidence"]
    assert job["permissions"] == {"id-token": "write", "contents": "read"} and "name" not in job
    assert "!cancelled()" in job["if"] and "github.event_name == 'push'" in job["if"]
    [send_step] = [s for s in job["steps"] if s.get("uses") == "./action/resend"]
    assert (send_step["with"]["on-unreachable"], send_step["with"]["kept"]) == ("warn", "all")
    sending = [(name, s["with"]) for name, j in jobs.items() for s in j.get("steps", [])
               if s.get("uses") == "./action/ingest"]
    assert len(sending) == 3 and {name for name, _ in sending} == set(job["needs"])
    for _, given in [*sending, ("", send_step["with"])]:
        assert given["on-unreachable"] == "warn"
        assert given["server"] == "${{ secrets.BPC_SERVER || vars.BPC_SERVER }}"
        assert given["project"] == send_step["with"]["project"]


def test_no_push_run_cancels_another():
    """Running the resend job of an older commit again must not stop the run of a newer one."""
    wf = yaml.safe_load((ROOT / ".github/workflows/compliance.yml").read_text())
    assert wf["concurrency"]["group"].endswith("${{ github.event_name == 'pull_request' && github.ref || github.run_id }}")


def test_the_default_of_both_actions_is_to_fail():
    for name in ("ingest", "resend"):
        doc = yaml.safe_load((ROOT / "action" / name / "action.yml").read_text())
        assert doc["inputs"]["on-unreachable"]["default"] == "fail"
        for s in doc["runs"]["steps"]:
            assert "uses" not in s or re.search(r"@[0-9a-f]{40}$", s["uses"]), s
