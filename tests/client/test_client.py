"""bpc client against a real bpcd over HTTP: connect, spool, flush, receipts, gates, audit, TSA, witness."""

import json
import os
import stat
import uuid

import pytest

from bpc.cli import main
from bpc.client import spool
from bpc.client.config import Connection, resolve
from bpc.core.bundle import export_bundle
from bpc.server.app import checkpoint_job
from bpc.server.tsa import verify as verify_tsa

from .conftest import free_port


def connect(live, monkeypatch, capsys, project="api", token=None):
    monkeypatch.setenv("BPC_TEST_TOKEN", token or live.token)
    assert main(["connect", live.url, "--project", project, "--token-env", "BPC_TEST_TOKEN"]) == 0
    capsys.readouterr()
    return resolve()


def test_connect_pins_the_server_key_and_stores_the_token_privately(live, monkeypatch, capsys, tmp_path):
    conn = connect(live, monkeypatch, capsys)
    assert conn.project == "api" and conn.token == live.token
    assert conn.anchor_keys == [live.svc.ledger.meta()["anchor_public_key"]]
    cfg_file = tmp_path / "client-config" / "connections.json"
    assert stat.S_IMODE(os.stat(cfg_file).st_mode) == 0o600


def test_a_token_file_other_users_can_read_is_refused(live, monkeypatch, capsys, tmp_path):
    from bpc.client.config import ClientConfigError

    connect(live, monkeypatch, capsys)
    os.chmod(tmp_path / "client-config" / "connections.json", 0o644)
    with pytest.raises(ClientConfigError, match="chmod 600"):
        resolve()


def test_connect_refuses_bad_tokens_and_plain_http(live, monkeypatch, capsys):
    monkeypatch.setenv("BPC_TEST_TOKEN", "bpci_" + "x" * 43)
    assert main(["connect", live.url, "--project", "api", "--token-env", "BPC_TEST_TOKEN"]) == 1
    monkeypatch.setenv("BPC_TEST_TOKEN", live.other_token)  # token for a different project
    assert main(["connect", live.url, "--project", "api", "--token-env", "BPC_TEST_TOKEN"]) == 1
    assert main(["connect", "http://example.com", "--project", "api", "--token-env", "BPC_TEST_TOKEN"]) == 1
    assert "https" in capsys.readouterr().err


def test_log_flushes_and_keeps_a_verified_receipt(live, monkeypatch, capsys):
    conn = connect(live, monkeypatch, capsys)
    assert main(["log", "deployed v2 to staging", "--attr", "env=staging"]) == 0
    assert "sent 1, 0 waiting" in capsys.readouterr().out
    rec = live.svc.ledger.get("api", 1)
    assert rec["type"] == "log" and rec["assurance"] == "declared" and rec["attrs"]["env"] == "staging"
    held = [json.loads(line) for line in spool.receipts_path("api").read_text().splitlines()]
    assert held[0]["verified"] is True and held[0]["hash"] == rec["hash"]
    assert spool.pending(conn.project) == 0


def test_offline_spool_survives_an_outage_and_replays_idempotently(live, monkeypatch, capsys):
    conn = connect(live, monkeypatch, capsys)
    down = Connection(f"http://127.0.0.1:{free_port()}", "api", conn.token, conn.anchor_keys)
    spool.enqueue(down, {"type": "log", "attrs": {"message": "one"}})
    spool.enqueue(down, {"type": "log", "attrs": {"message": "two"}})
    rep = spool.flush(down)
    assert rep.unreachable and rep.pending == 2
    # The server comes back (same server, its real URL): lines replay in order.
    lines = spool.spool_path("api").read_text().replace(down.server, conn.server)
    spool.spool_path("api").write_text(lines)
    rep = spool.flush(conn)
    assert (rep.sent, rep.pending) == (2, 0)
    assert [r["attrs"]["message"] for r in live.svc.ledger.records("api")] == ["one", "two"]
    spool.spool_path("api").write_text(lines)  # a crash before the spool was rewritten
    rep = spool.flush(conn)
    assert (rep.sent, rep.replayed) == (0, 2) and live.svc.ledger.size("api") == 2


def test_records_the_server_refuses_are_set_aside_not_retried_forever(live, monkeypatch, capsys):
    conn = connect(live, monkeypatch, capsys)
    spool.enqueue(conn, {"type": "approval", "attrs": {}})  # ingest tokens may not write approvals
    spool.enqueue(conn, {"type": "log", "attrs": {"message": "after"}})
    rep = spool.flush(conn)
    assert rep.sent == 1 and len(rep.rejected) == 1 and "403" in rep.rejected[0] and rep.pending == 0
    assert "approval" in spool.rejected_path("api").read_text()


@pytest.mark.parametrize("status", [503, 429])
def test_server_overload_keeps_records_for_later(monkeypatch, status):
    import bpc.client.transport as transport

    conn = Connection("https://bpcd.test", "api", "bpci_x", [])
    spool.enqueue(conn, {"type": "log", "attrs": {"message": "one"}})
    monkeypatch.setattr(transport, "request", lambda *a, **k: (status, {"error": "busy"}))
    rep = spool.flush(conn)
    assert rep.pending == 1 and not rep.rejected and str(status) in rep.unreachable
    assert not spool.rejected_path("api").exists()


def test_flush_never_sends_another_servers_records(monkeypatch):
    import bpc.client.transport as transport

    a = Connection("https://a.test", "api", "bpci_a", [])
    b = Connection("https://b.test", "api", "bpci_b", [])
    spool.enqueue(a, {"type": "log", "attrs": {"message": "for a"}})
    sent = []
    monkeypatch.setattr(transport, "request", lambda *args, **kw: sent.append(args) or (500, {}))
    rep = spool.flush(b)
    assert sent == [] and rep.pending == 1  # a's record stays queued for a, b's token never sees it


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_redirect_never_carries_the_token_elsewhere(method):
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from bpc.client.transport import request

    seen = []

    class Elsewhere(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            seen.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()

        do_POST = do_GET

        def log_message(self, *_):
            pass

    elsewhere = HTTPServer(("127.0.0.1", 0), Elsewhere)

    class Redirector(Elsewhere):
        def do_GET(self):  # noqa: N802
            self.send_response(302)  # urllib would follow this (POST becomes GET) with the same headers
            self.send_header("Location", f"http://127.0.0.1:{elsewhere.server_port}/steal")
            self.end_headers()

        do_POST = do_GET

    redirector = HTTPServer(("127.0.0.1", 0), Redirector)
    for srv in (elsewhere, redirector):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, _ = request(method, f"http://127.0.0.1:{redirector.server_port}/v1/x", token="bpci_secret",
                            body={} if method == "POST" else None)
    finally:
        elsewhere.shutdown()
        redirector.shutdown()
    assert status == 302 and seen == []


def test_an_error_status_with_a_cut_off_body_is_still_an_answer():
    import socket
    import threading

    from bpc.client.transport import request

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{")
        conn.close()  # 99 promised bytes never arrive

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        status, body = request("GET", f"http://127.0.0.1:{srv.getsockname()[1]}/v1/x", timeout=5)
    finally:
        t.join(5)
        srv.close()
    assert status == 503 and isinstance(body, dict)  # unreadable JSON body -> {"error": ...}, not an exception


def test_receipts_signed_by_an_unpinned_key_are_flagged(live, monkeypatch, capsys):
    conn = connect(live, monkeypatch, capsys)
    wrong = Connection(conn.server, conn.project, conn.token, ["A" * 43])
    spool.enqueue(wrong, {"type": "log", "attrs": {"message": "x"}})
    rep = spool.flush(wrong)
    assert rep.unverified_receipts == 1


def test_a_genuine_receipt_only_vouches_for_its_own_record(live, monkeypatch, capsys):
    conn = connect(live, monkeypatch, capsys)
    _, one = spool.send_now(conn, {"type": "log", "attrs": {"message": "one"}})
    _, two = spool.send_now(conn, {"type": "log", "attrs": {"message": "two"}})
    assert spool.receipt_ok(one["receipt"], one["record"], conn.anchor_keys)
    assert not spool.receipt_ok(one["receipt"], two["record"], conn.anchor_keys)  # signed, but not for this record
    other_project = {**one["record"], "project": "web"}
    assert not spool.receipt_ok(one["receipt"], other_project, conn.anchor_keys)


def test_evidence_file_upload(live, monkeypatch, capsys, tmp_path):
    connect(live, monkeypatch, capsys)
    f = tmp_path / "sbom.json"
    f.write_text('{"bomFormat": "CycloneDX"}')
    assert main(["evidence", "add", str(f), "--name", "sbom"]) == 0
    rec = live.svc.ledger.get("api", 1)
    assert rec["type"] == "evidence" and rec["attrs"]["name"] == "sbom"
    assert live.svc.ledger.read_payload("api", 1) == f.read_bytes()
    assert "expires" not in rec["attrs"]
    assert main(["evidence", "add", str(f), "--name", "cert", "--expires", "2027-03-31"]) == 0
    assert live.svc.ledger.get("api", 2)["attrs"]["expires"] == "2027-03-31"
    for bad in ("2027-02-30", "20270331", "31/03/2027", "2027-3-31"):
        assert main(["evidence", "add", str(f), "--expires", bad]) == 1, bad
        assert "YYYY-MM-DD" in capsys.readouterr().err


def test_gate_request_and_status_from_the_cli(live, monkeypatch, capsys):
    connect(live, monkeypatch, capsys)
    assert main(["gate", "request", "Ship v2", "--pr", "7"]) == 0
    gid = capsys.readouterr().out.strip()
    assert len(gid) == 32
    assert main(["gate", "status", gid]) == 0
    assert capsys.readouterr().out.startswith("open: Ship v2")


def test_status_command(live, monkeypatch, capsys):
    connect(live, monkeypatch, capsys)
    main(["log", "x"])
    capsys.readouterr()
    assert main(["status"]) == 0
    out = capsys.readouterr().out
    assert "project api" in out and "1 records" in out


def test_audit_receipts_proves_a_dropped_record(live, monkeypatch, capsys, tmp_path):
    connect(live, monkeypatch, capsys)
    for i in range(3):
        main(["log", f"entry {i}"])
    good = export_bundle(live.svc.ledger, tmp_path / "good", projects=["api"])
    assert main(["audit-receipts", str(good)]) == 0
    # A server that silently dropped the last record it acknowledged:
    bad = export_bundle(live.svc.ledger, tmp_path / "bad", projects=["api"])
    records = bad / "records" / "api.jsonl"
    lines = records.read_text().splitlines()
    records.write_text("\n".join(lines[:-1]) + "\n")
    capsys.readouterr()
    assert main(["audit-receipts", str(bad)]) == 1
    assert "FAILED" in capsys.readouterr().out


def test_global_checkpoints_get_an_rfc3161_timestamp(live, tmp_path):
    live.svc.ledger.append("api", type="log", actor_kind="agent", assurance="declared",
                           idempotency_key=uuid.uuid4().hex)
    checkpoint_job(live.svc)
    import urllib.request

    latest = json.loads(urllib.request.urlopen(f"{live.url}/v1/checkpoints/latest").read())
    size = latest["global"]["size"]
    assert latest["global"]["timestamp"]["tsa"].endswith("Test TSA")
    token = urllib.request.urlopen(f"{live.url}/v1/checkpoints/global/{size}/timestamp").read()
    status = verify_tsa(token, latest["global"]["note"].encode(), trust_roots=[live.tsa.write_cert(tmp_path / "t.crt")])
    assert status.ok
    calls = live.tsa.calls
    checkpoint_job(live.svc)  # nothing new: no second request
    assert live.tsa.calls == calls


def test_tsa_outage_leaves_the_checkpoint_unstamped_and_retries(live):
    live.tsa.fail = True
    live.svc.ledger.append("api", type="log", actor_kind="agent", assurance="declared",
                           idempotency_key=uuid.uuid4().hex)
    checkpoint_job(live.svc)  # must not raise
    size = max(c["size"] for c in live.svc.ledger.checkpoints() if c["kind"] == "global")
    assert live.svc.store.timestamp_for(size) is None
    live.tsa.fail = False
    checkpoint_job(live.svc)
    assert live.svc.store.timestamp_for(size) is not None


def test_a_timestamp_only_covers_its_own_data_and_trust_needs_roots(live, tmp_path):
    from bpc.server.tsa import TsaError, timestamp

    token = timestamp(b"checkpoint A", stamper=live.tsa)
    with pytest.raises(TsaError, match="does not cover"):
        verify_tsa(token, b"checkpoint B")
    untrusted = verify_tsa(token, b"checkpoint A")
    assert untrusted.intact and untrusted.valid and not untrusted.trusted and not untrusted.ok
    assert verify_tsa(token, b"checkpoint A", trust_roots=[live.tsa.write_cert(tmp_path / "t.crt")]).ok


def test_the_tsa_must_be_https():
    from bpc.server.tsa import TsaError, http_stamper

    with pytest.raises(TsaError, match="https"):
        http_stamper("http://timestamp.example.com")
    assert http_stamper("https://timestamp.example.com") is not None


def test_the_default_tsa_url_is_one_the_server_accepts(tmp_path):
    from bpc.server.config import ServerConfig
    from bpc.server.tsa import http_stamper

    cfg = ServerConfig(data_dir=tmp_path, origin="o", org_name="Acme", public_url="https://x.test")
    assert http_stamper(cfg.tsa_url) is not None


def test_the_server_refuses_a_tsa_reply_that_does_not_verify(live):
    from asn1crypto import cms

    from bpc.server.app import stamp_latest
    from bpc.server.tsa import TsaError

    class TamperingTsa:
        async def async_timestamp(self, digest, md_algorithm):
            der = bytearray((await live.tsa.async_timestamp(digest, md_algorithm)).dump())
            der[-1] ^= 0x01  # last byte of the TSA's signature
            return cms.ContentInfo.load(bytes(der))

    live.svc.ledger.append("api", type="log", actor_kind="agent", assurance="declared",
                           idempotency_key=uuid.uuid4().hex)
    live.svc.ledger.checkpoint()
    live.svc.tsa_stamper = TamperingTsa()
    with pytest.raises(TsaError, match="does not verify"):
        stamp_latest(live.svc)
    size = max(c["size"] for c in live.svc.ledger.checkpoints() if c["kind"] == "global")
    assert live.svc.store.timestamp_for(size) is None


@pytest.mark.parametrize("path", ["/v1/projects/api/status", "/v1/projects/api/documents/x/markdown"])
def test_project_reads_need_that_projects_token(live, path):
    import urllib.error
    import urllib.request

    def get(token):
        req = urllib.request.Request(f"{live.url}{path}", headers={"Authorization": f"Bearer {token}"} if token else {})
        try:
            return urllib.request.urlopen(req).status
        except urllib.error.HTTPError as exc:
            return exc.code

    assert get(None) == 401
    assert get(live.other_token) == 403  # a valid token, for project "web"
    assert get(live.token) in (200, 404)  # the markdown path names no real document


def test_consistency_proof_bounds(live):
    import urllib.error
    import urllib.request

    live.svc.ledger.append("api", type="log", actor_kind="agent", assurance="declared",
                           idempotency_key=uuid.uuid4().hex)
    live.svc.ledger.checkpoint()
    size = max(c["size"] for c in live.svc.ledger.checkpoints() if c["kind"] == "global")
    for old in (0, size + 1):
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"{live.url}/v1/proofs/global/consistency?old={old}")
        assert exc.value.code == 400


def test_unknown_timestamp_is_404(live):
    import urllib.error
    import urllib.request

    with pytest.raises(urllib.error.HTTPError) as exc:
        urllib.request.urlopen(f"{live.url}/v1/checkpoints/global/999/timestamp")
    assert exc.value.code == 404
