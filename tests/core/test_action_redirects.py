"""The GitHub Action's send step never follows a redirect while it holds a bearer token.

action/ingest/send.py used a plain `urllib.request.urlopen`, whose default redirect handler copies the
Authorization header to the new request. A bpcd (or a proxy in front of it) answering the evidence
POST with 301/302/303 sent the run's OIDC token to whatever host the Location named, https to http
included, and the step then printed "recorded" from that host's answer and exited 0. The client
already refuses redirects (src/bpc/client/transport.py); the Action now does the same: a redirect is
a failure with a non-zero exit, and the token is never sent again.

Every server here is a real socket on 127.0.0.1 (ephemeral port), stopped at the end of the test.
"""

from __future__ import annotations

import datetime
import ipaddress
import json
import os
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
SEND = ROOT / "action" / "ingest" / "send.py"

# Markers, not credentials: the test only looks for them in what the catcher receives.
JWT_MARK = "example-oidc-jwt-marker-7c1"
REQUEST_MARK = "example-oidc-request-marker-7c1"

# What a real bpcd answers to an accepted record. The catcher answers with it too, so a followed
# redirect would look like success to the step (the bug reported "recorded" with exit 0).
ACCEPTED = {
    "record": {"type": "test_run", "project": "p", "seq": 1, "assurance": "ci_verified", "hash": "0" * 64},
    "receipt": {"payloadType": "application/vnd.bpc.receipt+json"},
    "value": "a-token-from-the-wrong-host",
}


class Server:
    """A recording HTTP(S) server on 127.0.0.1. `respond(method, path)` returns (status, headers, body)."""

    def __init__(self, respond, tls: ssl.SSLContext | None = None):
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                outer.requests.append({"method": self.command, "path": self.path,
                                       "headers": {k.lower(): v for k, v in self.headers.items()}})
                status, headers, body = respond(self.command, self.path)
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = _handle

            def log_message(self, *_args) -> None:
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.scheme = "http"
        if tls is not None:
            self.httpd.socket = tls.wrap_socket(self.httpd.socket, server_side=True)
            self.scheme = "https"
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"{self.scheme}://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def servers():
    started: list[Server] = []

    def start(respond, tls=None) -> Server:
        server = Server(respond, tls)
        started.append(server)
        return server

    yield start
    for server in started:
        server.close()


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    """A self-signed certificate for 127.0.0.1, trusted by the step through SSL_CERT_FILE."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("tls")
    cert_file, key_file = folder / "cert.pem", folder / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)
    return ctx, cert_file


def oidc_ok(method, path):
    return 200, {}, {"value": JWT_MARK}


def run_send(server_url: str, oidc_url: str, tmp_path: Path, cert_file: Path | None = None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("BPC_", "ACTIONS_", "GITHUB_"))}
    env.update(BPC_SERVER=server_url, BPC_PROJECT="p", BPC_TYPE="test_run", BPC_NAME="pytest", BPC_STATUS="passed",
               BPC_FILE="", ACTIONS_ID_TOKEN_REQUEST_URL=f"{oidc_url}/token",
               ACTIONS_ID_TOKEN_REQUEST_TOKEN=REQUEST_MARK, GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1",
               GITHUB_JOB="test", RUNNER_TEMP=str(tmp_path))
    if cert_file is not None:
        env["SSL_CERT_FILE"] = str(cert_file)
    return subprocess.run([sys.executable, str(SEND)], env=env, cwd=tmp_path, capture_output=True, text=True,
                          timeout=60)


def assert_refused(result, catcher: Server) -> None:
    out = result.stdout + result.stderr
    assert result.returncode != 0, out
    assert "recorded" not in result.stdout, out
    errors = [line for line in result.stdout.splitlines() if line.startswith("::error::")]
    assert len(errors) == 1 and "redirect" in errors[0], out
    for request in catcher.requests:
        assert "authorization" not in request["headers"], request
    assert catcher.requests == [], catcher.requests


REDIRECTS = [301, 302, 303, 307, 308]


@pytest.mark.parametrize("code", REDIRECTS)
def test_a_redirect_to_another_host_is_a_failure_and_the_token_stays(code, servers, tmp_path):
    catcher = servers(lambda m, p: (200, {}, ACCEPTED))
    # Another host name than the one the step was given (localhost, not 127.0.0.1), and another port.
    bpcd = servers(lambda m, p: (code, {"Location": f"http://localhost:{catcher.port}/stolen"}, None))
    oidc = servers(oidc_ok)
    result = run_send(bpcd.url, oidc.url, tmp_path)
    assert_refused(result, catcher)
    assert [r["method"] for r in bpcd.requests] == ["POST"]
    assert bpcd.requests[0]["headers"]["authorization"] == f"Bearer {JWT_MARK}"
    assert f"HTTP {code}" in result.stdout, result.stdout
    assert not (tmp_path / "bpc-receipt.json").exists()


@pytest.mark.parametrize("code", REDIRECTS)
def test_a_redirect_from_https_to_http_is_a_failure_and_the_token_stays(code, servers, tls, tmp_path):
    ctx, cert_file = tls
    catcher = servers(lambda m, p: (200, {}, ACCEPTED))
    bpcd = servers(lambda m, p: (code, {"Location": f"http://127.0.0.1:{catcher.port}/v1/projects/p/records"}, None),
                   tls=ctx)
    oidc = servers(oidc_ok)
    result = run_send(bpcd.url, oidc.url, tmp_path, cert_file)
    assert_refused(result, catcher)
    assert [r["method"] for r in bpcd.requests] == ["POST"]


@pytest.mark.parametrize("code", REDIRECTS)
def test_a_redirect_from_the_oidc_endpoint_is_not_followed(code, servers, tmp_path):
    """The OIDC token request carries the runner's request bearer value; the same rule applies."""
    catcher = servers(lambda m, p: (200, {}, ACCEPTED))
    oidc = servers(lambda m, p: (code, {"Location": f"http://localhost:{catcher.port}/token"}, None))
    bpcd = servers(lambda m, p: (200, {}, ACCEPTED))
    result = run_send(bpcd.url, oidc.url, tmp_path)
    assert_refused(result, catcher)
    assert bpcd.requests == [], "the step went on to bpcd without its own OIDC token"


def test_control_a_direct_answer_is_still_recorded(servers, tmp_path):
    """Non-vacuity: with no redirect the same harness records, so the refusals above are the redirect's."""
    bpcd = servers(lambda m, p: (200, {}, ACCEPTED))
    oidc = servers(oidc_ok)
    result = run_send(bpcd.url, oidc.url, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "recorded test_run as p#1" in result.stdout
    assert bpcd.requests[0]["headers"]["authorization"] == f"Bearer {JWT_MARK}"
    assert (tmp_path / "bpc-receipt.json").exists()


def test_control_https_harness_records(servers, tls, tmp_path):
    ctx, cert_file = tls
    bpcd = servers(lambda m, p: (200, {}, ACCEPTED), tls=ctx)
    oidc = servers(oidc_ok)
    result = run_send(bpcd.url, oidc.url, tmp_path, cert_file)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "recorded test_run as p#1" in result.stdout
