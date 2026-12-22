"""The shipped deployment files and README examples agree with the code they front."""

import base64
import json
import os
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from bpc.client.commands import MAX_EVIDENCE_BYTES
from bpc.core.timefmt import is_ts
from bpc.server.config import ServerConfig

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"


def _healthcheck_argv() -> list[str]:
    text = (DEPLOY / "Dockerfile").read_text()
    m = re.search(r"^HEALTHCHECK[^\n]*\\\n\s*CMD (\[.*\])$", text, re.M)
    assert m, "Dockerfile has no exec-form HEALTHCHECK"
    return json.loads(m.group(1))


def _run_healthcheck(port: int) -> int:
    argv = _healthcheck_argv()
    assert argv[0] == "python"
    env = {"PATH": os.environ["PATH"], "BPCD_PORT": str(port)}
    return subprocess.run([sys.executable, *argv[1:]], env=env, capture_output=True, timeout=30).returncode


def test_the_image_healthcheck_follows_bpcd_port():
    class Healthz(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200 if self.path == "/healthz" else 404)
            self.end_headers()

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Healthz)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        assert _run_healthcheck(port) == 0
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert _run_healthcheck(port) != 0  # nothing listens there any more: unhealthy


def test_the_host_proxy_compose_file_gives_the_container_its_port():
    text = (DEPLOY / "compose.host-proxy.yaml").read_text()
    assert '"--port", "${BPCD_PORT:-8740}"' in text
    assert re.search(r"^\s+BPCD_PORT: \$\{BPCD_PORT:-8740\}$", text, re.M), "BPCD_PORT is not passed to the container"


def test_nginx_accepts_the_largest_evidence_upload_and_stays_under_the_server_cap():
    m = re.search(r"client_max_body_size (\d+)m;", (DEPLOY / "nginx-site.conf").read_text())
    assert m
    limit = int(m.group(1)) * 1024 * 1024
    body = {"type": "evidence", "idempotency_key": "x" * 200, "attrs": {"name": "n" * 120, "file": "f" * 255},
            "payload_b64": base64.b64encode(b"\0" * MAX_EVIDENCE_BYTES).decode("ascii")}
    assert len(json.dumps(body).encode()) + 64 * 1024 <= limit
    cfg = ServerConfig(data_dir=Path("/nonexistent"), origin="o", org_name="Acme", public_url="https://x.test")
    assert limit <= cfg.max_body_bytes


def test_the_readme_population_and_sample_examples_use_the_accepted_timestamp_form():
    lines = [ln for ln in (ROOT / "README.md").read_text().splitlines() if ln.startswith(("bpcd population", "bpcd sample"))]
    assert len(lines) == 2
    for ln in lines:
        stamps = re.findall(r"--(?:from|to) (\S+)", ln)
        assert len(stamps) == 2 and all(is_ts(s) for s in stamps), ln


def test_actions_and_install_lines_are_pinned_to_the_release_commit():
    """Nothing a team is told to run may name a branch or a tag (bpc.release holds the one pin)."""
    from bpc import release

    pinned = re.compile("@" + "[0-9a-f]" * 40 + r"(\s|$)")
    assert pinned.search("@" + release.RELEASE_COMMIT) and release.RELEASE_TAG.startswith("v")
    witness = (ROOT / "action" / "witness" / "witness-workflow.yml").read_text()
    assert f"uses: {release.action('witness')}" in witness and f"uses: {release.CHECKOUT}" in witness
    readme = (ROOT / "README.md").read_text()
    assert f"pip install '{release.package()}'" in readme
    assert f"uses: {release.action('ingest')}" in readme
    for path in [ROOT / "action" / "witness" / "witness-workflow.yml", *(ROOT / ".github" / "workflows").glob("*.yml")]:
        for line in path.read_text().splitlines():
            if "uses:" in line and "uses: ./" not in line:
                assert pinned.search(line), f"{path.name}: {line.strip()} is not pinned to a commit"


def test_this_repositorys_workflow_grants_the_oidc_token_per_job_and_sends_only_from_main():
    text = (ROOT / ".github" / "workflows" / "compliance.yml").read_text()
    top = text.split("\njobs:\n")[0]
    assert "id-token" not in top and "contents: read" in top
    sends = [ln for ln in text.splitlines() if ln.strip().startswith("if:") and "vars.BPC_SERVER" in ln]
    # Three steps that send (tests, SBOM, scan) and the job that sends kept records again. A new one belongs in
    # this count, so that nobody adds a sender without the push-only condition checked here.
    assert len(sends) == 4 and all("github.event_name == 'push'" in ln for ln in sends)
