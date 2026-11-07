"""Claude Code hooks, the MCP server, the witness and the CI Action against a real bpcd."""

import asyncio
import json
import os
import subprocess
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from bpc.cli import main
from bpc.client import hooks, spool
from bpc.client.config import resolve
from bpc.client.witness import WitnessError, witness
from bpc.core.bundle import export_bundle
from bpc.core.ledger import Ledger
from bpc.core.signing import generate_signer
from bpc.server.app import checkpoint_job

from .conftest import REPO, free_port

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def repo(tmp_path):
    """A checkout of acme/api on branch feat/rl, read from .git files by the hooks."""
    r = tmp_path / "work" / "api"
    (r / ".git" / "refs" / "heads" / "feat").mkdir(parents=True)
    (r / ".git" / "HEAD").write_text("ref: refs/heads/feat/rl\n")
    (r / ".git" / "refs" / "heads" / "feat" / "rl").write_text("c2" * 20 + "\n")
    (r / ".git" / "config").write_text('[remote "origin"]\n\turl = git@github.com:acme/api.git\n')
    (r / "src").mkdir()
    return r


@pytest.fixture
def connected(live, monkeypatch, capsys, repo):
    monkeypatch.setenv("BPC_TEST_TOKEN", live.token)
    assert main(["connect", live.url, "--project", "api", "--token-env", "BPC_TEST_TOKEN", "--repo", str(repo)]) == 0
    capsys.readouterr()
    return resolve(repo)


def spooled(project="api"):
    path = spool.spool_path(project)
    return [json.loads(line)["body"] for line in path.read_text().splitlines()] if path.exists() else []


# ── hooks ────────────────────────────────────────────────────────────────────


def test_hooks_record_sessions_and_tools_without_content(connected, repo):
    sid = "s-" + uuid.uuid4().hex
    hooks.run("session-start", json.dumps({"session_id": sid, "cwd": str(repo), "source": "startup",
                                           "model": "claude-opus-5-5"}), flush=False)
    secret_cmd = "curl -H 'Authorization: Bearer sk-live-123' https://api.example.com"  # gitleaks:allow (fake)
    hooks.run("post-tool-use", json.dumps({"session_id": sid, "cwd": str(repo), "tool_name": "Bash",
                                           "tool_use_id": "t1", "tool_input": {"command": secret_cmd}}), flush=False)
    hooks.run("post-tool-use", json.dumps({"session_id": sid, "cwd": str(repo), "tool_name": "Edit", "tool_use_id": "t2",
                                           "tool_input": {"file_path": str(repo / "src" / "app.py"),
                                                          "old_string": "password = 'hunter2'", "new_string": "x"}}),
              flush=False)
    hooks.run("post-tool-use", json.dumps({"session_id": sid, "cwd": str(repo), "tool_name": "Read", "tool_use_id": "t3",
                                           "tool_input": {"file_path": "/Users/someone/.ssh/config"}}), flush=False)
    hooks.run("stop", json.dumps({"session_id": sid, "cwd": str(repo)}), flush=False)
    bodies = spooled()
    raw = spool.spool_path("api").read_text()
    assert "sk-live-123" not in raw and "hunter2" not in raw and "/Users/someone" not in raw
    start, bash, edit, read, stop = bodies
    assert start["type"] == "agent_session" and start["attrs"]["model"] == "claude-opus-5-5"
    assert start["attrs"]["repo"] == REPO and start["attrs"]["branch"] == "feat/rl" and start["attrs"]["commit"] == "c2" * 20
    assert bash["attrs"]["tool"] == "Bash" and len(bash["attrs"]["command_sha256"]) == 64
    assert edit["attrs"]["paths"] == ["src/app.py"] and read["attrs"]["paths"] == ["config"]
    assert stop["attrs"]["event"] == "stop"
    rep = spool.flush(connected)
    assert rep.sent == 5 and not rep.rejected


def test_hook_records_reach_the_ledger_as_declared(connected, repo, live):
    hooks.run("session-start", json.dumps({"session_id": "s1", "cwd": str(repo)}), flush=False)
    spool.flush(connected)
    rec = live.svc.ledger.get("api", 1)
    assert (rec["type"], rec["assurance"], rec["actor_kind"]) == ("agent_session", "declared", "agent")


def test_same_command_hashes_the_same_but_never_appears(connected, repo):
    a, b = hooks.command_hash("make deploy"), hooks.command_hash("make deploy")
    assert a == b and a != hooks.command_hash("make test") and "make" not in a


def test_command_hashes_are_salted_per_machine(tmp_path, monkeypatch):
    import hashlib

    monkeypatch.setenv("BPC_STATE_DIR", str(tmp_path / "m1"))
    here = hooks.command_hash("rm -rf build")
    monkeypatch.setenv("BPC_STATE_DIR", str(tmp_path / "m2"))
    elsewhere = hooks.command_hash("rm -rf build")
    unsalted = hashlib.sha256(b"bpc.command.v1\x00rm -rf build").hexdigest()
    assert here != elsewhere and unsalted not in (here, elsewhere)  # no dictionary across machines


def test_hooks_do_nothing_outside_connected_directories(live, tmp_path, monkeypatch):
    assert hooks.run("post-tool-use", json.dumps({"cwd": str(tmp_path), "tool_name": "Bash",
                                                  "tool_input": {"command": "ls"}})) == 0
    assert spooled() == []


def test_hooks_never_fail_the_agent(connected, repo, tmp_path):
    assert hooks.run("post-tool-use", "{not json") == 0
    assert hooks.run("bogus-event", "{}") == 0
    log = Path(os.environ["BPC_STATE_DIR"]) / "hooks.log"
    assert "JSONDecodeError" in log.read_text() and "unknown hook event" in log.read_text()


def test_hook_command_line_entry_point(connected, repo):
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
    payload = json.dumps({"session_id": "cli", "cwd": str(repo), "tool_name": "Write", "tool_use_id": "w1",
                          "tool_input": {"file_path": str(repo / "README.md")}})
    out = subprocess.run([sys.executable, "-m", "bpc.cli", "hook", "post-tool-use"], input=payload, text=True,
                         env=env, capture_output=True, timeout=30)
    assert out.returncode == 0 and out.stdout == ""
    assert spooled()[-1]["attrs"]["paths"] == ["README.md"]


def test_fast_hook_entry_point_keeps_slow_imports_off_the_hot_path(connected, repo):
    # As Claude Code runs it: without pytest-cov's subprocess tracing, which imports these modules itself.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COV_CORE_", "COVERAGE_"))}
    env["PYTHONPATH"] = str(ROOT / "src")
    payload = json.dumps({"session_id": "fast", "cwd": str(repo), "tool_name": "Bash", "tool_use_id": "b1",
                          "tool_input": {"command": "make test"}})
    probe = ("import sys, runpy; sys.argv = ['bpc-hook', 'post-tool-use']\n"
             "try:\n    runpy.run_module('bpc.client.hookmain', run_name='__main__')\n"
             "except SystemExit:\n    pass\n"
             "slow = ('dataclasses', 'typing', 'subprocess', 'configparser', 'secrets', 'uuid', 'cryptography')\n"
             "print(','.join(m for m in slow if m in sys.modules))")
    out = subprocess.run([sys.executable, "-c", probe], input=payload, text=True, env=env, capture_output=True,
                         timeout=30)
    assert out.returncode == 0 and out.stdout.strip() == "", out.stdout + out.stderr
    assert spooled()[-1]["attrs"]["tool"] == "Bash" and spooled()[-1]["attrs"]["repo"] == REPO


@pytest.mark.parametrize("config, expected", [
    ('[remote "origin"]\n\turl = git@github.com:acme/api.git\n', "acme/api"),
    ('[core]\n\tbare = false\n[remote "upstream"]\n\turl = https://github.com/other/fork.git\n'
     '[Remote "origin"]\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n\tURL = "https://github.com/acme/api"\n',
     "acme/api"),
    ('# [remote "origin"]\n; url = https://github.com/no/no\n[remote "upstream"]\n\turl = https://github.com/x/y\n',
     None),
    ('[remote "origin"]\n\turl = https://gitlab.com/acme/api.git\n', None),
])
def test_repo_is_read_from_the_origin_remote_only(tmp_path, config, expected):
    from bpc.client.gitinfo import repo_info

    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (tmp_path / ".git" / "config").write_text(config)
    assert repo_info(tmp_path).get("repo") == expected


def test_connection_repr_never_shows_the_token():
    from bpc.client.config import Connection

    conn = Connection("https://bpc.example", "api", "bpci_" + "s" * 43, [])
    assert "bpci_" not in repr(conn) and "api" in repr(conn)
    assert conn == Connection("https://bpc.example", "api", "bpci_" + "s" * 43, [])
    assert conn != Connection("https://bpc.example", "api", "bpci_" + "t" * 43, [])


def test_plugin_files_are_wired_to_the_hook_entry_point():
    manifest = json.loads((ROOT / "plugin" / ".claude-plugin" / "plugin.json").read_text())
    assert manifest["mcpServers"]["bulletproof-compliance"]["args"] == ["mcp"]
    cfg = json.loads((ROOT / "plugin" / "hooks" / "hooks.json").read_text())["hooks"]
    events = {ev: cfg[ev][0]["hooks"][0]["command"].split()[-1] for ev in cfg}
    assert events == {"SessionStart": "session-start", "PostToolUse": "post-tool-use", "Stop": "stop"}
    script = ROOT / "plugin" / "hooks" / "bpc-hook.sh"
    assert os.access(script, os.X_OK)
    out = subprocess.run([str(script), "stop"], input="{}", text=True, capture_output=True,
                         env={"PATH": "/usr/bin:/bin"}, timeout=10)  # bpc not on PATH: still exit 0
    assert out.returncode == 0


def test_plugin_version_matches_the_package_version():
    """pyproject.toml is the version source; plugin.json carries the same version in semver form."""
    import re
    import tomllib

    pep440 = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    m = re.fullmatch(r"(\d+\.\d+\.\d+)(?:\.dev(\d+))?", pep440)
    assert m, pep440
    semver = m.group(1) + (f"-dev.{m.group(2)}" if m.group(2) is not None else "")
    manifest = json.loads((ROOT / "plugin" / ".claude-plugin" / "plugin.json").read_text())
    assert manifest["version"] == semver


def test_hook_commands_survive_a_plugin_root_with_spaces(tmp_path):
    """Claude Code runs each hook command through a shell; an install path with a space must not split it."""
    import shutil

    root = tmp_path / "Application Support" / "plugin"
    shutil.copytree(ROOT / "plugin", root)
    cfg = json.loads((root / "hooks" / "hooks.json").read_text())["hooks"]
    for ev in cfg:
        cmd = cfg[ev][0]["hooks"][0]["command"]
        out = subprocess.run(["/bin/sh", "-c", cmd], input="{}", text=True, capture_output=True, timeout=10,
                             env={"PATH": "/usr/bin:/bin", "CLAUDE_PLUGIN_ROOT": str(root)})
        assert out.returncode == 0, (ev, out.stderr)


# ── MCP server ───────────────────────────────────────────────────────────────


def call(server, _tool, **args):
    from mcp.server.mcpserver.exceptions import ToolError

    try:
        res = asyncio.run(server.call_tool(_tool, args))
    except ToolError as exc:
        return {"error": str(exc)}
    content = res.structured_content if getattr(res, "structured_content", None) is not None else None
    if content is None:
        text = res.content[0].text if res.content else ""
        try:
            return json.loads(text)
        except ValueError:
            return text
    return content.get("result", content) if isinstance(content, dict) and set(content) == {"result"} else content


def test_mcp_tools_record_evidence_and_open_gates(connected, repo, live):
    from bpc.mcp_server import build_server

    srv = build_server(repo)
    names = {t.name for t in asyncio.run(srv.list_tools())}
    assert "gate_decide" not in names and not any("decide" in n or "approve" in n for n in names)
    assert call(srv, "audit_log", message="refactored the limiter")["sent"] == 1
    (repo / "src" / "report.txt").write_text("scan clean")
    assert call(srv, "evidence_add", name="scan", path="src/report.txt")["sent"] == 1
    assert live.svc.ledger.read_payload("api", 2) == b"scan clean"
    assert call(srv, "evidence_add", name="cert", text="pem", expires="2027-01-31")["sent"] == 1
    assert live.svc.ledger.get("api", 3)["attrs"]["expires"] == "2027-01-31"
    gate = call(srv, "gate_request", title="Run the migration", pr=7)
    assert call(srv, "gate_status", gate_id=gate["gate_id"])["status"] == "open"
    assert call(srv, "incident_report", summary="flaky auth test", severity="low")["sent"] == 1
    status = call(srv, "compliance_status")
    assert status["records"] == 5 and len(status["open_gates"]) == 1


def test_mcp_evidence_cannot_leave_the_project(connected, repo, tmp_path):
    from bpc.mcp_server import build_server

    srv = build_server(repo)
    secret = tmp_path / "secret.txt"
    secret.write_text("private")
    for path in ("../../secret.txt", str(secret), "/etc/hosts", "src"):
        assert "inside the project" in call(srv, "evidence_add", name="x", path=path)["error"]
    assert "exactly one" in call(srv, "evidence_add", name="x")["error"]
    assert "YYYY-MM-DD" in call(srv, "evidence_add", name="x", text="y", expires="next year")["error"]
    assert "severity" in call(srv, "incident_report", summary="x", severity="apocalyptic")["error"]


def test_mcp_explains_when_not_connected(live, tmp_path):
    from bpc.mcp_server import build_server

    assert "bpc connect" in call(build_server(tmp_path), "audit_log", message="x")["error"]


# ── witness ──────────────────────────────────────────────────────────────────


def test_witness_initialises_advances_and_saves_timestamps(connected, live, tmp_path, capsys):
    anchor = live.svc.ledger.meta()["anchor_public_key"]
    state = tmp_path / "witness"
    main(["log", "one"])
    checkpoint_job(live.svc)
    args = ["witness", live.url, "--origin", live.cfg.origin, "--anchor", anchor, "--state", str(state)]
    assert main(args) == 0 and "initialised" in capsys.readouterr().out
    assert main(args) == 0 and "unchanged" in capsys.readouterr().out
    main(["log", "two"])
    checkpoint_job(live.svc)
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "advanced" in out and "timestamp saved" in out
    assert len(list((state / "history").glob("*.note"))) == 2 and list((state / "history").glob("*.tsr"))
    # The witnessed note is what auditors pin: verify passes with it.
    bundle = export_bundle(live.svc.ledger, tmp_path / "b", checkpoint_first=False)
    assert main(["verify", str(bundle), "--anchor", anchor, "--witness", str(state / "latest.note")]) == 0


def test_witness_rejects_a_wrong_key(connected, live, tmp_path, capsys):
    main(["log", "one"])
    checkpoint_job(live.svc)
    other = generate_signer()
    from bpc.core.signing import b64url

    assert main(["witness", live.url, "--origin", live.cfg.origin, "--anchor", b64url(other.public_key),
                 "--state", str(tmp_path / "w")]) == 1
    assert "signature" in capsys.readouterr().err


def test_witness_takes_a_key_that_starts_with_a_dash(connected, live, tmp_path, capsys):
    """1 server key in 64 starts with '-' in base64url; `--anchor KEY` must still read it as the key."""
    from bpc.core.signing import b64url

    main(["log", "one"])
    checkpoint_job(live.svc)
    while not b64url((other := generate_signer()).public_key).startswith("-"):
        pass
    # Reaches the witness (which rejects the wrong key) instead of failing in argument parsing.
    assert main(["witness", live.url, "--origin", live.cfg.origin, "--anchor", b64url(other.public_key),
                 "--state", str(tmp_path / "w")]) == 1
    assert "signature" in capsys.readouterr().err


def _fake_server(ledger):
    """Serve a ledger's global checkpoint and proofs the way bpcd does, for rollback/fork scenarios."""
    from bpc.core.merkle import consistency_proof

    def request(method, url, **_):
        cps = [c for c in ledger.checkpoints() if c["kind"] == "global"]
        cp = max(cps, key=lambda c: c["size"])
        if url.endswith("/v1/checkpoints/latest"):
            return 200, {"global": {"note": cp["note"], "size": cp["size"]}}
        if "/consistency?old=" in url:
            old = int(url.rsplit("=", 1)[1])
            leaves = ledger.global_leaves()[: cp["size"]]
            return 200, {"new_size": cp["size"], "proof": [p.hex() for p in consistency_proof(leaves, old)]}
        return 404, {}
    return request


def _ledgers(tmp_path, n_a, n_b):
    signer = generate_signer()
    out = []
    for name, n in (("a", n_a), ("b", n_b)):
        led = Ledger(tmp_path / f"{name}.sqlite", tmp_path / f"blobs-{name}", signer=signer, origin="bpcd.test/acme")
        for i in range(n):
            led.append("api", type="log", actor_kind="agent", assurance="declared", idempotency_key=f"{name}{i}")
            led.checkpoint()
        out.append(led)
    from bpc.core.signing import b64url

    return out, b64url(signer.public_key)


@pytest.mark.parametrize("n_a,n_b,msg", [(3, 1, "rollback"), (2, 2, "fork"), (2, 3, "inconsistent")])
def test_witness_detects_rollback_fork_and_rewritten_history(tmp_path, monkeypatch, n_a, n_b, msg):
    import bpc.client.witness as w

    (a, b), anchor = _ledgers(tmp_path, n_a, n_b)
    state = tmp_path / "state"
    monkeypatch.setattr(w, "request", _fake_server(a))
    witness("https://bpcd.test", origin="bpcd.test/acme", anchor_keys=[anchor], state=state)
    before = (state / "latest.note").read_text()
    monkeypatch.setattr(w, "request", _fake_server(b))  # same key, different history
    with pytest.raises(WitnessError, match=msg):
        witness("https://bpcd.test", origin="bpcd.test/acme", anchor_keys=[anchor], state=state)
    assert (state / "latest.note").read_text() == before  # nothing accepted


def test_witness_refuses_a_project_checkpoint_passed_off_as_global(tmp_path, monkeypatch):
    import bpc.client.witness as w

    (a, _), anchor = _ledgers(tmp_path, 2, 0)
    project_cp = max((c for c in a.checkpoints() if c["kind"] == "project"), key=lambda c: c["size"])
    monkeypatch.setattr(w, "request", lambda *_a, **_k: (200, {"global": {"note": project_cp["note"],
                                                                          "size": project_cp["size"]}}))
    with pytest.raises(WitnessError, match="origin"):  # same key, valid signature, wrong log
        witness("https://bpcd.test", origin="bpcd.test/acme", anchor_keys=[anchor], state=tmp_path / "s")
    assert not (tmp_path / "s" / "latest.note").exists()


# ── GitHub Action (ingest) ───────────────────────────────────────────────────


def test_action_sends_ci_evidence_with_the_oidc_token(live, tmp_path):
    token = live.issuer.token(aud=live.url, repository=REPO, sha="c2" * 20)
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 - http.server API
            seen["auth"] = self.headers.get("Authorization")
            seen["path"] = self.path
            body = json.dumps({"value": token}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    port = free_port()
    httpd = HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=httpd.handle_request, daemon=True).start()
    junit = tmp_path / "junit.xml"
    junit.write_text("<testsuite tests='3' failures='0'/>")
    env = {"PATH": os.environ["PATH"], "BPC_SERVER": live.url, "BPC_PROJECT": "api", "BPC_TYPE": "test_run",
           "BPC_NAME": "pytest", "BPC_STATUS": "passed", "BPC_FILE": str(junit), "RUNNER_TEMP": str(tmp_path),
           "ACTIONS_ID_TOKEN_REQUEST_URL": f"http://127.0.0.1:{port}/token?api-version=2.0",
           "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-secret", "GITHUB_RUN_ID": "42", "GITHUB_RUN_ATTEMPT": "1",
           "GITHUB_JOB": "test"}
    out = subprocess.run([sys.executable, str(ROOT / "action" / "ingest" / "send.py")], env=env, text=True,
                         capture_output=True, timeout=60)
    httpd.server_close()
    assert out.returncode == 0, out.stdout + out.stderr
    assert seen["auth"] == "Bearer runner-secret" and "audience=http" in seen["path"]
    assert f"::add-mask::{token}" in out.stdout and "(ci_verified)" in out.stdout
    rec = live.svc.ledger.get("api", 1)
    assert rec["assurance"] == "ci_verified" and rec["attrs"]["ci"]["sha"] == "c2" * 20
    assert live.svc.ledger.read_payload("api", 1) == junit.read_bytes()
    assert (tmp_path / "bpc-receipt.json").exists()


def test_action_fails_clearly_without_id_token_permission(live, tmp_path):
    env = {"PATH": os.environ["PATH"], "BPC_SERVER": live.url, "BPC_PROJECT": "api", "BPC_TYPE": "test_run",
           "BPC_NAME": "pytest"}
    out = subprocess.run([sys.executable, str(ROOT / "action" / "ingest" / "send.py")], env=env, text=True,
                         capture_output=True, timeout=30)
    assert out.returncode == 1 and "id-token: write" in out.stdout
