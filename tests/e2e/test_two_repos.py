"""Design doc, Verification item 7: end to end with two scratch git repos and a local bpcd.

One scenario, in order:
 1. two git repos with real commits, connected to two projects with `bpc connect --repo`
 2. an MCP client drives `bpc mcp` over stdio
 3. recorded Claude Code hook JSON is replayed through `bpc-hook` (and the plugin's wrapper), with p95 latency
    measured cold (fresh PYTHONPYCACHEPREFIX per run) and warm
 4. the server is stopped mid-run, records spool, it restarts, `bpc flush` delivers each exactly once,
    and `bpc audit-receipts` proves the server kept everything it signed a receipt for
 5. the GitHub Action's send step (action/ingest/send.py) runs by hand with a fake GitHub OIDC token
 6. the witness runs twice against state committed to a local bare git repo
 7. a CISA draft is prepared by a compliance officer and signed by an authorised official with TOTP, over HTTP
 8. `bpcd export --with-documents`, then `bpc verify` offline with the pinned anchor and the witnessed checkpoint

The server is real (uvicorn on 127.0.0.1, built exactly as tests/client/conftest.py's `live` fixture builds it).
That fixture has no way to stop the server mid-test, so `Bpcd` below wraps the same construction with
stop()/start(); a restart is a new app over the same data directory, like a process restart.
Every client step runs the installed console scripts as subprocesses, the way a developer or CI runs them.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
import uvicorn

from bpc.client import spool
from bpc.core.bundle import export_bundle
from bpc.server.app import checkpoint_job, create_app
from bpc.server.auth import hash_password, new_totp_secret, totp_at
from bpc.server.cli import init_server
from bpc.server.config import ServerConfig
from bpc.server.oidc import GitHubOidc
from bpc.server.store import Store

from ..client.conftest import free_port
from ..fake_github import FakeOidcIssuer
from ..fake_tsa import FakeTsa

pytestmark = pytest.mark.e2e

ROOT = Path(__file__).resolve().parents[2]
BIN = Path(sys.executable).parent
ORIGIN = "bpcd.test/acme"
PASSWORD = "correct horse battery"
REPOS = {"api": "acme/api", "web": "acme/web"}
WARM_RUNS = 40
COLD_RUNS = 8
# The README's target is under 50 ms warm on an idle machine. The suite also runs on loaded machines and CI, so
# by default this only catches pathologies; BPC_HOOK_P95_MS sets a real budget (e.g. 150) when measuring.
WARM_P95_LIMIT_MS = float(os.environ.get("BPC_HOOK_P95_MS", "1000"))


# ── harness ──────────────────────────────────────────────────────────────────


class Clock:
    """Stands in for `time` inside bpc.server.auth so each TOTP code is used in its own 30 s step."""

    def __init__(self) -> None:
        self.t = time.time()

    def time(self) -> float:
        return self.t

    def next_step(self) -> None:
        self.t += 30


class Bpcd:
    """A real bpcd on 127.0.0.1 that can be stopped and started again over the same data directory."""

    def __init__(self, tmp_path: Path) -> None:
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.cfg = ServerConfig(data_dir=tmp_path / "bpcd", origin=ORIGIN, org_name="Acme Ltd", public_url=self.url,
                                cookie_secure=False, checkpoint_interval_s=0, sync_interval_s=0, tsa_url="")
        init_server(self.cfg, admin_email="admin@acme.test", password=PASSWORD, totp_secret=new_totp_secret())
        store = Store(self.cfg.store_db)
        for pid, repo in REPOS.items():
            store.add_project(pid, pid.upper(), [repo])
        self.tokens = {pid: store.mint_ingest_token(pid, "e2e laptop") for pid in REPOS}
        self.issuer, self.tsa = FakeOidcIssuer(), FakeTsa()
        self.app = self._server = self._thread = None

    @property
    def svc(self):  # type: ignore[no-untyped-def]
        return self.app.state.svc

    def start(self) -> None:
        self.app = create_app(self.cfg, oidc=GitHubOidc(self.url, fetch_jwks=self.issuer.fetch),
                              tsa_stamper=self.tsa, run_jobs=False)
        self._server = uvicorn.Server(uvicorn.Config(self.app, host="127.0.0.1", port=self.port,
                                                     log_level="warning", lifespan="on"))
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + 15
        while not self._server.started:
            if time.monotonic() > deadline or not self._thread.is_alive():
                raise RuntimeError("bpcd did not start")
            time.sleep(0.02)

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.should_exit = True
        self._thread.join(15)
        assert not self._thread.is_alive(), "bpcd did not stop"
        self._server = None


@pytest.fixture
def bpcd(tmp_path, monkeypatch):
    for var in ("BPC_SERVER", "BPC_PROJECT", "BPC_TOKEN", "WEB_CONCURRENCY"):
        monkeypatch.delenv(var, raising=False)
    srv = Bpcd(tmp_path)
    srv.start()
    yield srv
    srv.stop()


def client_env(**extra: str) -> dict[str, str]:
    """The environment a developer's shell gives the client: no coverage tracing, BPC dirs from the test."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("COV_CORE_", "COVERAGE_"))}
    env.update(extra)
    return env


def git_env() -> dict[str, str]:
    """Git isolated from the user's global/system config (hooks, signing, templates)."""
    return client_env(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Dev",
                      GIT_AUTHOR_EMAIL="dev@acme.test", GIT_COMMITTER_NAME="Dev",
                      GIT_COMMITTER_EMAIL="dev@acme.test")


def git(*args: str, cwd: Path) -> str:
    out = subprocess.run(["git", "-c", "init.defaultBranch=main", *args], cwd=cwd, env=git_env(),
                         capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, f"git {' '.join(args)}: {out.stderr}"
    return out.stdout.strip()


def run(cmd: list[str], *, cwd: Path, env: dict[str, str] | None = None, input: str | None = None,
        ok: bool = True) -> subprocess.CompletedProcess:
    out = subprocess.run(cmd, cwd=cwd, env=env or client_env(), input=input, capture_output=True, text=True,
                         timeout=120)
    if ok:
        assert out.returncode == 0, f"{' '.join(cmd)} exited {out.returncode}\n{out.stdout}\n{out.stderr}"
    return out


def bpc(*args: str, cwd: Path, ok: bool = True, **env: str) -> subprocess.CompletedProcess:
    return run([str(BIN / "bpc"), *args], cwd=cwd, env=client_env(**env), ok=ok)


def p95(samples_ms: list[float]) -> float:
    return statistics.quantiles(samples_ms, n=20, method="inclusive")[18] if len(samples_ms) > 1 else samples_ms[0]


def ledger_keys(svc, project: str) -> dict[str, int]:  # type: ignore[no-untyped-def]
    counts: dict[str, int] = {}
    for r in svc.ledger.records(project):
        counts[r["idempotency_key"]] = counts.get(r["idempotency_key"], 0) + 1
    return counts


def spooled_keys(project: str) -> list[str]:
    path = spool.spool_path(project)
    if not path.exists():
        return []
    return [json.loads(line)["body"]["idempotency_key"] for line in path.read_text().splitlines() if line.strip()]


def wait_for_background_flushes(project: str) -> None:
    """The hooks start a detached `bpc flush`; it holds the spool lock while it runs."""
    with spool._locked(spool.spool_path(project)):
        pass


def make_repo(root: Path, project: str) -> Path:
    repo = root / project
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir()
    git("init", "-q", cwd=repo)
    git("remote", "add", "origin", f"https://github.com/{REPOS[project]}.git", cwd=repo)
    (repo / "src" / "app.py").write_text("def answer():\n    return 1\n")
    (repo / "tests" / "test_app.py").write_text("from src.app import answer\n\n\ndef test():\n    assert answer()\n")
    git("add", "src/app.py", "tests/test_app.py", cwd=repo)
    git("commit", "-q", "-m", "initial commit", cwd=repo)
    (repo / "README.md").write_text(f"# {project}\n")
    git("add", "README.md", cwd=repo)
    git("commit", "-q", "-m", "docs: readme", cwd=repo)
    return repo


# ── MCP ──────────────────────────────────────────────────────────────────────


def _tool_out(result):  # type: ignore[no-untyped-def]
    structured = getattr(result, "structured_content", None) or getattr(result, "structuredContent", None)
    if structured is not None:
        return structured.get("result", structured) if set(structured) == {"result"} else structured
    text = result.content[0].text
    try:
        return json.loads(text)
    except ValueError:
        return text


async def _mcp_session(repo: Path, calls: list[tuple[str, dict]], errlog: Path) -> list:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=str(BIN / "bpc"), args=["mcp"], cwd=str(repo),
                                   env={k: os.environ[k] for k in ("BPC_CONFIG_DIR", "BPC_STATE_DIR")})
    results = []
    with open(errlog, "a") as err:
        async with stdio_client(params, errlog=err) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = {t.name for t in (await session.list_tools()).tools}
                assert {"audit_log", "gate_request", "gate_status", "compliance_status", "evidence_add"} <= tools
                for name, args in calls:
                    results.append(await session.call_tool(name, args))
    return results


def mcp_calls(repo: Path, calls: list[tuple[str, dict]], tmp_path: Path) -> list:
    return asyncio.run(asyncio.wait_for(_mcp_session(repo, calls, tmp_path / "mcp-stderr.log"), 60))


# ── hooks ────────────────────────────────────────────────────────────────────

HOOK_EVENTS = {"SessionStart": "session-start", "PostToolUse": "post-tool-use", "Stop": "stop"}


def recorded_hooks(repo: Path) -> list[dict]:
    text = (Path(__file__).parent / "recorded_hooks.json").read_text()
    text = text.replace("{cwd}", str(repo)).replace("{home}", str(Path.home()))
    return json.loads(text)


def run_hook(cmd: list[str], event: dict, repo: Path, env: dict[str, str]) -> float:
    payload = json.dumps(event)
    t0 = time.perf_counter()
    out = subprocess.run([*cmd, HOOK_EVENTS[event["hook_event_name"]]], input=payload, cwd=repo, env=env,
                         capture_output=True, text=True, timeout=30)
    elapsed = (time.perf_counter() - t0) * 1000
    assert out.returncode == 0 and out.stdout == "" and out.stderr == "", out
    return elapsed


def tool_event(repo: Path, tag: str) -> dict:
    base = recorded_hooks(repo)[4]  # the recorded Bash PostToolUse
    return {**base, "tool_use_id": f"toolu_{tag}_{uuid.uuid4().hex[:12]}"}


# ── Action ───────────────────────────────────────────────────────────────────


class OidcEndpoint:
    """Stands in for ACTIONS_ID_TOKEN_REQUEST_URL: hands out a FakeOidcIssuer token for the asked audience."""

    REQUEST_TOKEN = "gha-request-token"

    def __init__(self, issuer: FakeOidcIssuer, repository: str, sha: str) -> None:
        self.issuer, self.repository, self.sha = issuer, repository, sha
        self.audiences: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.headers.get("Authorization") != f"Bearer {OidcEndpoint.REQUEST_TOKEN}":
                    self.send_response(401)
                    self.end_headers()
                    return
                aud = parse_qs(urlsplit(self.path).query)["audience"][0]
                outer.audiences.append(aud)
                body = json.dumps({"value": outer.issuer.token(aud=aud, repository=outer.repository,
                                                               sha=outer.sha)}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:  # type: ignore[no-untyped-def]
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/_apis/token?api-version=2.0"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


# ── portal ───────────────────────────────────────────────────────────────────


def portal_login(url: str, email: str, secret: bytes, clock: Clock) -> httpx.Client:
    c = httpx.Client(base_url=url, timeout=60, follow_redirects=False)
    csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/login").text).group(1)
    clock.next_step()
    r = c.post("/login", data={"email": email, "password": PASSWORD, "totp": totp_at(secret, int(clock.t)),
                               "csrf": csrf})
    assert r.status_code == 303, r.text
    return c


def page_csrf(c: httpx.Client, path: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', c.get(path).text).group(1)


# ── the scenario ─────────────────────────────────────────────────────────────


def test_two_repos_end_to_end(bpcd, tmp_path, monkeypatch, capsys):
    timings: dict[str, float] = {}
    t_start = time.perf_counter()
    work = tmp_path / "work"
    work.mkdir()

    # 1 ── two scratch repos, connected to two projects ────────────────────────
    repos = {pid: make_repo(work, pid) for pid in REPOS}
    for pid, repo in repos.items():
        out = bpc("connect", bpcd.url, "--project", pid, "--token-env", "E2E_TOKEN", "--repo", str(repo),
                  cwd=repo, E2E_TOKEN=bpcd.tokens[pid]).stdout
        assert f"Connected to {bpcd.url}, project {pid} (0 records)" in out and ".bpc.json" in out
        assert json.loads((repo / ".bpc.json").read_text()) == {"server": bpcd.url, "project": pid}
        assert bpcd.tokens[pid] not in (repo / ".bpc.json").read_text()
        git("add", ".bpc.json", cwd=repo)
        git("commit", "-q", "-m", "connect to compliance server", cwd=repo)
    connections = json.loads((Path(os.environ["BPC_CONFIG_DIR"]) / "connections.json").read_text())
    pinned = connections[f"{bpcd.url}|api"]["anchor_keys"][0]
    assert pinned == bpcd.svc.ledger.meta()["anchor_public_key"]
    anchor_file = tmp_path / "anchor.pub"
    anchor_file.write_text(pinned + "\n")
    # each repo resolves to its own project from its .bpc.json, whatever the stored default is
    for pid, repo in repos.items():
        assert f"project {pid}" in bpc("status", cwd=repo).stdout
    timings["connect"] = time.perf_counter() - t_start

    # 2 ── MCP client against `bpc mcp` (stdio) in the api repo ────────────────
    t0 = time.perf_counter()
    (repos["api"] / "threat-model.md").write_text("# Threat model\n\nSTRIDE pass, no open items.\n")
    res = mcp_calls(repos["api"], [
        ("audit_log", {"message": "Started rate limiter work", "category": "change"}),
        ("evidence_add", {"name": "threat model", "path": "threat-model.md"}),
        ("gate_request", {"title": "Deploy rate limiter to production", "reason": "touches auth path"}),
        ("compliance_status", {}),
    ], tmp_path)
    assert not any(r.is_error for r in res), [r.content for r in res]
    logged, evidence, gate, status = (_tool_out(r) for r in res)
    assert logged["note"] == "stored" and logged["sent"] == 1 and logged["waiting"] == 0
    assert evidence["note"] == "stored" and evidence["sent"] == 1
    gate_id = gate["gate_id"]
    assert gate["status"] == "open"
    assert status["project"] == "api" and status["records"] == 3
    assert [g["id"] for g in status["open_gates"]] == [gate_id]
    (gate_check,) = mcp_calls(repos["api"], [("gate_status", {"gate_id": gate_id})], tmp_path)
    assert _tool_out(gate_check)["status"] == "open"
    recs = list(bpcd.svc.ledger.records("api"))
    assert [(r["type"], r["assurance"]) for r in recs] == [("log", "declared"), ("evidence", "declared"),
                                                          ("gate_request", "declared")]
    assert recs[0]["attrs"]["message"] == "Started rate limiter work"
    threat_model = (repos["api"] / "threat-model.md").read_bytes()
    assert recs[1]["attrs"]["name"] == "threat model" and recs[1]["attrs"]["size"] == len(threat_model)
    assert bpcd.svc.store.gate(gate_id)["status"] == "open"
    timings["mcp"] = time.perf_counter() - t0

    # 3 ── recorded Claude Code hook JSON through bpc-hook, with latency ───────
    t0 = time.perf_counter()
    api = repos["api"]
    hook = [str(BIN / "bpc-hook")]
    wrapper = ["/bin/sh", str(ROOT / "plugin" / "hooks" / "bpc-hook.sh")]
    events = recorded_hooks(api)
    replay_env = client_env(PATH=f"{BIN}{os.pathsep}{os.environ.get('PATH', '')}",
                            PYTHONPYCACHEPREFIX=str(tmp_path / "pycache-replay"))
    for event in events:  # as Claude Code runs it: the plugin's wrapper script, bpc-hook on PATH
        run_hook(wrapper, event, api, replay_env)
    replay_keys = {f"cc:{events[0]['session_id']}:start"} | {f"cc:{e['session_id']}:{e['tool_use_id']}"
                                                             for e in events if "tool_use_id" in e}

    cold_ms = []
    for i in range(COLD_RUNS):  # every run compiles every import from scratch
        cold_env = client_env(PYTHONPYCACHEPREFIX=str(tmp_path / f"pycache-cold-{i}"))
        cold_ms.append(run_hook(hook, tool_event(api, f"cold{i}"), api, cold_env))
    warm_env = client_env(PYTHONPYCACHEPREFIX=str(tmp_path / "pycache-warm"))
    run_hook(hook, tool_event(api, "prime"), api, warm_env)
    warm_ms = [run_hook(hook, tool_event(api, f"warm{i}"), api, warm_env) for i in range(WARM_RUNS)]
    run_hook(wrapper, tool_event(api, "wrapper-prime"), api, {**warm_env, "PATH": replay_env["PATH"]})
    wrapper_ms = [run_hook(wrapper, tool_event(api, f"wrap{i}"), api, {**warm_env, "PATH": replay_env["PATH"]})
                  for i in range(WARM_RUNS)]
    latency = {"cold_first_ms": cold_ms[0], "cold_p95_ms": p95(cold_ms), "warm_p95_ms": p95(warm_ms),
               "warm_median_ms": statistics.median(warm_ms), "wrapper_warm_p95_ms": p95(wrapper_ms)}

    # The latency runs only spool (post-tool-use never flushes); a by-hand flush sends them, after the
    # detached flushes the recorded SessionStart/Stop started have finished.
    wait_for_background_flushes("api")
    flushed = bpc("flush", cwd=api).stdout
    assert "rejected 0, waiting 0" in flushed and "WARNING" not in flushed, flushed
    keys = ledger_keys(bpcd.svc, "api")
    assert replay_keys <= set(keys), replay_keys - set(keys)
    agent_recs = [r for r in bpcd.svc.ledger.records("api") if r["type"] in ("agent_session", "agent_action")]
    n_hook_runs = len(events) + COLD_RUNS + 1 + WARM_RUNS + 1 + WARM_RUNS
    assert len(agent_recs) == n_hook_runs and all(v == 1 for v in keys.values())
    by_tool = {r["attrs"].get("tool"): r["attrs"] for r in agent_recs if r["type"] == "agent_action"}
    assert by_tool["Edit"]["paths"] == ["src/app.py"] and by_tool["Edit"]["repo"] == "acme/api"
    assert by_tool["MultiEdit"]["paths"] == ["src/app.py", "tests/test_app.py"]
    assert "pytest" not in json.dumps(by_tool["Bash"]) and len(by_tool["Bash"]["command_sha256"]) == 64
    assert by_tool["Edit"]["commit"] == git("rev-parse", "HEAD", cwd=api) and by_tool["Edit"]["branch"] == "main"
    start = next(r for r in agent_recs if r["attrs"].get("event") == "start")
    assert start["attrs"]["model"] == "claude-opus-5-5"
    timings["hooks"] = time.perf_counter() - t0

    # 4 ── kill the server mid-run; records spool; restart; flush exactly once ─
    t0 = time.perf_counter()
    bpcd.stop()
    with pytest.raises(httpx.TransportError):
        httpx.get(f"{bpcd.url}/healthz", timeout=2)
    down = mcp_calls(api, [("audit_log", {"message": "while the server was down"}),
                           ("gate_request", {"title": "needs the server"})], tmp_path)
    assert not down[0].is_error and "server unreachable" in _tool_out(down[0])["note"]
    assert down[1].is_error and "cannot reach the compliance server" in down[1].content[0].text
    for i in range(3):
        run_hook(hook, tool_event(api, f"outage{i}"), api, warm_env)
    stop_event = {**events[-1], "session_id": "outage-session"}
    run_hook(wrapper, stop_event, api, replay_env)  # its detached flush finds no server and keeps everything
    out = bpc("log", "deployed while offline", "--attr", "env=staging", cwd=api).stdout
    assert "sent 0" in out and "server unreachable" in out, out
    web = repos["web"]
    (web / "pentest.pdf").write_bytes(b"%PDF-1.7 pentest summary\n")
    assert "server unreachable" in bpc("log", "web release notes drafted", cwd=web).stdout
    assert "server unreachable" in bpc("evidence", "add", str(web / "pentest.pdf"), "--expires", "2027-10-01",
                                       cwd=web).stdout
    wait_for_background_flushes("api")
    spooled = {pid: spooled_keys(pid) for pid in REPOS}
    assert len(spooled["api"]) == 1 + 3 + 1 + 1 and len(spooled["web"]) == 2, spooled
    spool_copy = {pid: spool.spool_path(pid).read_text() for pid in REPOS}

    bpcd.start()  # a new process over the same data directory
    sizes_before = {pid: bpcd.svc.ledger.size(pid) for pid in REPOS}
    for pid, repo in repos.items():
        out = bpc("flush", cwd=repo).stdout
        assert out.startswith(f"sent {len(spooled[pid])}, already stored 0, rejected 0, waiting 0"), out
        keys = ledger_keys(bpcd.svc, pid)
        assert all(keys.get(k) == 1 for k in spooled[pid]), {k: keys.get(k) for k in spooled[pid]}
        assert bpcd.svc.ledger.size(pid) == sizes_before[pid] + len(spooled[pid])
        assert spool.pending(pid) == 0
    # A crash before the spool was rewritten: replaying every line again stores nothing new.
    for pid, repo in repos.items():
        spool.spool_path(pid).write_text(spool_copy[pid])
        out = bpc("flush", cwd=repo).stdout
        assert out.startswith(f"sent 0, already stored {len(spooled[pid])}, rejected 0, waiting 0"), out
        assert bpcd.svc.ledger.size(pid) == sizes_before[pid] + len(spooled[pid])
    offline_log = next(r for r in bpcd.svc.ledger.records("api") if r["type"] == "log"
                       and r["attrs"]["message"] == "deployed while offline")
    assert offline_log["attrs"]["env"] == "staging"
    web_ev = next(r for r in bpcd.svc.ledger.records("web") if r["type"] == "evidence")
    assert web_ev["attrs"]["expires"] == "2027-10-01" and web_ev["attrs"]["name"] == "pentest.pdf"
    # Receipts: every one held verifies against the pinned key, and the server's export still has each record.
    checkpoint_job(bpcd.svc)
    for pid, repo in repos.items():
        held = [json.loads(line) for line in spool.receipts_path(pid).read_text().splitlines()]
        assert held and all(h["verified"] for h in held)
        bundle = export_bundle(bpcd.svc.ledger, tmp_path / f"receipts-{pid}", projects=[pid])
        out = bpc("audit-receipts", str(bundle), cwd=repo).stdout
        assert f"VERIFIED: {len(held)} receipts checked" in out, out
    timings["outage"] = time.perf_counter() - t0

    # 5 ── the GitHub Action's send step, by hand, with a fake OIDC token ──────
    t0 = time.perf_counter()
    head = git("rev-parse", "HEAD", cwd=api)
    oidc = OidcEndpoint(bpcd.issuer, "acme/api", head)
    junit = tmp_path / "junit.xml"
    junit.write_text('<testsuite name="pytest" tests="1" failures="0"><testcase name="test"/></testsuite>\n')
    action_env = client_env(BPC_SERVER=bpcd.url, BPC_PROJECT="api", BPC_TYPE="test_run", BPC_NAME="pytest",
                            BPC_STATUS="passed", BPC_FILE=str(junit), ACTIONS_ID_TOKEN_REQUEST_URL=oidc.url,
                            ACTIONS_ID_TOKEN_REQUEST_TOKEN=OidcEndpoint.REQUEST_TOKEN, GITHUB_RUN_ID="9001",
                            GITHUB_RUN_ATTEMPT="1", GITHUB_JOB="test", RUNNER_TEMP=str(tmp_path))
    try:
        out = run([sys.executable, str(ROOT / "action" / "ingest" / "send.py")], cwd=api, env=action_env).stdout
        assert oidc.audiences == [bpcd.url]
        m = re.search(r"recorded test_run as api#(\d+) \(ci_verified\), hash ([0-9a-f]{64})", out)
        assert m, out
        rec = bpcd.svc.ledger.get("api", int(m.group(1)))
        assert rec["assurance"] == "ci_verified" and rec["hash"] == m.group(2)
        assert rec["attrs"]["ci"]["sha"] == head and rec["attrs"]["ci"]["repository"] == "acme/api"
        assert rec["attrs"]["status"] == "passed" and rec["attrs"]["file"] == "junit.xml"
        assert json.loads((tmp_path / "bpc-receipt.json").read_text())["payloadType"]
        # The same step from a repository that is not connected to the project is refused.
        oidc.repository = "acme/web"
        bad = run([sys.executable, str(ROOT / "action" / "ingest" / "send.py")], cwd=api,
                  env={**action_env, "GITHUB_RUN_ID": "9002"}, ok=False)
        assert bad.returncode == 1 and "HTTP 403" in bad.stdout, bad.stdout
    finally:
        oidc.close()
    timings["action"] = time.perf_counter() - t0

    # 6a ── the witness, first run, with state in a clone of a local bare repo ─
    t0 = time.perf_counter()
    bare, clone = tmp_path / "witness.git", tmp_path / "witness-clone"
    git("init", "-q", "--bare", str(bare), cwd=tmp_path)
    git("clone", "-q", str(bare), str(clone), cwd=tmp_path)
    checkpoint_job(bpcd.svc)

    def witness_run(message: str) -> str:
        out = bpc("witness", bpcd.url, "--origin", ORIGIN, "--anchor", str(anchor_file), "--state",
                  str(clone / "checkpoints"), cwd=clone).stdout
        git("add", "checkpoints", cwd=clone)
        git("commit", "-q", "-m", message, cwd=clone)
        git("push", "-q", "origin", "HEAD:refs/heads/main", cwd=clone)
        return out

    first = witness_run("witness: first checkpoint")
    m1 = re.fullmatch(r"initialised: global checkpoint 0 → (\d+) \(timestamp saved\)\n", first)
    assert m1, first
    timings["witness"] = time.perf_counter() - t0

    # 7 ── CISA draft by a compliance officer, signed by an authorised official with MFA
    t0 = time.perf_counter()
    clock = Clock()
    monkeypatch.setattr("bpc.server.auth.time", clock)
    secrets = {"co@acme.test": new_totp_secret(), "ao@acme.test": new_totp_secret()}
    bpcd.svc.store.add_user("co@acme.test", hash_password(PASSWORD), secrets["co@acme.test"], {"compliance_officer"})
    bpcd.svc.store.add_user("ao@acme.test", hash_password(PASSWORD), secrets["ao@acme.test"], {"authorised_official"})
    co = portal_login(bpcd.url, "co@acme.test", secrets["co@acme.test"], clock)
    ao = portal_login(bpcd.url, "ao@acme.test", secrets["ao@acme.test"], clock)
    try:
        producer = {"company": "Acme Ltd", "address": "1 Main St", "website": "https://acme.test",
                    "contact_name": "Pat Lee", "contact_title": "Head of Security",
                    "contact_email": "security@acme.test"}
        r = co.post("/projects/api/attestations", data={"csrf": page_csrf(co, "/"), "software": "Payments API",
                                                         "version": "2.4", **producer})
        assert r.status_code == 303, r.text
        draft = r.headers["location"]
        assert "Waiting for an authorised official (or an admin) other than the preparer (co@acme.test)" in co.get(draft).text
        (sign_gate,) = [g for g in bpcd.svc.store.gates(status="open", project="api") if g["id"] != gate_id]
        assert sign_gate["title"] == "Sign CISA attestation: Payments API 2.4"
        page = ao.get(draft).text
        assert "Sign the attestation" in page and 'name="affirm-4"' in page
        clock.next_step()
        r = ao.post(draft + "/sign", data={"csrf": page_csrf(ao, draft), "decision": "signed",
                                           "signer_name": "Jordan Smith", "signer_title": "Chief Executive Officer",
                                           "designation": "yes",
                                           "totp": totp_at(secrets["ao@acme.test"], int(clock.t)),
                                           **{f"affirm-{i}": "yes" for i in "1234"}})
        assert r.status_code == 303, r.text
        signed = r.headers["location"]
        assert signed != draft
        assert "Signed by <strong>Jordan Smith</strong>, Chief Executive Officer" in ao.get(signed).text
        assert ao.get(signed + "/files/md").text.count("- [x] **") == 4
    finally:
        co.close()
        ao.close()
    decided = bpcd.svc.store.gate(sign_gate["id"])
    assert decided["status"] == "approved" and decided["decided_by"] == "ao@acme.test"
    signoff = bpcd.svc.ledger.get("api", decided["decision_seq"])
    assert (signoff["type"], signoff["assurance"], signoff["attrs"]["decision"]) == \
        ("attestation_signoff", "human_mfa", "signed")
    cisa_docs = [r for r in bpcd.svc.ledger.records("api") if r["type"] == "document.issued"]
    assert [d["attrs"]["state"] for d in cisa_docs] == ["draft", "signed"]
    timings["cisa"] = time.perf_counter() - t0

    # 6b ── the witness again: it advances over the new records ────────────────
    t0 = time.perf_counter()
    checkpoint_job(bpcd.svc)
    second = witness_run("witness: advance")
    m2 = re.fullmatch(r"advanced: global checkpoint (\d+) → (\d+) \(timestamp saved\)\n", second)
    assert m2 and m2.group(1) == m1.group(1) and int(m2.group(2)) > int(m1.group(1)), second
    assert git("--git-dir", str(bare), "rev-list", "--count", "main", cwd=tmp_path) == "2"
    witnessed = tmp_path / "witnessed.note"  # the auditor reads it from the witness repository, not the server
    witnessed.write_text(git("--git-dir", str(bare), "show", "main:checkpoints/latest.note", cwd=tmp_path) + "\n")
    assert witnessed.read_text() == (clone / "checkpoints" / "latest.note").read_text()
    assert len(list((clone / "checkpoints" / "history").glob("*.tsr"))) == 2
    timings["witness"] += time.perf_counter() - t0

    # 8 ── export the auditor bundle and verify it offline ─────────────────────
    t0 = time.perf_counter()
    totals = {pid: bpcd.svc.ledger.size(pid) for pid in REPOS}
    bpcd.stop()  # `bpcd export` takes the single-writer lock, like any bpcd admin command
    dest = tmp_path / "auditor-bundle.tar"
    out = run([str(BIN / "bpcd"), "--data-dir", str(bpcd.cfg.data_dir), "export", str(dest), "--with-documents"],
              cwd=tmp_path).stdout
    assert f"Wrote {dest}" in out
    offline = tmp_path / "offline"
    offline.mkdir()
    shutil.copy(dest, offline / dest.name)  # nothing but the tar, the pinned key and the witnessed note
    verify = run([str(BIN / "bpc"), "verify", str(offline / dest.name), "--anchor", str(anchor_file),
                  "--witness", str(witnessed), "--json"], cwd=offline)
    report = json.loads(verify.stdout)
    assert verify.returncode == 0 and report["ok"] is True and report["errors"] == [], report
    assert report["stats"]["records"] == sum(totals.values()) and report["stats"]["projects"] == 2, report["stats"]
    human = run([str(BIN / "bpc"), "verify", str(offline / dest.name), "--anchor", str(anchor_file),
                 "--witness", str(witnessed)], cwd=offline).stdout
    assert human.splitlines()[-1].startswith(f"VERIFIED: {sum(totals.values())} records in 2 projects")
    timings["export_verify"] = time.perf_counter() - t0
    timings["total"] = time.perf_counter() - t_start

    with capsys.disabled():
        print("\n[e2e] hook latency (bpc-hook post-tool-use, ms): "
              f"cold first {latency['cold_first_ms']:.1f}, cold p95 {latency['cold_p95_ms']:.1f} (n={COLD_RUNS}), "
              f"warm p95 {latency['warm_p95_ms']:.1f} / median {latency['warm_median_ms']:.1f} (n={WARM_RUNS}), "
              f"via plugin wrapper warm p95 {latency['wrapper_warm_p95_ms']:.1f} (n={WARM_RUNS})")
        print("[e2e] phase seconds: " + ", ".join(f"{k} {v:.2f}" for k, v in timings.items()))
        print(f"[e2e] records: {totals}; verify stats: {report['stats']}")
    assert latency["warm_p95_ms"] < WARM_P95_LIMIT_MS, latency


def test_verify_accepts_the_receipts_file_the_client_keeps(ledger, signer, tmp_path):
    from bpc.cli import main
    from bpc.core.signing import b64url

    res = ledger.append("api", type="log", actor=None, actor_kind="agent", assurance="declared",
                        idempotency_key="k1", classification="internal", payload=None, client_ts=None,
                        attrs={"message": "x"})
    held = tmp_path / "receipts.jsonl"  # the line format bpc.client.spool._store_receipt writes
    held.write_text(json.dumps({"receipt": res.receipt, "seq": res.record["seq"], "hash": res.record["hash"],
                                "verified": True}) + "\n")
    bundle = export_bundle(ledger, tmp_path / "bundle")
    assert main(["verify", str(bundle), "--anchor", b64url(signer.public_key), "--receipts", str(held)]) == 0
