"""The AI-BOM: models, agents, tools and MCP servers from declared hook records, as CycloneDX 1.7 and a summary."""

import json
import re
import uuid

import pytest

from bpc.client.hooks import record_for
from bpc.core.timefmt import utc_now
from bpc.docs import aibom
from bpc.docs.base import CheckpointRef, DocumentError, doc_uuid
from bpc.docs.issue import issue_ai_provenance
from bpc.docs.pdf import validate_seal
from bpc.server.trust import CREDENTIALS, authorise

from ..controls.test_engine import human_pr, sync
from ..cyclonedx_schema import errors as cdx_errors
from ..fake_github import commit, review
from ..fake_github import FakePR
from .test_changepack import shift
from .test_provenance import P, REPO, make_pr, seal  # noqa: F401 - seal is a fixture

HOSTILE = "<script>alert(1)</script> **x** [l](http://evil.test) | `y`"


def git_repo(tmp_path, branch="feat/rl", sha="c2" * 20, name="work"):
    """A working copy as the hooks see it: .git/HEAD, the branch ref and an origin on github.com."""
    root = tmp_path / name
    ref = root / ".git" / "refs" / "heads" / branch
    ref.parent.mkdir(parents=True)
    ref.write_text(sha + "\n")
    (root / ".git" / "HEAD").write_text(f"ref: refs/heads/{branch}\n")
    (root / ".git" / "config").write_text(f'[remote "origin"]\n\turl = git@github.com:{REPO}.git\n')
    return root


def send(ledger, body, project=P, actor=None):
    """Append a client body exactly as bpcd's ingest does for an ingest token."""
    return ledger.append(project, type=body["type"], actor=actor, actor_kind=CREDENTIALS["ingest"].actor_kind,
                         assurance=authorise("ingest", body["type"]), idempotency_key=body["idempotency_key"],
                         attrs=body["attrs"]).record


def session(ledger, cwd, sid, model="claude-opus-5-5", project=P, actor=None):
    data = {"cwd": str(cwd), "session_id": sid, "source": "startup", "model": {"id": model} if model else None}
    return send(ledger, record_for("session-start", data), project, actor)


def tool(ledger, cwd, sid, name, project=P, actor=None, **tool_input):
    data = {"cwd": str(cwd), "session_id": sid, "tool_name": name, "tool_input": tool_input,
            "tool_use_id": uuid.uuid4().hex}
    return send(ledger, record_for("post-tool-use", data), project, actor)


def stop(ledger, cwd, sid, project=P):
    return send(ledger, record_for("stop", {"cwd": str(cwd), "session_id": sid}), project)


def populate(ledger, tmp_path):
    """Two Claude Code sessions with built-in and MCP tool calls, on the PR's branch."""
    cwd = git_repo(tmp_path)
    recs = [session(ledger, cwd, "s1"),
            tool(ledger, cwd, "s1", "Edit", file_path=str(cwd / "app.py")),
            tool(ledger, cwd, "s1", "Edit", file_path=str(cwd / "lib.py")),
            tool(ledger, cwd, "s1", "mcp__github__create_issue", title="x"),
            stop(ledger, cwd, "s1"),
            session(ledger, cwd, "s2", model="claude-sonnet-5"),
            tool(ledger, cwd, "s2", "Bash", command="pytest -q"),
            tool(ledger, cwd, "s2", "mcp__github__create_issue", title="y"),
            tool(ledger, cwd, "s2", "mcp__github__list_pull_requests"),
            tool(ledger, cwd, "s2", "mcp__memory__recall", query="z")]
    return cwd, recs


def model_of(ledger, subject=None, checkpoint=None, version=1, project_name=None):
    if checkpoint is None:
        ledger.checkpoint()
    return aibom.build_model(ledger, project=P, subject=subject or {"scope": "project"},
                             checkpoint=checkpoint or CheckpointRef.latest(ledger, P), org_checkpoint=None,
                             org_name="Acme Ltd", version=version, supersedes=None, project_name=project_name)


def issue(ledger, signer, seal, tmp_path, **kw):
    return aibom.issue_ai_bom(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                              org_name="Acme Ltd", project_name="Payments API", **kw)


def by_name(rows):
    return {r["name"]: r for r in rows}


def props(entry, name):
    return [p["value"] for p in entry.get("properties", []) if p["name"] == name]


# ── aggregation ──────────────────────────────────────────────────────────────


def test_hook_records_carry_the_fields_the_bom_is_built_on(ledger, tmp_path):
    cwd, recs = populate(ledger, tmp_path)
    start, edit, bash = recs[0]["attrs"], recs[1]["attrs"], recs[6]["attrs"]
    assert start == {"session_id": "s1", "repo": REPO, "branch": "feat/rl", "commit": "c2" * 20,
                     "agent": "claude-code", "model": "claude-opus-5-5", "event": "start", "source": "startup"}
    assert edit["tool"] == "Edit" and edit["paths"] == ["app.py"] and "model" not in edit
    assert bash["tool"] == "Bash" and len(bash["command_sha256"]) == 64 and "pytest" not in json.dumps(bash)
    assert all(r["assurance"] == "declared" and r["actor_ref"] is None for r in recs)


def test_models_agents_tools_and_mcp_servers_are_aggregated(ledger, tmp_path):
    _, recs = populate(ledger, tmp_path)
    m = model_of(ledger)
    models = by_name(m["models"])
    assert set(models) == {"claude-opus-5-5", "claude-sonnet-5"}
    opus = models["claude-opus-5-5"]
    assert (opus["sessions"], opus["records"]) == (1, 1)
    assert opus["first_seen"] == opus["last_seen"] == recs[0]["received_ts"]
    assert opus["cite"] == [{"seq": recs[0]["seq"], "hash": recs[0]["hash"]}]

    (agent,) = m["agents"]
    assert agent["name"] == "claude-code" and agent["sessions"] == 2 and agent["records"] == 10
    assert agent["actions"] == 7 and agent["models"] == ["claude-opus-5-5", "claude-sonnet-5"]
    assert agent["tools"] == ["Bash", "Edit"] and agent["servers"] == ["github", "memory"]
    assert (agent["first_seen"], agent["last_seen"]) == (recs[0]["received_ts"], recs[-1]["received_ts"])
    assert agent["refs"] == [f"r{recs[0]['seq']}", f"r{recs[-1]['seq']}"]

    tools = by_name(m["tools"])
    assert set(tools) == {"Edit", "Bash"}  # MCP tools are listed under their server, not as built-in tools
    assert (tools["Edit"]["records"], tools["Edit"]["sessions"]) == (2, 1)
    assert (tools["Edit"]["first_seen"], tools["Edit"]["last_seen"]) == (recs[1]["received_ts"],
                                                                         recs[2]["received_ts"])
    servers = by_name(m["servers"])
    gh = servers["github"]
    assert (gh["records"], gh["sessions"]) == (3, 2)
    assert {t["name"]: (t["records"], t["sessions"]) for t in gh["tools"]} == {
        "create_issue": (2, 2), "list_pull_requests": (1, 1)}
    assert [t["name"] for t in servers["memory"]["tools"]] == ["recall"]
    assert (m["sessions"], m["actions"], m["tool_count"]) == (2, 7, 5)
    assert m["checks_summary"] == {"models": "2", "agents": "1", "tools": "5",
                                   "ai_changes_independently_approved": "0/0"}


def test_mcp_tool_names_are_split_only_when_well_formed():
    assert aibom.split_tool("mcp__github__create_issue") == ("github", "create_issue")
    assert aibom.split_tool("mcp__srv__a__b") == ("srv", "a__b")
    for name in ("mcp__github", "mcp____x", "mcp__s__", "Edit", "mcpx__s__t"):
        assert aibom.split_tool(name) == (None, name)


def test_records_outside_the_project_type_assurance_or_checkpoint_are_ignored(ledger, tmp_path):
    cwd, recs = populate(ledger, tmp_path)
    session(ledger, cwd, "o1", model="other-project-model", project="other")
    ledger.append(P, type="log", actor=None, actor_kind="agent", assurance="declared",
                  idempotency_key=uuid.uuid4().hex, attrs={"model": "log-model", "agent": "logger", "tool": "X"})
    # Not something an ingest token can produce: agent-typed but not declared.
    ledger.append(P, type="agent_session", actor=None, actor_kind="system", assurance="system",
                  idempotency_key=uuid.uuid4().hex, attrs={"model": "system-model", "agent": "ghost"})
    session(ledger, cwd, "s9", model=None)  # a session start without a model names no model
    m = model_of(ledger)
    assert set(by_name(m["models"])) == {"claude-opus-5-5", "claude-sonnet-5"}
    assert [a["name"] for a in m["agents"]] == ["claude-code"]
    cp = CheckpointRef.latest(ledger, P)
    session(ledger, cwd, "late", model="after-the-cut-off")
    pinned = model_of(ledger, checkpoint=cp)
    assert "after-the-cut-off" not in by_name(pinned["models"])
    assert pinned["agents"][0]["sessions"] == 3  # s1, s2, s9


def test_model_use_records_count_their_model_and_unnamed_agents_are_grouped(ledger):
    send(ledger, {"type": "model_use", "idempotency_key": "mu1", "attrs": {"model": "gpt-x", "session_id": "q"}})
    m = model_of(ledger)
    assert by_name(m["models"])["gpt-x"]["records"] == 1
    assert [a["name"] for a in m["agents"]] == [aibom.UNNAMED_AGENT]


# ── AI-assisted changes and approval ─────────────────────────────────────────


def test_share_of_ai_changes_with_independent_approval(ledger, tmp_path):
    populate(ledger, tmp_path)
    ai_self = FakePR(8, "Self-approved AI change", "alice", "a8" * 20, head_ref="feat/self",
                     commits=[commit("a8" * 20, "x\n\nCo-Authored-By: Claude <noreply@anthropic.com>")],
                     reviews=[review(9, "alice", "APPROVED", "a8" * 20)], merged_at="2026-10-24T10:00:00Z",
                     merged_by="alice", merge_commit_sha="b8" * 20)
    sync(ledger, make_pr(), ai_self, human_pr(21, [review(5, "erin", "APPROVED", "21" * 20)]))
    ledger.append(P, type="merge", actor=None, actor_kind="system", assurance="platform_verified",
                  idempotency_key=uuid.uuid4().hex, attrs={"repo": REPO, "pr": 99, "head_sha": "9" * 40})
    m = model_of(ledger)
    rows = {c["pr"]: c for c in m["changes"]}
    assert set(rows) == {7, 8, 99}  # #21 has no AI involvement
    assert rows[7]["approved"] and not rows[8]["approved"] and not rows[99]["approved"]
    assert "no change records" in rows[99]["detail"]
    assert m["approval"] == {"approved": 1, "total": 3, "unknown": 1}
    assert m["checks_summary"]["ai_changes_independently_approved"] == "1/3"
    seqs = {e["seq"] for e in m["evidence"]}
    approval = next(r for r in ledger.records(P) if r["type"] == "approval" and r["attrs"]["pr"] == 7)
    assert approval["seq"] in seqs and f"r{approval['seq']}" in rows[7]["refs"]
    md = aibom.render_markdown(m)
    assert "1 of 3" in md and "count as not approved" in md


# ── formats ──────────────────────────────────────────────────────────────────


def test_cyclonedx_bom_validates_against_the_1_7_schema(ledger, signer, seal, tmp_path):
    populate(ledger, tmp_path)
    sync(ledger, make_pr())
    doc = issue(ledger, signer, seal, tmp_path)
    bom = json.loads(doc.files["cdx.json"].read_bytes())
    assert cdx_errors(bom) == []
    assert (bom["bomFormat"], bom["specVersion"], bom["version"]) == ("CycloneDX", "1.7", 1)
    assert bom["$schema"] == "http://cyclonedx.org/schema/bom-1.7.schema.json"
    assert bom["metadata"]["timestamp"] == doc.manifest["checkpoint"]["time"]
    comps = {c["bom-ref"]: c for c in bom["components"]}
    opus = comps["model:claude-opus-5-5"]
    assert opus["type"] == "machine-learning-model" and opus["name"] == "claude-opus-5-5"
    for key, value in (("bpc:assurance", "declared"), ("bpc:sessions", "1"), ("bpc:records", "1")):
        assert props(opus, key) == [value]
    assert comps["agent:claude-code"]["type"] == "application"
    services = {s["bom-ref"]: s for s in bom["services"]}
    assert props(services["tool:Edit"], "bpc:invocations") == ["2"]
    gh = services["mcp-server:github"]
    assert props(gh, "bpc:kind") == ["mcp-server"] and props(gh, "bpc:invocations") == ["3"]
    assert {s["name"] for s in gh["services"]} == {"create_issue", "list_pull_requests"}
    deps = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    assert deps["project"] == ["agent:claude-code"]
    assert set(deps["agent:claude-code"]) == {"model:claude-opus-5-5", "model:claude-sonnet-5", "tool:Bash",
                                              "tool:Edit", "mcp-server:github", "mcp-server:memory"}
    assert props(bom["metadata"], "bpc:assurance") == ["declared"]
    assert "declared" in props(bom["metadata"], "bpc:declared")[0]
    assert props(bom["metadata"], "bpc:ai-changes-independently-approved") == ["1/1"]
    # Every bpc:evidence property names a record the manifest cites, with its hash.
    cited = {(e["seq"], e["hash"]) for e in doc.manifest["evidence"]}
    entries = [*bom["components"], *bom["services"], *gh["services"]]
    for entry in entries:
        values = props(entry, "bpc:evidence")
        assert len(values) == len(set(values)) == int(props(entry, "bpc:records")[0])  # every record, once
        for v in values:
            seq, digest = re.fullmatch(rf"{P}/(\d+) sha256:([0-9a-f]{{64}})", v).groups()
            assert (int(seq), digest) in cited and ledger.get(P, int(seq))["hash"] == digest


def test_schema_validator_is_not_vacuous_and_resolves_the_referenced_schemas():
    bad = {"bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": "urn:uuid:nope",
           "components": [{"type": "agent", "name": "x"}]}
    assert len(cdx_errors(bad)) >= 2
    spdx = {"bomFormat": "CycloneDX", "specVersion": "1.7",
            "components": [{"type": "library", "name": "x", "licenses": [{"license": {"id": "NOT-A-LICENSE"}}]}]}
    assert cdx_errors(spdx)  # only spdx.schema.json knows the valid ids
    good = {**spdx, "components": [{"type": "library", "name": "x", "licenses": [{"license": {"id": "MIT"}}]}]}
    assert cdx_errors(good) == []


def test_empty_project_gives_a_valid_empty_bom(ledger):
    ledger.append(P, type="log", actor=None, actor_kind="agent", assurance="declared",
                  idempotency_key="l1", attrs={"message": "hello"})
    m = model_of(ledger)
    bom = aibom.render_cyclonedx(m)
    assert cdx_errors(bom) == [] and "components" not in bom and "services" not in bom
    assert m["checks_summary"] == {"models": "0", "agents": "0", "tools": "0",
                                   "ai_changes_independently_approved": "0/0"}
    md = aibom.render_markdown(m)
    assert "No agent record names a model." in md and "No MCP tool calls were recorded." in md


def test_summary_says_everything_is_declared(ledger, tmp_path):
    populate(ledger, tmp_path)
    m = model_of(ledger, project_name="Payments API")
    md = aibom.render_markdown(m)
    assert "**Declared, not verified.**" in md and aibom.DECLARED_NOTE in md
    assert "Declared, not verified." in aibom.render_html(m)
    assert m["title"] == "AI bill of materials: Payments API (whole project)"


# ── determinism, immutability ────────────────────────────────────────────────


def test_serial_is_deterministic_and_outputs_regenerate_byte_for_byte(ledger, signer, seal, tmp_path):
    cwd, _ = populate(ledger, tmp_path)
    doc = issue(ledger, signer, seal, tmp_path)
    bom = json.loads(doc.files["cdx.json"].read_bytes())
    expected = doc_uuid(ledger.origin, P, aibom.DOC_TYPE, {"scope": "project"}, 0, "cyclonedx-serial")
    assert bom["serialNumber"] == f"urn:uuid:{expected}"
    assert uuid.UUID(expected).version == 5
    tool(ledger, cwd, "s3", "Write", file_path=str(cwd / "new.py"))  # after the document's checkpoint
    ledger.checkpoint()
    cp = doc.manifest["checkpoint"]
    again = aibom.build_model(ledger, project=P, subject={"scope": "project"},
                              checkpoint=CheckpointRef(cp["size"], cp["root"], cp["time"]), org_checkpoint=None,
                              org_name="Acme Ltd", version=1, supersedes=None, project_name="Payments API")
    assert aibom.render_markdown(again).encode() == doc.files["md"].read_bytes()
    assert aibom.json_bytes(aibom.render_cyclonedx(again)) == doc.files["cdx.json"].read_bytes()


def test_reissue_supersedes_and_keeps_the_bom_serial(ledger, signer, seal, tmp_path):
    cwd, _ = populate(ledger, tmp_path)
    v1 = issue(ledger, signer, seal, tmp_path)
    session(ledger, cwd, "s3", model="claude-haiku-5")
    v2 = issue(ledger, signer, seal, tmp_path)
    assert (v1.version, v2.version) == (1, 2) and v1.doc_id != v2.doc_id
    assert v2.manifest["supersedes"] == v1.record["attrs"]["manifest_sha256"]
    b1, b2 = (json.loads(d.files["cdx.json"].read_bytes()) for d in (v1, v2))
    assert b1["serialNumber"] == b2["serialNumber"] and (b1["version"], b2["version"]) == (1, 2)
    assert props(b2["metadata"], "bpc:supersedes-manifest-sha256") == [v1.record["attrs"]["manifest_sha256"]]
    assert (v1.manifest["checks"]["models"], v2.manifest["checks"]["models"]) == ("2", "3")
    assert v2.files["cdx.json"].name == "aibom.cdx.json" and v2.record["attrs"]["stem"] == "aibom"


def test_citations_resolve_hashes_match_and_cited_records_are_held(ledger, signer, seal, tmp_path):
    populate(ledger, tmp_path)
    sync(ledger, make_pr())
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))
    assert used and used <= defined
    agent_seqs = {r["seq"] for r in ledger.records(P) if r["type"] in aibom.AGENT_TYPES}
    assert agent_seqs <= {e["seq"] for e in doc.manifest["evidence"]}
    for e in doc.manifest["evidence"]:
        assert ledger.get(P, e["seq"])["hash"] == e["hash"] and ledger.is_held(P, e["seq"])
    assert doc.manifest["checks"] == {"models": "2", "agents": "1", "tools": "5",
                                      "ai_changes_independently_approved": "1/1"}


def test_hostile_names_are_inert_in_markdown_html_and_the_sealed_pdf(ledger, signer, seal, tmp_path):
    cwd = git_repo(tmp_path)
    session(ledger, cwd, "h1", model=HOSTILE)
    tool(ledger, cwd, "h1", f"mcp__ev<i>l__{HOSTILE}")
    tool(ledger, cwd, "h1", HOSTILE)
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    assert "<script>" not in md and "\\<script\\>" in md and "\\*\\*x\\*\\*" in md and "\\[l\\]" in md
    assert "<i>" not in md and "\\|" in md
    m = aibom.build_model(ledger, project=P, subject={"scope": "project"},
                          checkpoint=CheckpointRef(**doc.manifest["checkpoint"]), org_checkpoint=None,
                          org_name="Acme Ltd", version=1, supersedes=None)
    html = aibom.render_html(m)
    assert "<script>" not in html and "&lt;script&gt;" in html and "ev&lt;i&gt;l" in html
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok
    bom = json.loads(doc.files["cdx.json"].read_bytes())
    assert cdx_errors(bom) == []
    assert {c["name"] for c in bom["components"]} == {HOSTILE, "claude-code"}  # data, kept exactly


# ── scope ────────────────────────────────────────────────────────────────────


def test_a_period_ai_bom_covers_only_records_received_in_the_period(ledger, signer, seal, tmp_path):
    cwd = git_repo(tmp_path)
    session(ledger, cwd, "before", model="old-model")
    start = shift(utc_now(), microseconds=1)
    first = session(ledger, cwd, "inside", model="new-model")
    tool(ledger, cwd, "inside", "Edit", file_path=str(cwd / "a.py"))
    end = shift(utc_now(), microseconds=1)
    session(ledger, cwd, "after", model="later-model")
    period = {"start": start, "end": end}
    m = model_of(ledger, subject={"scope": "project", "period": period})
    assert set(by_name(m["models"])) == {"new-model"} and m["agents"][0]["first_seen"] == first["received_ts"]
    doc = issue(ledger, signer, seal, tmp_path, period=period)
    assert doc.record["attrs"]["stem"] == f"aibom-{start[:10]}_{end[:10]}"
    assert props(json.loads(doc.files["cdx.json"].read_bytes())["metadata"], "bpc:period-start") == [start]
    assert f"{start} to {end}" in doc.files["md"].read_text()
    whole = issue(ledger, signer, seal, tmp_path)  # a different subject: its own version line
    assert whole.version == 1 and whole.manifest["checks"]["models"] == "3"


def test_bad_subjects_and_unfinished_periods_are_refused(ledger, signer, seal, tmp_path):
    cwd = git_repo(tmp_path)
    session(ledger, cwd, "s1")
    for subject in ({"scope": "org"}, {"scope": "project", "extra": 1}, {"framework": "x"}):
        with pytest.raises(DocumentError, match="subject"):
            model_of(ledger, subject=subject)
    future = {"start": utc_now(), "end": "2999-01-01T00:00:00.000000Z"}
    with pytest.raises(DocumentError, match="after the evidence cut-off"):
        issue(ledger, signer, seal, tmp_path, period=future)
    with pytest.raises(DocumentError, match="end after it starts"):
        issue(ledger, signer, seal, tmp_path, period={"start": future["end"], "end": future["start"]})


def test_the_ai_provenance_record_and_the_ai_bom_agree_on_models_and_tools(ledger, signer, seal, tmp_path):
    populate(ledger, tmp_path)
    sync(ledger, make_pr())
    prov = issue_ai_provenance(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                               repo=REPO, pr=7, org_name="Acme Ltd")
    m = model_of(ledger)
    assert prov.manifest["checks"]["independent-approval"] == "satisfied"
    assert m["changes"][0]["approved"] is True and m["changes"][0]["pr"] == 7
