"""The agent identity and permission inventory: identities from the ledger, permissions, ingest tokens."""

import hashlib
import json
import re
import uuid

import pytest
from markupsafe import escape

from bpc.docs import agents
from bpc.docs.base import CheckpointRef, DocumentError
from bpc.docs.pdf import validate_seal
from bpc.server.auth import hash_token
from bpc.server.store import Store
from bpc.server.trust import CREDENTIALS

from ..controls.test_engine import sync
from .test_aibom import HOSTILE, git_repo, send, session, stop, tool
from .test_provenance import P, REPO, make_pr, seal  # noqa: F401 - seal is a fixture


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "store.sqlite")
    s.add_project(P, "Payments API")
    s.add_project("other", "Other")
    return s


def log(ledger, actor, message="deployed", project=P, rtype="log"):
    """What `bpc log --actor` sends: no agent name, an actor."""
    return send(ledger, {"type": rtype, "idempotency_key": uuid.uuid4().hex, "attrs": {"message": message}},
                project, actor)


def populate(ledger, tmp_path):
    cwd = git_repo(tmp_path)
    other = git_repo(tmp_path, branch="fix/typo", name="work2")
    recs = [session(ledger, cwd, "s1"),
            tool(ledger, cwd, "s1", "Edit", file_path=str(cwd / "app.py")),
            tool(ledger, cwd, "s1", "mcp__github__create_issue"),
            stop(ledger, cwd, "s1"),
            session(ledger, other, "s2", model="claude-sonnet-5"),
            tool(ledger, other, "s2", "Bash", command="make"),
            log(ledger, "dave@acme.test"),
            log(ledger, "dave@acme.test", rtype="incident_report"),
            session(ledger, cwd, "s3", actor="alice@acme.test")]
    sync(ledger, make_pr())  # platform-verified records: not agent identities
    return recs


def model_of(ledger, store_snapshot=None, checkpoint=None, version=1):
    if checkpoint is None:
        ledger.checkpoint()
    return agents.build_model(ledger, project=P, subject={"scope": "project"},
                              checkpoint=checkpoint or CheckpointRef.latest(ledger, P), org_checkpoint=None,
                              org_name="Acme Ltd", version=version, supersedes=None, store_snapshot=store_snapshot,
                              project_name="Payments API")


def issue(ledger, signer, seal, tmp_path, store=None):
    return agents.issue_agent_inventory(ledger, signer=signer, seal=seal, docs_dir=tmp_path / "docs", project=P,
                                        org_name="Acme Ltd", store=store, project_name="Payments API")


def ident(m, agent, actor):
    (row,) = [i for i in m["identities"] if (i["agent"], i["actor"]) == (agent, actor)]
    return row


# ── identities ───────────────────────────────────────────────────────────────


def test_identities_are_grouped_by_agent_and_actor_with_what_they_used(ledger, tmp_path):
    recs = populate(ledger, tmp_path)
    log(ledger, "dave@acme.test", project="other")
    m = model_of(ledger)
    assert [(i["agent"], i["actor"]) for i in m["identities"]] == [
        ("claude-code", "not sent"), ("claude-code", "alice@acme.test"), ("unnamed client", "dave@acme.test")]
    cc = ident(m, "claude-code", "not sent")
    assert (cc["records"], cc["sessions"], cc["actor_status"], cc["actor_ref"]) == (6, 2, "not-sent", None)
    assert cc["types"] == [("agent_action", 3), ("agent_session", 3)]
    assert cc["models"] == [("claude-opus-5-5", 1), ("claude-sonnet-5", 1)]
    assert cc["tools"] == [("Bash", 1), ("Edit", 1)]
    assert cc["servers"] == [{"name": "github", "tools": [("create_issue", 1)], "calls": 1}]
    assert cc["repos"] == [{"repo": REPO, "branches": ["feat/rl", "fix/typo"]}]
    assert (cc["first_seen"], cc["last_seen"]) == (recs[0]["received_ts"], recs[5]["received_ts"])
    assert cc["refs"] == [f"r{recs[0]['seq']}", f"r{recs[5]['seq']}"]
    assert cc["cite"] == [r["seq"] for r in recs[:6]]
    dave = ident(m, "unnamed client", "dave@acme.test")
    assert dave["types"] == [("incident_report", 1), ("log", 1)] and dave["sessions"] == 0
    assert dave["actor_ref"] == recs[6]["actor_ref"] and dave["models"] == [] and dave["repos"] == []
    alice = ident(m, "claude-code", "alice@acme.test")
    assert alice["records"] == 1 and alice["models"] == [("claude-opus-5-5", 1)]
    assert m["checks_summary"] == {"agents": "3", "active_tokens": "not included"}
    cited = {e["seq"] for e in m["evidence"]}
    assert cited == {r["seq"] for r in recs}  # no change, review or merge record is an agent identity


def test_records_not_written_by_an_ingest_token_or_after_the_checkpoint_are_ignored(ledger, tmp_path):
    cwd = git_repo(tmp_path)
    session(ledger, cwd, "s1")
    ledger.append(P, type="agent_session", actor="ghost", actor_kind="agent", assurance="platform_verified",
                  idempotency_key="x1", attrs={"agent": "ghost"})
    ledger.append(P, type="gate_decision", actor="ao@acme.test", actor_kind="human", assurance="human_mfa",
                  idempotency_key="x2", attrs={"agent": "human-ish"})
    ledger.checkpoint()
    cp = CheckpointRef.latest(ledger, P)
    session(ledger, cwd, "late", actor="late@acme.test")
    m = model_of(ledger, checkpoint=cp)
    assert [(i["agent"], i["actor"]) for i in m["identities"]] == [("claude-code", "not sent")]


def test_an_erased_actor_is_shown_as_erased(ledger, signer, seal, tmp_path):
    recs = populate(ledger, tmp_path)
    ledger.erase_actor(recs[6]["actor_ref"])
    doc = issue(ledger, signer, seal, tmp_path)
    m = model_of(ledger, checkpoint=CheckpointRef(**doc.manifest["checkpoint"]))
    erased = ident(m, "unnamed client", "erased")
    assert erased["actor_status"] == "erased" and erased["actor_ref"] == recs[6]["actor_ref"]
    md = doc.files["md"].read_text()
    assert "dave@acme.test" not in md and "### unnamed client as erased" in md
    assert "dave@acme.test" not in agents.render_html(m)
    assert "alice@acme.test" in md


def test_regeneration_after_an_actor_erasure_shows_erased(ledger, signer, seal, tmp_path):
    recs = populate(ledger, tmp_path)
    doc = issue(ledger, signer, seal, tmp_path)
    cp = CheckpointRef(**doc.manifest["checkpoint"])
    assert agents.render_markdown(model_of(ledger, checkpoint=cp)).encode() == doc.files["md"].read_bytes()
    ledger.erase_actor(recs[6]["actor_ref"])
    again = agents.render_markdown(model_of(ledger, checkpoint=cp))
    assert "dave@acme.test" in doc.files["md"].read_text() and "dave@acme.test" not in again


# ── permissions ──────────────────────────────────────────────────────────────


def test_permissions_show_that_agent_credentials_can_only_declare(ledger, tmp_path):
    populate(ledger, tmp_path)
    m = model_of(ledger)
    perms = m["permissions"]
    rows = {c["credential"]: c for c in perms["credentials"]}
    assert set(rows) == set(CREDENTIALS)
    assert [c["credential"] for c in perms["credentials"] if c["agent_held"]] == ["ingest"]
    assert rows["ingest"]["record_types"] == sorted(CREDENTIALS["ingest"].record_types)
    assert rows["ingest"]["assurance"] == perms["agent_assurance"] == "declared"
    assert perms["agent_types"] == sorted(CREDENTIALS["ingest"].record_types)
    for t in ("change", "review", "approval", "merge", "test_run", "gate_decision", "risk_acceptance",
              "document.issued"):
        assert t in perms["agent_cannot_write"]
    assert not set(perms["agent_cannot_write"]) & CREDENTIALS["ingest"].record_types
    md = agents.render_markdown(m)
    assert "**(held by agents)** | declared |" in md
    assert "always at assurance **declared**" in md and "cannot write approval, attestation_signoff" in md


# ── ingest tokens ────────────────────────────────────────────────────────────


def test_token_inventory_lists_labels_and_dates_but_no_secret_material(ledger, signer, seal, tmp_path, store):
    populate(ledger, tmp_path)
    live = store.mint_ingest_token(P, "laptop hooks")
    gone = store.mint_ingest_token(P, "ci runner")
    store.revoke_ingest_token(gone)
    foreign = store.mint_ingest_token("other", "other project's token")
    doc = issue(ledger, signer, seal, tmp_path, store=store)
    snap = json.loads(doc.files["store.json"].read_bytes())
    assert snap["included"] is True and [t["label"] for t in snap["tokens"]] == ["laptop hooks", "ci runner"]
    assert snap["tokens"][0]["revoked"] is None and snap["tokens"][1]["revoked"] is not None
    assert set(snap["tokens"][0]) == {"label", "created", "revoked"}
    assert doc.manifest["checks"] == {"agents": "3", "active_tokens": "1"}
    m = model_of(ledger, store_snapshot=snap, checkpoint=CheckpointRef(**doc.manifest["checkpoint"]))
    rendered = {name: path.read_bytes() for name, path in doc.files.items()}
    rendered["html"] = agents.render_html(m).encode()
    rendered["record"] = json.dumps(doc.record).encode()
    for token in (live, gone, foreign):
        for secret in (token, hash_token(token), token.removeprefix("bpci_")):
            for name, data in rendered.items():
                assert secret.encode() not in data, (name, secret[:8])
    md = doc.files["md"].read_text()
    assert "| laptop hooks |" in md and "| ci runner |" in md and "other project" not in md
    assert agents.STORE_NOTE in md and str(escape(agents.STORE_NOTE)) in agents.render_html(m)


def test_the_store_snapshot_itself_holds_no_secret_material(store):
    token = store.mint_ingest_token(P, "laptop hooks")
    snap = agents.store_snapshot(store, P)
    assert snap["included"] is True and [set(t) for t in snap["tokens"]] == [{"label", "created", "revoked"}]
    text = json.dumps(snap)
    assert token not in text and hash_token(token) not in text


def test_the_cannot_write_list_never_names_a_type_agents_may_write(monkeypatch):
    from bpc.server.trust import Credential

    overlapping = {**CREDENTIALS, "extra": Credential("system", "system", frozenset({"log", "approval"}))}
    monkeypatch.setattr(agents, "CREDENTIALS", overlapping)
    perms = agents.permissions()
    assert "approval" in perms["agent_cannot_write"] and "log" not in perms["agent_cannot_write"]
    assert "extra" in {c["credential"] for c in perms["credentials"]}


def test_without_a_store_the_token_list_is_marked_not_included(ledger, signer, seal, tmp_path):
    populate(ledger, tmp_path)
    doc = issue(ledger, signer, seal, tmp_path)
    assert json.loads(doc.files["store.json"].read_bytes()) == {"included": False, "tokens": []}
    assert doc.manifest["checks"]["active_tokens"] == "not included"
    md = doc.files["md"].read_text()
    assert "Not included: this version was issued without reading" in md and "**Active ingest tokens:** not" in md


def test_a_project_without_tokens_says_so(ledger, signer, seal, tmp_path, store):
    populate(ledger, tmp_path)
    doc = issue(ledger, signer, seal, tmp_path, store=store)
    assert doc.manifest["checks"]["active_tokens"] == "0"
    assert "The project has no ingest tokens." in doc.files["md"].read_text()


def test_regeneration_uses_the_snapshot_the_manifest_covers(ledger, signer, seal, tmp_path, store):
    populate(ledger, tmp_path)
    store.mint_ingest_token(P, "laptop hooks")
    doc = issue(ledger, signer, seal, tmp_path, store=store)
    data = doc.files["store.json"].read_bytes()
    assert doc.manifest["outputs"]["store.json"] == hashlib.sha256(data).hexdigest()
    # The store moves on; the ledger gets later records. Neither changes a regeneration.
    store.mint_ingest_token(P, "new token")
    session(ledger, git_repo(tmp_path, name="work3"), "s9")
    ledger.checkpoint()
    m = model_of(ledger, store_snapshot=agents.load_store_snapshot(data),
                 checkpoint=CheckpointRef(**doc.manifest["checkpoint"]))
    assert agents.render_markdown(m).encode() == doc.files["md"].read_bytes()
    assert agents.render_store(m) == data
    fresh = model_of(ledger, store_snapshot=agents.store_snapshot(store, P))
    assert "new token" in agents.render_markdown(fresh) and "new token" not in doc.files["md"].read_text()


# ── formats, citations, immutability ─────────────────────────────────────────


def test_hostile_names_and_labels_are_inert_and_the_pdf_seals(ledger, signer, seal, tmp_path, store):
    cwd = git_repo(tmp_path)
    send(ledger, {"type": "agent_session", "idempotency_key": "h1",
                  "attrs": {"agent": HOSTILE, "session_id": "h", "model": HOSTILE, "repo": HOSTILE}}, actor=HOSTILE)
    tool(ledger, cwd, "h", f"mcp__ev<i>l__{HOSTILE}")
    store.mint_ingest_token(P, HOSTILE)
    doc = issue(ledger, signer, seal, tmp_path, store=store)
    md = doc.files["md"].read_text()
    assert "<script>" not in md and "<i>" not in md and "\\<script\\>" in md and "\\[l\\]" in md
    m = model_of(ledger, store_snapshot=json.loads(doc.files["store.json"].read_bytes()),
                 checkpoint=CheckpointRef(**doc.manifest["checkpoint"]))
    html = agents.render_html(m)
    assert "<script>" not in html and "&lt;script&gt;" in html and "ev&lt;i&gt;l" in html
    assert validate_seal(doc.files["pdf"].read_bytes(), cert_path=seal.cert_path).ok


def test_citations_resolve_hashes_match_and_cited_records_are_held(ledger, signer, seal, tmp_path):
    populate(ledger, tmp_path)
    doc = issue(ledger, signer, seal, tmp_path)
    md = doc.files["md"].read_text()
    used = set(re.findall(r"\[\^([\w-]+)\](?!:)", md))
    defined = set(re.findall(r"^\[\^([\w-]+)\]:", md, re.M))
    assert used and used <= defined
    for e in doc.manifest["evidence"]:
        assert ledger.get(P, e["seq"])["hash"] == e["hash"] and ledger.is_held(P, e["seq"])
    assert doc.record["attrs"]["stem"] == "agent-inventory"
    assert set(doc.manifest["outputs"]) == {"md", "store.json", "pdf"}


def test_reissue_supersedes(ledger, signer, seal, tmp_path, store):
    populate(ledger, tmp_path)
    v1 = issue(ledger, signer, seal, tmp_path)
    store.mint_ingest_token(P, "laptop hooks")
    log(ledger, "erin@acme.test")
    v2 = issue(ledger, signer, seal, tmp_path, store=store)
    assert (v1.version, v2.version) == (1, 2) and v1.doc_id != v2.doc_id
    assert v2.manifest["supersedes"] == v1.record["attrs"]["manifest_sha256"]
    assert (v1.manifest["checks"], v2.manifest["checks"]) == (
        {"agents": "3", "active_tokens": "not included"}, {"agents": "4", "active_tokens": "1"})


def test_only_the_project_scope_is_accepted(ledger):
    ledger.append(P, type="log", actor=None, actor_kind="agent", assurance="declared", idempotency_key="l",
                  attrs={})
    ledger.checkpoint()
    with pytest.raises(DocumentError, match="subject"):
        agents.build_model(ledger, project=P, subject={"scope": "org"}, checkpoint=CheckpointRef.latest(ledger, P),
                           org_checkpoint=None, org_name="Acme", version=1, supersedes=None)
