"""A build as each tool records it, for bp-audit to read back.

One build (BUILD, a conductor run) with one Claude Code session (S1), plus another
session (OTHER) in every trail that must never leak into S1's timeline. The broker
export and memory proofs were made by those tools' own code (fixtures/generate_*);
the others are written here in the shape each tool writes, with the source line it
comes from next to it.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from bpc.client.hooks import record_for
from bpc.core.bundle import export_bundle
from bpc.core.ledger import Ledger
from bpc.core.signing import b64url, generate_signer

FIXTURES = Path(__file__).parent / "fixtures"
BUILD = "c0ffee00-0000-4000-8000-00000000b11d"
S1 = "4f1c2a9e-1111-4aaa-8bbb-000000000001"
OTHER = "9a9a9a9a-2222-4ccc-8ddd-000000000009"
T = "2026-12-11T06:34:"

# governance/lib/audit_bus.py:630-653 (bulletproof-governance-plugin), verbatim.
GOVERNANCE_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    timestamp TEXT NOT NULL,
    audit_session_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    manifest_id TEXT,
    manifest_version TEXT,
    manifest_hash TEXT,
    trust_level INTEGER,
    data_classification TEXT,
    autonomy_depth_remaining INTEGER,
    tool_name TEXT,
    task_id TEXT,
    target_agent_id TEXT,
    context_hash TEXT,
    detail TEXT,
    outcome TEXT,
    human_user_id TEXT NOT NULL DEFAULT 'system',
    responsible_person TEXT,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    mfa_method TEXT,
    mfa_timestamp TEXT
);
"""

# packages/mcp-server/src/guardrail-proofs.ts:194-209 (bulletproof-memory), verbatim.
MEMORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS guardrail_proofs (
  id                TEXT PRIMARY KEY,
  operation_id      TEXT NOT NULL,
  h1                TEXT NOT NULL,
  h2                TEXT NOT NULL,
  signature         TEXT NOT NULL,
  policy_version    TEXT NOT NULL,
  operation_request TEXT NOT NULL,
  hook_log          TEXT NOT NULL,
  policy_decision   TEXT NOT NULL CHECK(policy_decision IN ('ALLOW','DENY','WARN')),
  timestamp         TEXT NOT NULL,
  merkle_batch_id   TEXT,
  merkle_leaf_index INTEGER,
  rekor_entry_uuid  TEXT,
  prev_hash         TEXT
);
"""


def _compliance(tmp: Path, signer) -> Path:
    """Records exactly as `bpc hook` builds them (record_for), sent with a client_ts."""
    lg = Ledger(tmp / "ledger.sqlite", tmp / "blobs", signer=signer, origin="bpc.test/acme")

    def hook(event: str, data: dict, ts: str | None) -> None:
        body = record_for(event, {"cwd": str(tmp), **data})
        lg.append("app", type=body["type"], actor_kind="agent", assurance="declared",
                  idempotency_key=body["idempotency_key"], attrs=body["attrs"], client_ts=ts)

    hook("session-start", {"session_id": S1, "model": {"id": "claude-test"}, "source": "startup"}, T + "00.100000Z")
    hook("session-start", {"session_id": OTHER, "source": "startup"}, T + "00.200000Z")
    hook("post-tool-use", {"session_id": S1, "tool_name": "Bash", "tool_use_id": "toolu_01",
                           "tool_input": {"command": "pytest -q"}}, T + "01.000000Z")
    hook("post-tool-use", {"session_id": OTHER, "tool_name": "Read", "tool_use_id": "toolu_99",
                           "tool_input": {"file_path": str(tmp / "secret.txt")}}, T + "01.100000Z")
    hook("stop", {"session_id": S1}, T + "04.000000Z")
    lg.checkpoint()
    try:
        return export_bundle(lg, tmp / "bundle")
    finally:
        lg.close()  # so its -wal/-shm files are gone before any test lists the directory


def _governance(path: Path) -> Path:
    con = sqlite3.connect(path)
    con.executescript(GOVERNANCE_SCHEMA)
    rows = [  # the columns AuditBus._insert_event writes (audit_bus.py:965-1005)
        ("e1", T + "00.500000+00:00", S1, "policy_check", "conductor", "Bash", "allow", None),
        ("e2", T + "00.550000+00:00", OTHER, "policy_deny", "conductor", "Bash", "deny", '{"rule": "x"}'),
        ("e3", T + "01.750000+00:00", S1, "policy_deny", "conductor", "Write", "deny",
         '{"rule": "no writes to .env"}'),
    ]
    con.executemany("INSERT INTO audit_events (event_id, timestamp, audit_session_id, event_type, agent_id, "
                    "tool_name, outcome, detail) VALUES (?,?,?,?,?,?,?,?)", rows)
    con.commit()
    con.close()
    return path


def _validation_gate(d: Path) -> Path:
    d.mkdir()
    # completion_claim_gate.py:2680-2687: <ts>_<session[:8]>.json
    for ts, sid, verdict, reason in (("20261211T063402Z", S1, "FAIL", "tests were not run"),
                                     ("20261211T063402Z", OTHER, "PASS", "evidence shown")):
        (d / f"{ts}_{sid[:8]}.json").write_text(json.dumps({
            "timestamp": ts, "session_id": sid, "claim_excerpt": "All done, everything passes.",
            "verdict": {"verdict": verdict, "reason": reason, "backend": "claude"}}, indent=2))
    return d


def _kernel(path: Path) -> Path:
    # audit_emitter.py:299-311 build_event_record, appended one per line by emit_file (424-433).
    def rec(ts, etype, payload, sid=BUILD):
        return {"timestamp": ts, "event_type": etype, "severity": "info", "source": "conductor-kernel",
                "source_host": "build-host", "audit_session_id": sid, "schema_version": "1.0", "payload": payload}
    lines = [
        rec(T + "01.700000+00:00", "gate_block", {"project": "app", "gate": "tests", "reason": "2 failing"}),
        rec(T + "01.710000+00:00", "gate_pass", {"project": "other"}, sid="another-run"),
        rec(T + "03.000000+00:00", "phase_transition",
            {"project": "app", "from_phase": 4, "to_phase": 5, "phase_name": "Review"}),
    ]
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))
    return path


def _event_router(path: Path) -> Path:
    # GET /events (app/main.py:937-966): routing_log rows (main.py:163-175).
    def row(i, cid, cat, typ, payload, ts):
        return {"id": i, "event_id": f"ev-{i}", "correlation_id": cid, "category": cat, "type": typ,
                "matched_rules": "[]", "consumers_targeted": "[]", "delivery_status": "delivered",
                "routing_latency_ms": 1.25, "timestamp": ts, "payload_json": json.dumps(payload)}
    rows = [
        row(2, OTHER, "agent", "dispatch", {"tool_name": "Read", "session_id": OTHER}, T + "00.650000+00:00"),
        row(1, S1, "agent", "dispatch", {"tool_name": "Bash", "session_id": S1}, T + "00.700000+00:00"),
    ]
    path.write_text(json.dumps({"events": rows, "count": len(rows)}))
    return path


def _transcript(path: Path, sid: str = S1) -> Path:
    def entry(n, typ, ts, **kw):
        return {"type": typ, "uuid": f"u{n}", "parentUuid": None, "sessionId": sid, "timestamp": ts, **kw}
    lines = [
        entry(1, "user", T + "00.000Z", origin={"kind": "human"},
              message={"role": "user", "content": "Add input validation to the signup form"}),
        entry(2, "assistant", T + "00.600Z", message={"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_01", "name": "Bash", "input": {"command": "pytest -q"}}]}),
        entry(3, "user", T + "00.900Z", message={"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_01", "content": "3 passed", "is_error": False}]}),
        entry(4, "user", T + "01.050Z", origin={"kind": "task-notification"}, isMeta=True,
              message={"role": "user", "content": "<task-notification>agent finished</task-notification>"}),
        entry(5, "user", T + "01.060Z", isMeta=True,
              message={"role": "user", "content": "Stop hook feedback:\nnot a prompt"}),
        entry(6, "assistant", T + "01.790Z", message={"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_02", "name": "Bash", "input": {"command": "rm -rf build"}}]}),
        entry(7, "user", T + "01.800Z", message={"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_02", "is_error": True,
             "content": "<tool_use_error>PreToolUse:Bash hook error: CONFIRM — irreversible destructive action."
                        "\n\nDetected: recursive force delete</tool_use_error>"}]}),
        entry(8, "system", T + "02.500Z", subtype="stop_hook_summary", hookErrors=["COMPLETION-CLAIM GATE refused"
              " this turn's done-claim.\nmore"], preventedContinuation=False),
    ]
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))
    return path


def _memory(path: Path) -> tuple[Path, str]:
    data = json.loads((FIXTURES / "memory_proofs.json").read_text())
    con = sqlite3.connect(path)
    con.executescript(MEMORY_SCHEMA)
    cols = ["id", "operation_id", "h1", "h2", "signature", "policy_version", "operation_request", "hook_log",
            "policy_decision", "timestamp", "merkle_batch_id", "merkle_leaf_index", "rekor_entry_uuid", "prev_hash"]
    con.executemany(f"INSERT INTO guardrail_proofs ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                    [tuple(r[c] for c in cols) for r in data["rows"]])
    con.commit()
    con.close()
    return path, data["public_key"]


def _out_dir(tmp: Path) -> Path:
    """Exports go beside, never among, the trails: bp-audit refuses a trail directory."""
    out = tmp / "out"
    out.mkdir()
    return out


@pytest.fixture
def world(tmp_path):
    signer = generate_signer()
    memory_db, memory_key = _memory(tmp_path / "proofs.db")
    return {
        "tmp": tmp_path,
        "out": _out_dir(tmp_path),
        "compliance": _compliance(tmp_path, signer),
        "compliance_anchor": b64url(signer.public_key),
        "broker": FIXTURES / "broker_export.jsonl",
        "broker_key": (FIXTURES / "broker_node.txt").read_text().strip(),
        "governance": _governance(tmp_path / "audit.db"),
        "validation_gate": _validation_gate(tmp_path / "completion"),
        "kernel": _kernel(tmp_path / "kernel-audit.jsonl"),
        "event_router": _event_router(tmp_path / "events.json"),
        "transcript": _transcript(tmp_path / f"{S1}.jsonl"),
        "memory": memory_db,
        "memory_key": memory_key,
    }


def all_sources_args(w) -> list[str]:
    return ["--compliance", str(w["compliance"]), f"--compliance-anchor={w['compliance_anchor']}",
            "--broker", str(w["broker"]), "--broker-key", w["broker_key"],
            "--governance", str(w["governance"]), "--validation-gate", str(w["validation_gate"]),
            "--kernel", str(w["kernel"]), "--event-router", str(w["event_router"]),
            "--transcript", str(w["transcript"]), "--memory", str(w["memory"]), f"--memory-key={w['memory_key']}"]
