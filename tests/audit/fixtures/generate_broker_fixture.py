"""Generates broker_export.jsonl and broker_node.txt with the broker's own Ledger and SigningKey.

usage: python generate_broker_fixture.py <out dir>   (with bulletproof-authz-broker installed)
"""
import json
import sys
from pathlib import Path

from aab.crypto import SigningKey
from aab.ledger import Ledger

out = Path(sys.argv[1])
key = SigningKey.generate()
ledger = Ledger(out / "broker-ledger.db", key)
BUILD = "c0ffee00-0000-4000-8000-00000000b11d"


def decision(instance, decision, verb, reason, ts, build=None):
    ctx = {"reach": None, "amount": None, "currency": None, "requested_at": None, "approval_id": None,
           "derived_from": None, "tainted": None}
    if build:
        ctx["build_id"] = build
    return {
        "ts": ts,
        "principal": {"agent_class": "conductor-dev", "agent_version": "sha256:" + "1" * 64,
                      "agent_instance": instance, "identity": {"scheme": "did", "subject": key.did, "verified": True}},
        "delegation_chain": [], "delegation_nodes": None, "surface": "a2a",
        "action": {"capability": "repo.write", "verb": verb},
        "resource": {"id": "repo:example/app", "classification": "internal"},
        "context": ctx, "intent": None, "decision": decision, "reason": reason, "failed_axis": None,
        "failed_link": None, "detail": None, "would_be": None, "obligations": [], "policy_version": "p-1",
        "mode": "enforce", "human_actor": None, "escalation_id": None, "request_digest": "sha256:" + "2" * 64,
        "pep": "a2a-gateway",
    }


ledger.append("decision", decision(BUILD, "allow", "push", "within grant", "2026-12-11T06:34:01.400Z"))
ledger.append("decision", decision("someone-else", "allow", "push", "within grant", "2026-12-11T06:34:01.450Z"))
ledger.append("control", {"ts": "2026-12-11T06:34:01.500Z", "action": "mode", "mode": "enforce"})
ledger.append("decision", decision("agent-7", "deny", "delete", "outside grant", "2026-12-11T06:34:01.600Z",
                                   build=BUILD))
with open(out / "broker_export.jsonl", "w", encoding="utf-8") as fh:
    for rec in ledger.iter_all():
        fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
(out / "broker_node.txt").write_text(key.did + "\n")
print("verify:", ledger.verify())
