"""Regression tests for hostile inputs, set H (forged erasures, bundle flags, project ids, crashes).

H1  a forged, unanchored erasure record hid the deletion of a witnessed payload
H2  flipping bundle.json payloads_included to false switched off payload checks
H3  a project id with a trailing newline passed validation and broke other
    projects' verification
H4  hostile bundle input crashed the verifier
H5  append(type="erasure") skipped the legal-hold check
"""

import json

import pytest

from bpc.core.bundle import export_bundle
from bpc.core.ledger import LedgerError
from bpc.core.verify import verify_bundle

from .conftest import append
from .test_verify_forgery import rechain


@pytest.fixture
def w(ledger, signer, tmp_path):
    receipts = [r.receipt for r in append(ledger, "proj-a", 3)]
    cps = ledger.checkpoint()
    witness = next(c.note for c in cps if c.kind == "global")
    return {"ledger": ledger, "signer": signer, "witness": witness, "receipts": receipts,
            "bundle": export_bundle(ledger, tmp_path / "b"), "tmp": tmp_path}


def run(w, **kw):
    args = {"anchor_public_key": w["signer"].public_key, "witness_note": w["witness"], "receipts": w["receipts"]}
    return verify_bundle(w["bundle"], **{**args, **kw})


def _blob_of(w, seq):
    rec = json.loads((w["bundle"] / "records/proj-a.jsonl").read_bytes().splitlines()[seq - 1])
    return w["bundle"] / "blobs/proj-a" / rec["payload_ref"]


def test_h1_unanchored_erasure_cannot_excuse_a_deleted_payload(w):
    _blob_of(w, 1).unlink()

    def forge(rs):
        rs.append({**rs[-1], "seq": len(rs) + 1, "type": "erasure", "payload_commit": None, "payload_ref": None,
                   "idempotency_key": "erasure:1", "attrs": {"target_seq": 1, "reason": "r", "legal_basis": "b"}})

    rechain(w["bundle"] / "records/proj-a.jsonl", forge)
    rep = run(w, strict=False)
    assert "payload_missing" in rep.codes()
    assert "unanchored_tail" in {f.code for f in rep.warnings}
    assert {"payload_missing", "unanchored_tail"} <= run(w).codes()


def test_h2_payloads_present_are_checked_whatever_bundle_json_claims(w):
    blob = _blob_of(w, 2)
    data = bytearray(blob.read_bytes())
    data[-1] ^= 1
    blob.chmod(0o644)
    blob.write_bytes(bytes(data))
    meta = json.loads((w["bundle"] / "bundle.json").read_text())
    meta["payloads_included"] = False
    (w["bundle"] / "bundle.json").write_text(json.dumps(meta))
    assert {"payload_mismatch", "payloads_not_included"} <= run(w).codes()
    rep = run(w, allow_missing_payloads=True)
    assert rep.codes() == {"payload_mismatch"}  # payloads present are checked even when "not included"


def test_h2_bundle_without_payloads_says_so(w):
    out = export_bundle(w["ledger"], w["tmp"] / "nopayload", include_payloads=False)
    rep = verify_bundle(out, anchor_public_key=w["signer"].public_key, witness_note=w["witness"])
    assert rep.codes() == {"payloads_not_included"}
    rep = verify_bundle(out, anchor_public_key=w["signer"].public_key, witness_note=w["witness"],
                        allow_missing_payloads=True)
    assert rep.ok and "payloads_not_checked" in {f.code for f in rep.warnings}


@pytest.mark.parametrize("bad", ["evil\n", "proj\n", "a\r", "x\n\n"])
def test_h3_project_ids_with_trailing_newlines_are_rejected(ledger, bad):
    with pytest.raises(LedgerError):
        append(ledger, project=bad)


def test_h3_other_record_fields_use_full_matches(w):
    def forge(rs):
        rs[0]["type"] = "agent_action\n"

    rechain(w["bundle"] / "records/proj-a.jsonl", forge)
    assert "malformed" in run(w).codes()


def _meta(w, mutate):
    m = w["bundle"] / "bundle.json"
    meta = json.loads(m.read_bytes())
    mutate(meta)
    m.write_text(json.dumps(meta))


def _replace_first(w, name, old, new):
    p = w["bundle"] / name
    ls = p.read_bytes().splitlines()
    ls[0] = ls[0].replace(old, new)
    p.write_bytes(b"\n".join(ls) + b"\n")


H4 = {
    "bundle_json_is_list": lambda w: (w["bundle"] / "bundle.json").write_text("[]"),
    "bundle_json_deep": lambda w: (w["bundle"] / "bundle.json").write_text("[" * 100000 + "]" * 100000),
    "projects_is_int": lambda w: _meta(w, lambda m: m.__setitem__("projects", 5)),
    "anchor_is_string": lambda w: _meta(w, lambda m: m.__setitem__("anchor", "x")),
    "record_deep_json": lambda w: (w["bundle"] / "records/proj-a.jsonl").write_bytes(b"[" * 100000 + b"]" * 100000),
    "record_actor_kind_list": lambda w: _replace_first(w, "records/proj-a.jsonl", b'"actor_kind":"agent"',
                                                       b'"actor_kind":[]'),
    "global_entry_is_int": lambda w: (w["bundle"] / "global_log.jsonl").write_bytes(b"5\n"),
    "checkpoint_note_is_int": lambda w: (w["bundle"] / "checkpoints.jsonl").write_bytes(b'{"kind":"project","note":1}\n'),
    "checkpoint_project_is_list": lambda w: _replace_first(w, "checkpoints.jsonl", b'"project":"proj-a"',
                                                           b'"project":[]'),
    "key_event_deep": lambda w: (w["bundle"] / "key_events.jsonl").write_bytes(b"[" * 100000 + b"]" * 100000 + b"\n"),
}


@pytest.mark.parametrize("name", sorted(H4))
def test_h4_hostile_input_is_reported_not_raised(w, name):
    H4[name](w)
    rep = run(w)  # must not raise
    assert not rep.ok
    assert "verifier_internal" not in rep.codes(), rep.errors  # handled specifically, not by the last-resort guard


def test_h4_last_resort_guard_fails_closed(w, monkeypatch):
    import bpc.core.verify as mod

    monkeypatch.setattr(mod, "_witness", lambda *a: 1 / 0)
    assert run(w).codes() == {"verifier_internal"}


def test_h5_erasure_of_held_record_is_refused_and_detected(w):
    lg = w["ledger"]
    lg.place_hold("proj-a", 1, holder="doc:ssdf:v1", reason="cited by SSDF report")
    with pytest.raises(LedgerError, match="legal hold"):
        lg.erase("proj-a", 1, reason="retention", legal_basis="RET-1")
    with pytest.raises(LedgerError, match="written only by the ledger"):
        lg.append("proj-a", type="erasure", actor_kind="system", assurance="system", idempotency_key="erasure:1",
                  attrs={"target_seq": 1, "reason": "x", "legal_basis": "y"})
    # Someone with direct access forges the erasure anyway: the verifier sees the hold.
    out = export_bundle(lg, w["tmp"] / "held")

    def forge(rs):
        rs.append({**rs[-1], "seq": len(rs) + 1, "type": "erasure", "payload_commit": None, "payload_ref": None,
                   "idempotency_key": "erasure:1", "attrs": {"target_seq": 1, "reason": "x", "legal_basis": "y"}})

    rechain(out / "records/proj-a.jsonl", forge)
    rep = verify_bundle(out, anchor_public_key=w["signer"].public_key)
    assert "erasure_under_hold" in rep.codes()


def test_h5_hold_release_then_erasure_is_fine(w):
    lg = w["ledger"]
    lg.place_hold("proj-a", 2, holder="h", reason="r")
    lg.release_hold("proj-a", 2, holder="h")
    lg.erase("proj-a", 2, reason="retention", legal_basis="RET-1")
    out = export_bundle(lg, w["tmp"] / "released")
    rep = verify_bundle(out, anchor_public_key=w["signer"].public_key, receipts=w["receipts"])
    assert rep.ok, rep.errors


def test_h1b_forged_unanchored_record_fails_by_default(w):
    def forge(rs):
        rs.append({**rs[-1], "seq": len(rs) + 1, "type": "approval", "assurance": "platform_verified",
                   "payload_commit": None, "payload_ref": None, "idempotency_key": "forged-approval"})

    rechain(w["bundle"] / "records/proj-a.jsonl", forge)
    assert run(w).codes() == {"unanchored_tail"}
    assert run(w, strict=False).ok
