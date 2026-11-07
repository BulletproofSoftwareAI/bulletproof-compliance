"""Forgeries that keep every hash consistent, so only the deeper checks can catch them.

Each test here exists because mutation testing showed a check that no simpler
tamper test exercised: the attacker rewrites records *and* recomputes the hash
chain, which defeats the per-record hash and link checks.
"""

import hashlib
import json

import pytest

from bpc.core.bundle import export_bundle
from bpc.core.canonical import canonical_bytes
from bpc.core.merkle import leaf_hash, root_hash, verify_inclusion
from bpc.core.note import Checkpoint, NoteError, note_key_hash, open_checkpoint, sign_checkpoint
from bpc.core.record import GENESIS, record_hash
from bpc.core.signing import Keyring, KeyringError, generate_signer, rotation_statement
from bpc.core.verify import verify_bundle

from .conftest import append


def rechain(path, edit):
    """Apply edit(records) to a records file, then recompute every hash and link."""
    recs = [json.loads(x) for x in path.read_bytes().splitlines()]
    edit(recs)
    prev = GENESIS
    for r in recs:
        r["prev_hash"] = prev
        body = {k: v for k, v in r.items() if k != "hash"}
        r["hash"] = record_hash(body)
        prev = r["hash"]
    path.write_bytes(b"".join(canonical_bytes(r) + b"\n" for r in recs))


@pytest.fixture
def b(ledger, signer, tmp_path):
    append(ledger, "proj-a", 3)
    append(ledger, "proj-a", 1, payload=None)
    ledger.checkpoint()
    return export_bundle(ledger, tmp_path / "b"), signer


def run(b):
    bundle, signer = b
    return verify_bundle(bundle, anchor_public_key=signer.public_key).codes()


def test_record_hash_golden_vector():
    # The record hash is sha256("bpc.record.v1" NUL || canonical JSON). Pin it so a
    # change to the domain prefix or encoding cannot pass unnoticed.
    body = {"a": 1, "b": "x"}
    assert record_hash(body) == hashlib.sha256(b'bpc.record.v1\x00{"a":1,"b":"x"}').hexdigest()


def test_inclusion_rejects_proof_for_a_smaller_tree():
    # A one-leaf root is that leaf; claiming it as leaf 0 of a two-leaf tree with
    # an empty proof must fail (the sn == 0 check).
    leaf = leaf_hash(b"only")
    assert not verify_inclusion(leaf, 0, 2, [], root_hash([leaf]))
    assert verify_inclusion(leaf, 0, 1, [], root_hash([leaf]))


def test_rotation_without_the_outgoing_keys_signature_is_rejected():
    old, new = generate_signer(), generate_signer()
    ring = Keyring()
    ring.add_anchor(old.public_key, not_before="2026-01-01T00:00:00.000000Z")
    stmt = rotation_statement(old, new, effective_at="2026-05-01T00:00:00.000000Z")
    stmt["signatures"] = [s for s in stmt["signatures"] if s["keyid"] == new.kid]
    with pytest.raises(KeyringError, match="outgoing"):
        ring.apply_rotation(stmt)


def test_note_signature_line_must_carry_the_expected_name():
    s = generate_signer()
    ring = Keyring()
    ring.add_anchor(s.public_key, not_before="2026-01-01T00:00:00.000000Z")
    cp = Checkpoint(origin="o", size=1, root=b"\x00" * 32, extensions=["time 2026-06-01T00:00:00.000000Z"])
    note = sign_checkpoint(cp, s, name="expected")
    relabelled = note.replace("— expected ", "— someone-else ")
    with pytest.raises(NoteError):
        open_checkpoint(relabelled, ring, name="expected")
    assert note_key_hash("expected", s.public_key) != note_key_hash("someone-else", s.public_key)


def test_rechained_history_is_caught_by_the_checkpoint_root(b):
    rechain(b[0] / "records/proj-a.jsonl", lambda rs: rs[0]["attrs"].update({"forged": "yes"}))
    assert run(b) == {"checkpoint_root_mismatch"}


def test_rechained_time_regression(b):
    def backdate(rs):
        rs[2]["received_ts"] = "2000-01-01T00:00:00.000000Z"

    rechain(b[0] / "records/proj-a.jsonl", backdate)
    assert "time_regression" in run(b)


def test_erasure_of_a_later_record_is_invalid(b):
    def forge(rs):
        rs.append({**rs[-1], "seq": 5, "type": "erasure", "payload_commit": None, "payload_ref": None,
                   "idempotency_key": "erasure:9", "attrs": {"target_seq": 9, "reason": "r", "legal_basis": "b"}})
        rs.append({**rs[-1], "seq": 6, "idempotency_key": "erasure:6", "attrs": {"target_seq": 6}})

    rechain(b[0] / "records/proj-a.jsonl", forge)
    assert "erasure_invalid" in run(b)


def test_erasure_of_a_payloadless_record_is_invalid(b):
    def forge(rs):
        rs.append({**rs[-1], "seq": 5, "type": "erasure", "idempotency_key": "erasure:4",
                   "attrs": {"target_seq": 4, "reason": "r", "legal_basis": "b"}})

    rechain(b[0] / "records/proj-a.jsonl", forge)
    assert "erasure_invalid" in run(b)


def test_project_checkpoint_missing_from_the_global_log(b):
    path = b[0] / "global_log.jsonl"
    entries = [json.loads(x) for x in path.read_bytes().splitlines()]
    entries[0]["time"] = "2000-01-01T00:00:00.000000Z"
    path.write_bytes(b"".join(canonical_bytes(e) + b"\n" for e in entries))
    assert {"checkpoint_unlogged", "global_root_mismatch", "global_entry_orphan"} <= run(b)
