"""Ledger: append-only per-project hash chains, salted payloads, erasure, checkpoints."""

import hashlib
import json
import os
import sqlite3
import stat
import threading

import pytest

from bpc.core.ledger import GENESIS, IdempotencyConflict, LedgerError
from bpc.core.record import record_hash
from bpc.core.signing import Keyring, dsse_verify

from .conftest import ORIGIN, append


def _ring(signer):
    ring = Keyring()
    ring.add_anchor(signer.public_key, not_before="2000-01-01T00:00:00.000000Z")
    return ring


def test_first_record_links_to_genesis_and_hash_recomputes(ledger):
    (res,) = append(ledger)
    rec = res.record
    assert rec["seq"] == 1 and rec["prev_hash"] == GENESIS
    body = {k: v for k, v in rec.items() if k != "hash"}
    assert record_hash(body) == rec["hash"]


def test_chain_links_and_projects_are_independent(ledger):
    a = append(ledger, "proj-a", 3)
    b = append(ledger, "proj-b", 2)
    assert [r.record["seq"] for r in a] == [1, 2, 3]
    assert [r.record["seq"] for r in b] == [1, 2]
    assert a[1].record["prev_hash"] == a[0].record["hash"]
    assert b[0].record["prev_hash"] == GENESIS
    assert ledger.projects() == ["proj-a", "proj-b"]


def test_receipt_is_signed_and_names_the_record(ledger, signer):
    (res,) = append(ledger)
    ptype, payload = dsse_verify(res.receipt, _ring(signer), at=res.record["received_ts"])
    assert ptype == "application/vnd.bpc.receipt.v1+json"
    body = json.loads(payload)
    assert body["project"] == "proj-a" and body["seq"] == 1 and body["hash"] == res.record["hash"]


def test_payload_is_salted_and_stored_outside_the_chain(ledger):
    (res,) = append(ledger, payload=b"bob")
    rec = res.record
    assert rec["payload_commit"] != hashlib.sha256(b"bob").hexdigest()
    assert b"bob" not in json.dumps(rec).encode()
    assert ledger.read_payload("proj-a", 1) == b"bob"
    path = ledger.blob_path("proj-a", rec["payload_ref"])
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o400  # read only, and owner only: a payload is evidence


def test_identical_payloads_get_different_commitments(ledger):
    r1, r2 = append(ledger, n=2, payload=b"same")
    assert r1.record["payload_commit"] != r2.record["payload_commit"]


def test_actor_identity_is_not_in_the_chain(ledger):
    (res,) = append(ledger, actor="carol@example.com")
    assert "carol" not in json.dumps(res.record)
    assert ledger.actor_identity(res.record["actor_ref"]) == "carol@example.com"


def test_idempotent_replay_returns_original_and_conflict_raises(ledger):
    first = ledger.append("p", type="log", actor_kind="system", assurance="system", payload=b"x",
                          idempotency_key="k1")
    again = ledger.append("p", type="log", actor_kind="system", assurance="system", payload=b"x",
                          idempotency_key="k1")
    assert again.record == first.record and again.replayed
    with pytest.raises(IdempotencyConflict):
        ledger.append("p", type="log", actor_kind="system", assurance="system", payload=b"y",
                      idempotency_key="k1")
    with pytest.raises(IdempotencyConflict):
        ledger.append("p", type="other", actor_kind="system", assurance="system", payload=b"x",
                      idempotency_key="k1")
    assert ledger.size("p") == 1


def test_sqlite_triggers_block_update_and_delete(ledger, tmp_path):
    append(ledger, n=2)
    ledger.checkpoint()  # row triggers only fire on existing rows, so populate every table
    con = sqlite3.connect(tmp_path / "ledger.sqlite")
    for sql in ("UPDATE ledger SET hash='x' WHERE seq=1", "DELETE FROM ledger WHERE seq=1",
                "UPDATE checkpoints SET root='x'", "DELETE FROM checkpoints",
                "UPDATE global_log SET leaf='x'", "DELETE FROM global_log"):
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            con.execute(sql)


@pytest.mark.parametrize(
    "kw",
    [
        {"type": "Bad Type"},
        {"actor_kind": "robot"},
        {"assurance": "trust-me"},
        {"classification": "secret-ish"},
        {"idempotency_key": ""},
        {"client_ts": "yesterday"},
        {"attrs": {"n": 1.5}},
    ],
)
def test_invalid_inputs_rejected(ledger, kw):
    with pytest.raises((LedgerError, ValueError)):
        append(ledger, **kw)


@pytest.mark.parametrize("project", ["", "../etc", "a/b", "x" * 200, "UPPER"])
def test_project_ids_are_validated(ledger, project):
    with pytest.raises(LedgerError):
        append(ledger, project=project)


def test_erasure_removes_blob_and_appends_permanent_record(ledger):
    append(ledger, n=2, payload=b"personal data")
    er = ledger.erase("proj-a", 1, reason="dsr", legal_basis="GDPR Art. 17")
    assert er.record["type"] == "erasure"
    assert er.record["attrs"] == {"target_seq": 1, "reason": "dsr", "legal_basis": "GDPR Art. 17"}
    assert ledger.read_payload("proj-a", 1) is None
    assert not ledger.blob_path("proj-a", ledger.get("proj-a", 1)["payload_ref"]).exists()
    # erasing twice is a no-op that returns the original erasure record
    assert ledger.erase("proj-a", 1, reason="dsr", legal_basis="GDPR Art. 17").record == er.record


def test_erasure_refused_under_legal_hold(ledger):
    append(ledger)
    ledger.place_hold("proj-a", 1, holder="doc:ssdf:v3", reason="cited by SSDF report v3")
    with pytest.raises(LedgerError, match="legal hold"):
        ledger.erase("proj-a", 1, reason="retention", legal_basis="policy RET-1")
    ledger.release_hold("proj-a", 1, holder="doc:ssdf:v3")
    ledger.erase("proj-a", 1, reason="retention", legal_basis="policy RET-1")


def test_erase_actor_forgets_identity(ledger):
    (res,) = append(ledger, actor="dave@example.com")
    ledger.erase_actor(res.record["actor_ref"])
    assert ledger.actor_identity(res.record["actor_ref"]) is None


def test_received_ts_never_goes_backwards(ledger, monkeypatch):
    import bpc.core.ledger as mod

    append(ledger)
    monkeypatch.setattr(mod, "utc_now", lambda: "2001-01-01T00:00:00.000000Z")
    (res,) = append(ledger, tag="later")
    assert res.record["received_ts"] >= ledger.get("proj-a", 1)["received_ts"]


def test_checkpoint_signs_each_project_and_the_global_log(ledger, signer):
    append(ledger, "proj-a", 3)
    append(ledger, "proj-b", 1)
    made = ledger.checkpoint()
    kinds = sorted((c.kind, c.project, c.size) for c in made)
    assert kinds == [("global", None, 2), ("project", "proj-a", 3), ("project", "proj-b", 1)]
    # nothing new → no new checkpoints
    assert ledger.checkpoint() == []
    append(ledger, "proj-a", 1, tag="more")
    again = ledger.checkpoint()
    assert sorted((c.kind, c.project, c.size) for c in again) == [("global", None, 3), ("project", "proj-a", 4)]
    assert all(c.note.startswith(ORIGIN) for c in again)


def test_concurrent_appends_produce_contiguous_chains(tmp_path, signer):
    from bpc.core.ledger import Ledger

    path, blobs = tmp_path / "l.sqlite", tmp_path / "b"
    Ledger(path, blobs, signer=signer, origin=ORIGIN)
    errors = []

    def worker(t):
        lg = Ledger(path, blobs, signer=signer, origin=ORIGIN)
        try:
            for i in range(50):
                lg.append(f"proj-{t % 5}", type="log", actor_kind="system", assurance="system",
                          payload=f"{t}-{i}".encode(), idempotency_key=f"{t}-{i}")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(20)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert not errors
    lg = Ledger(path, blobs, signer=signer, origin=ORIGIN)
    total = 0
    for p in lg.projects():
        recs = list(lg.records(p))
        assert [r["seq"] for r in recs] == list(range(1, len(recs) + 1))
        for prev, cur in zip(recs, recs[1:]):
            assert cur["prev_hash"] == prev["hash"]
        total += len(recs)
    assert total == 1000
