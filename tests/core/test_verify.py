"""Tamper suite: every way of altering a ledger must be caught by the offline verifier."""

import json
import shutil
import sqlite3

import pytest

from bpc import dossier
from bpc.core.bundle import export_bundle
from bpc.core.ledger import Ledger
from bpc.core.signing import Keyring, dsse_sign, generate_signer
from bpc.core.timefmt import check_ts
from bpc.core.verify import verify_bundle
from bpc.server.portal_audit import period_ts

from .conftest import ORIGIN, append


@pytest.fixture
def world(tmp_path, signer):
    lg = Ledger(tmp_path / "l.sqlite", tmp_path / "blobs", signer=signer, origin=ORIGIN)
    receipts = [r.receipt for r in append(lg, "proj-a", 4)]
    receipts += [r.receipt for r in append(lg, "proj-b", 2)]
    lg.erase("proj-a", 2, reason="dsr", legal_basis="GDPR Art. 17")
    lg.checkpoint()
    receipts += [r.receipt for r in append(lg, "proj-a", 2, tag="second")]
    cps = lg.checkpoint()
    witness = next(c.note for c in cps if c.kind == "global")
    out = export_bundle(lg, tmp_path / "bundle")
    return {"ledger": lg, "bundle": out, "signer": signer, "witness": witness, "receipts": receipts,
            "tmp": tmp_path}


def check(w, bundle=None, **kw):
    args = {"anchor_public_key": w["signer"].public_key, "witness_note": w["witness"], "receipts": w["receipts"]}
    args.update(kw)
    return verify_bundle(bundle or w["bundle"], **args)


def lines(path):
    return path.read_bytes().split(b"\n")[:-1]


def write_lines(path, ls):
    path.write_bytes(b"".join(ln + b"\n" for ln in ls))


def test_clean_bundle_verifies_with_no_warnings(world):
    rep = check(world)
    assert rep.ok, rep.errors
    assert rep.warnings == []
    assert rep.stats["records"] == 6 + 2 + 1  # 6 proj-a appends + erasure, 2 proj-b


FULL_WIDTH = "\uff12\uff10\uff10\uff10-01-01T00:00:00.000000Z"


def test_a_record_stored_with_a_time_in_other_digits_still_verifies(world, monkeypatch):
    """The ledger took any Unicode digit up to 0.4.1."""
    lg = world["ledger"]
    monkeypatch.setattr("bpc.core.ledger.check_ts", lambda value, *_: value)
    old = lg.append("proj-a", type="log", actor_kind="human", assurance="declared", idempotency_key="w", client_ts=FULL_WIDTH)
    assert old.record["client_ts"] == FULL_WIDTH
    witness = next(c.note for c in lg.checkpoint() if c.kind == "global")
    rep = check(world, bundle=export_bundle(lg, world["tmp"] / "later"), witness_note=witness)
    assert rep.ok, rep.errors


def test_a_key_or_dossier_time_in_other_digits_is_still_read_but_no_longer_written(signer):
    assert Keyring().add_anchor(signer.public_key, not_before=FULL_WIDTH).not_before == FULL_WIDTH
    manifest = {"format": dossier.FORMAT, "created_at": FULL_WIDTH, "build_id": "b", "files": {}}
    assert "created_at" not in str(dossier._check_manifest(manifest))
    with pytest.raises(ValueError, match="created_at"):
        check_ts(FULL_WIDTH, "created_at")
    assert period_ts(FULL_WIDTH) is None and period_ts("2000-01-01") == "2000-01-01T00:00:00.000000Z"


def test_tar_bundle_verifies(world):
    tar = export_bundle(world["ledger"], world["tmp"] / "b.tar")
    assert check(world, bundle=tar).ok


def test_requires_a_pinned_anchor(world):
    assert check(world, anchor_public_key=None).codes() == {"no_trust_anchor"}
    assert check(world, anchor_public_key=generate_signer().public_key).codes() == {"anchor_mismatch"}
    rep = check(world, anchor_public_key=None, trust_bundle_anchor=True)
    assert rep.ok and "anchor_from_bundle" in {w.code for w in rep.warnings}


def test_missing_witness_is_warned(world):
    rep = check(world, witness_note=None)
    assert rep.ok and "no_witness" in {w.code for w in rep.warnings}


def test_edited_record_field(world):
    f = world["bundle"] / "records/proj-a.jsonl"
    ls = lines(f)
    ls[0] = ls[0].replace(b'"type":"agent_action"', b'"type":"agent_actiom"')
    write_lines(f, ls)
    assert "hash_mismatch" in check(world).codes()


def test_flipped_byte_in_payload_blob(world):
    rec = json.loads(lines(world["bundle"] / "records/proj-a.jsonl")[0])
    blob = world["bundle"] / "blobs/proj-a" / rec["payload_ref"]
    data = bytearray(blob.read_bytes())
    data[-1] ^= 1
    blob.chmod(0o644)
    blob.write_bytes(bytes(data))
    assert check(world).codes() == {"payload_mismatch"}


def test_deleted_blob_without_erasure_record(world):
    rec = json.loads(lines(world["bundle"] / "records/proj-a.jsonl")[0])
    (world["bundle"] / "blobs/proj-a" / rec["payload_ref"]).unlink()
    assert check(world).codes() == {"payload_missing"}


def test_lawful_erasure_still_verifies(world):
    # proj-a#2 was erased in the fixture; its blob is gone and that is fine.
    rec = json.loads(lines(world["bundle"] / "records/proj-a.jsonl")[1])
    assert not (world["bundle"] / "blobs/proj-a" / rec["payload_ref"]).exists()
    assert check(world).ok


def test_deleted_middle_record(world):
    f = world["bundle"] / "records/proj-a.jsonl"
    ls = lines(f)
    del ls[2]
    write_lines(f, ls)
    assert {"sequence", "broken_link", "checkpoint_root_mismatch"} <= check(world).codes()


def test_truncated_tail(world):
    f = world["bundle"] / "records/proj-a.jsonl"
    write_lines(f, lines(f)[:-2])
    codes = check(world).codes()
    assert {"checkpoint_beyond_records", "receipt_record_missing"} <= codes


def test_truncated_tail_after_last_checkpoint_caught_by_receipts_only(world):
    lg = world["ledger"]
    world["receipts"] += [r.receipt for r in append(lg, "proj-b", 1, tag="unanchored")]
    out = export_bundle(lg, world["tmp"] / "b2", checkpoint_first=False)
    f = out / "records/proj-b.jsonl"
    write_lines(f, lines(f)[:-1])
    assert check(world, bundle=out, receipts=None, strict=False).ok  # nothing else can see it
    assert check(world, bundle=out, strict=False).codes() == {"receipt_record_missing"}


def test_reordered_records(world):
    f = world["bundle"] / "records/proj-a.jsonl"
    ls = lines(f)
    ls[0], ls[1] = ls[1], ls[0]
    write_lines(f, ls)
    assert {"sequence", "broken_link"} <= check(world).codes()


def test_duplicated_last_record(world):
    # The CVE-2012-2459 shape: repeating the last leaf must change, not preserve, the result.
    f = world["bundle"] / "records/proj-b.jsonl"
    ls = lines(f)
    write_lines(f, ls + [ls[-1]])
    assert {"sequence", "broken_link", "duplicate_idempotency_key"} <= check(world).codes()


def test_noncanonical_record_bytes(world):
    f = world["bundle"] / "records/proj-b.jsonl"
    ls = lines(f)
    ls[0] = json.dumps(json.loads(ls[0]), indent=1).replace("\n", "").encode()
    write_lines(f, ls)
    assert check(world).codes() == {"noncanonical"}


def test_flipped_checkpoint_signature(world):
    f = world["bundle"] / "checkpoints.jsonl"
    ls = lines(f)
    row = json.loads(ls[0])
    note = row["note"]
    i = note.rindex(" ") + 10
    row["note"] = note[:i] + ("A" if note[i] != "A" else "B") + note[i + 1:]
    ls[0] = json.dumps(row, separators=(",", ":"), sort_keys=True).encode()
    write_lines(f, ls)
    assert "checkpoint_signature" in check(world).codes()


def test_rollback_to_an_older_bundle_is_caught_by_the_witness(world):
    lg = world["ledger"]
    old = export_bundle(lg, world["tmp"] / "old")
    append(lg, "proj-a", 1, tag="newer")
    newer = lg.checkpoint()
    witness = next(c.note for c in newer if c.kind == "global")
    assert check(world, bundle=old, witness_note=witness).codes() == {"rollback"}


def test_rewritten_history_resigned_with_stolen_key_is_caught_by_the_witness(world, tmp_path):
    # The operator holds the signing key. They rebuild a different history of the
    # same shape and re-sign every checkpoint. Only the witness can tell.
    forged = Ledger(tmp_path / "f.sqlite", tmp_path / "fb", signer=world["signer"], origin=ORIGIN)
    append(forged, "proj-a", 4, actor="mallory")
    append(forged, "proj-b", 2)
    forged.erase("proj-a", 2, reason="dsr", legal_basis="GDPR Art. 17")
    forged.checkpoint()
    append(forged, "proj-a", 2)
    forged.checkpoint()
    out = export_bundle(forged, tmp_path / "forged")
    # Unmodified, the forgery already fails: its anchor dates from after the
    # witnessed checkpoint. A careful attacker copies the original anchor
    # metadata, which leaves the fork itself as the only tell.
    assert check(world, bundle=out, receipts=None).codes() == {"witness_signature"}
    meta = json.loads((out / "bundle.json").read_text())
    meta["anchor"] = json.loads((world["bundle"] / "bundle.json").read_text())["anchor"]
    (out / "bundle.json").write_text(json.dumps(meta))
    rep = check(world, bundle=out, receipts=None)
    assert rep.codes() == {"witness_fork"}
    assert check(world, bundle=out).codes() >= {"witness_fork", "receipt_mismatch"}


def test_direct_sqlite_edit_bypassing_triggers(world):
    db = world["tmp"] / "l.sqlite"
    con = sqlite3.connect(db)
    con.execute("DROP TRIGGER ledger_no_update")
    row = con.execute("SELECT record FROM ledger WHERE project='proj-b' AND seq=1").fetchone()[0]
    con.execute("UPDATE ledger SET record=? WHERE project='proj-b' AND seq=1",
                (row.replace('"assurance":"declared"', '"assurance":"human_mfa"'),))
    con.commit()
    con.close()
    lg = Ledger(db, world["tmp"] / "blobs", signer=world["signer"], origin=ORIGIN)
    out = export_bundle(lg, world["tmp"] / "edited")
    assert "hash_mismatch" in check(world, bundle=out).codes()


def test_dropped_record_after_checkpoint_via_sqlite_is_caught(world):
    db = world["tmp"] / "l.sqlite"
    con = sqlite3.connect(db)
    con.execute("DROP TRIGGER ledger_no_delete")
    con.execute("DELETE FROM ledger WHERE project='proj-a' AND seq=(SELECT MAX(seq) FROM ledger WHERE project='proj-a')")
    con.commit()
    con.close()
    lg = Ledger(db, world["tmp"] / "blobs", signer=world["signer"], origin=ORIGIN)
    out = export_bundle(lg, world["tmp"] / "dropped")
    assert {"checkpoint_beyond_records", "receipt_record_missing"} <= check(world, bundle=out).codes()


def test_receipt_signed_by_unknown_key_is_rejected(world):
    body = json.dumps({"project": "proj-a", "seq": 1, "hash": "0" * 64,
                       "received_ts": "2026-06-01T00:00:00.000000Z", "idempotency_key": "x"}).encode()
    forged = dsse_sign([generate_signer()], "application/vnd.bpc.receipt.v1+json", body)
    assert check(world, receipts=[forged]).codes() == {"receipt_invalid"}


def test_clients_cannot_write_reserved_record_types(world):
    from bpc.core.ledger import LedgerError

    for t in ("erasure", "legal_hold.placed", "legal_hold.released"):
        with pytest.raises(LedgerError, match="written only by the ledger"):
            world["ledger"].append("proj-b", type=t, actor_kind="system", assurance="system",
                                   idempotency_key=f"forged-{t}", attrs={"target_seq": 1})


def test_unanchored_tail_is_warned(world):
    lg = world["ledger"]
    append(lg, "proj-b", 1, tag="tail")
    out = export_bundle(lg, world["tmp"] / "tail", checkpoint_first=False)
    rep = check(world, bundle=out, strict=False)
    assert rep.ok and "unanchored_tail" in {w.code for w in rep.warnings}
    assert "unanchored_tail" in check(world, bundle=out).codes()


def test_key_rotation_verifies_from_original_anchor(world):
    lg, old = world["ledger"], world["signer"]
    new = generate_signer()
    lg.rotate_key(new)
    world["receipts"] += [r.receipt for r in append(lg, "proj-a", 1, tag="rotated")]
    cps = lg.checkpoint()
    out = export_bundle(lg, world["tmp"] / "rot")
    witness = next(c.note for c in cps if c.kind == "global")
    rep = check(world, bundle=out, witness_note=witness)
    assert rep.ok, rep.errors
    assert old.kid != new.kid


def test_dropping_key_events_breaks_later_signatures(world):
    lg = world["ledger"]
    lg.rotate_key(generate_signer())
    append(lg, "proj-a", 1, tag="rotated")
    lg.checkpoint()
    out = export_bundle(lg, world["tmp"] / "rot2")
    (out / "key_events.jsonl").write_bytes(b"")
    codes = check(world, bundle=out, witness_note=None, receipts=None).codes()
    assert {"key_event_missing", "checkpoint_signature"} <= codes


def test_signatures_after_revocation_time_are_rejected(world):
    lg, old = world["ledger"], world["signer"]
    # The old key was compromised before the second batch of checkpoints; the
    # new key revokes it from a time before those checkpoints were made.
    first_cp_time = lg.checkpoints()[0]["ts"]
    new = generate_signer()
    lg.rotate_key(new)
    lg.revoke_key(old.kid, revoked_at=first_cp_time, reason="key compromise")
    lg.checkpoint()
    out = export_bundle(lg, world["tmp"] / "rev")
    codes = check(world, bundle=out, witness_note=None, receipts=None).codes()
    assert "checkpoint_signature" in codes


def test_corrupt_bundle_reports_instead_of_crashing(world, tmp_path):
    bad = tmp_path / "bad"
    shutil.copytree(world["bundle"], bad)
    (bad / "bundle.json").write_text("{not json")
    assert check(world, bundle=bad).codes() == {"bundle"}
    (bad / "bundle.json").unlink()
    assert check(world, bundle=bad).codes() == {"bundle"}
