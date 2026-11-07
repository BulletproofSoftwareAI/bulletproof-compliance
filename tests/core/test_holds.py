"""Per-citation legal holds: a payload stays held while any holder still needs it."""

import sqlite3
import uuid

import pytest

from bpc.core.bundle import export_bundle
from bpc.core.ledger import LEGACY_HOLDER, Ledger, LedgerError
from bpc.core.verify import verify_bundle

from .conftest import ORIGIN, append
from .test_verify_forgery import rechain


def test_two_documents_citing_one_record_each_hold_it(ledger, signer, tmp_path):
    append(ledger)
    ledger.place_hold("proj-a", 1, holder="doc:ssdf:v1", reason="cited by SSDF v1")
    ledger.place_hold("proj-a", 1, holder="doc:soc2:v1", reason="cited by SOC 2 pack v1")
    ledger.release_hold("proj-a", 1, holder="doc:ssdf:v1")
    assert ledger.is_held("proj-a", 1)
    with pytest.raises(LedgerError, match="legal hold"):
        ledger.erase("proj-a", 1, reason="retention", legal_basis="RET-1")
    ledger.release_hold("proj-a", 1, holder="doc:soc2:v1")
    assert not ledger.is_held("proj-a", 1)
    ledger.erase("proj-a", 1, reason="retention", legal_basis="RET-1")
    held = [r["attrs"].get("holder") for r in ledger.records("proj-a") if r["type"].startswith("legal_hold")]
    assert held == ["doc:ssdf:v1", "doc:soc2:v1", "doc:ssdf:v1", "doc:soc2:v1"]
    assert verify_bundle(export_bundle(ledger, tmp_path / "b"), anchor_public_key=signer.public_key).ok


def test_placing_the_same_hold_twice_records_it_once(ledger):
    append(ledger)
    assert ledger.place_hold("proj-a", 1, holder="doc:x:v1", reason="r", by="bpcd-cli:ops") is not None
    assert ledger.place_hold("proj-a", 1, holder="doc:x:v1", reason="r") is None
    placed = [r for r in ledger.records("proj-a") if r["type"] == "legal_hold.placed"]
    assert len(placed) == 1 and placed[0]["attrs"]["by"] == "bpcd-cli:ops"
    assert ledger.holds("proj-a") == [{"project": "proj-a", "seq": 1, "holder": "doc:x:v1", "reason": "r",
                                       "placed_ts": ledger.holds("proj-a")[0]["placed_ts"]}]


def test_only_a_named_holder_can_release_and_holders_must_be_named(ledger):
    append(ledger)
    ledger.place_hold("proj-a", 1, holder="litigation:case-114", reason="preserve")
    with pytest.raises(LedgerError, match="not held by"):
        ledger.release_hold("proj-a", 1, holder="doc:other:v1")
    for bad in ("", LEGACY_HOLDER):
        with pytest.raises(LedgerError, match="holder"):
            ledger.place_hold("proj-a", 1, holder=bad, reason="r")
    assert ledger.is_held("proj-a", 1)


def test_verify_sees_a_forged_erasure_while_one_holder_remains(ledger, signer, tmp_path):
    append(ledger, n=2)
    ledger.place_hold("proj-a", 1, holder="doc:a:v1", reason="r")
    ledger.place_hold("proj-a", 1, holder="doc:b:v1", reason="r")
    ledger.release_hold("proj-a", 1, holder="doc:a:v1")
    out = export_bundle(ledger, tmp_path / "held")

    def forge(rs):  # someone with database access erases it anyway
        rs.append({**rs[-1], "seq": len(rs) + 1, "type": "erasure", "payload_commit": None, "payload_ref": None,
                   "idempotency_key": "erasure:1", "attrs": {"target_seq": 1, "reason": "x", "legal_basis": "y"}})

    rechain(out / "records/proj-a.jsonl", forge)
    rep = verify_bundle(out, anchor_public_key=signer.public_key)
    errs = [e for e in rep.errors if e.code == "erasure_under_hold"]
    assert errs and "doc:b:v1" in errs[0].message and "doc:a:v1" not in errs[0].message


def test_holds_from_before_per_citation_holds_still_verify(ledger, signer, tmp_path):
    append(ledger, n=2)
    old_style = {"target_seq": 1, "reason": "cited"}  # what M2 ledgers wrote: no holder
    ledger._in_tx(lambda: ledger._system_append_in_tx("proj-a", "legal_hold.placed", uuid.uuid4().hex, old_style))
    ledger._in_tx(lambda: ledger._system_append_in_tx("proj-a", "legal_hold.released", uuid.uuid4().hex,
                                                       {"target_seq": 1}))
    ledger.erase("proj-a", 1, reason="retention", legal_basis="RET-1")
    assert verify_bundle(export_bundle(ledger, tmp_path / "b"), anchor_public_key=signer.public_key).ok


def test_an_m2_holds_table_is_migrated_to_one_legacy_holder(tmp_path, signer):
    db = tmp_path / "ledger.sqlite"
    lg = Ledger(db, tmp_path / "blobs", signer=signer, origin=ORIGIN)
    append(lg)
    lg.close()
    con = sqlite3.connect(db)
    con.executescript("DROP TABLE holds; CREATE TABLE holds (project TEXT NOT NULL, seq INTEGER NOT NULL, "
                      "reason TEXT NOT NULL, placed_ts TEXT NOT NULL, PRIMARY KEY (project, seq));"
                      "INSERT INTO holds VALUES ('proj-a', 1, 'cited by doc v1', '2026-10-01T00:00:00.000000Z');")
    con.close()
    lg = Ledger(db, tmp_path / "blobs", signer=signer, origin=ORIGIN)
    assert lg.holds("proj-a") == [{"project": "proj-a", "seq": 1, "holder": LEGACY_HOLDER,
                                   "reason": "cited by doc v1", "placed_ts": "2026-10-01T00:00:00.000000Z"}]
    with pytest.raises(LedgerError, match="legal hold"):
        lg.erase("proj-a", 1, reason="retention", legal_basis="RET-1")
    lg.release_hold("proj-a", 1, holder=LEGACY_HOLDER)
    lg.erase("proj-a", 1, reason="retention", legal_basis="RET-1")
    lg.close()


def test_retention_candidates_skip_held_erased_and_payloadless_records(ledger):
    append(ledger, n=3)
    append(ledger, payload=None)
    ledger.place_hold("proj-a", 2, holder="doc:x:v1", reason="r")
    ledger.erase("proj-a", 3, reason="dsr", legal_basis="GDPR Art. 17")
    assert ledger.retention_candidates("proj-a", received_before="9999-01-01T00:00:00.000000Z") == [1]
    assert ledger.retention_candidates("proj-a", received_before="2000-01-01T00:00:00.000000Z") == []
    with pytest.raises(ValueError, match="UTC"):
        ledger.retention_candidates("proj-a", received_before="2026-01-01")
