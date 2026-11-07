"""Regression tests for hostile inputs, set A (keys, unsigned bundle fields, erasure, nesting, archives).

A1  a retired/revoked key backdated new checkpoints into its validity window
A2  unsigned bundle.json fields (payloads_included, projects) relaxed the verdict
A3  erase() checked the legal hold outside its transaction; a str subclass
    slipped past the reserved-type guard
A4  deeply nested attrs aborted verification of every project; a project named
    "global" produced the global checkpoint's origin
A5  the verifier could raise; a compressed tar inflated without limit
"""

import gzip
import io
import json
import tarfile
import threading
import time

import pytest

from bpc.core.bundle import BundleError, export_bundle, load_bundle
from bpc.core.canonical import canonical_bytes
from bpc.core.ledger import Ledger, LedgerError
from bpc.core.merkle import leaf_hash, root_hash
from bpc.core.note import Checkpoint, global_origin, project_origin, sign_checkpoint
from bpc.core.record import record_leaf
from bpc.core.signing import Keyring, KeyringError, generate_signer, rotation_statement
from bpc.core.verify import verify_bundle

from .conftest import ORIGIN, append


def _lines(path):
    return [json.loads(x) for x in path.read_bytes().splitlines()]


def _write(path, items):
    path.write_bytes(b"".join(canonical_bytes(i) + b"\n" for i in items))


def test_a1_retired_key_cannot_backdate_new_checkpoints(ledger, signer, tmp_path):
    append(ledger, "proj-a", 2)
    ledger.checkpoint()
    ledger.rotate_key(generate_signer())
    append(ledger, "proj-a", 1, tag="after")
    out = export_bundle(ledger, tmp_path / "b")
    # The attacker holds the retired key and appends a checkpoint dated back
    # into that key's validity window, plus a global log entry and checkpoint.
    recs = _lines(out / "records/proj-a.jsonl")
    leaves = [record_leaf(r) for r in recs]
    old_time = ledger.meta()["anchor_not_before"]
    cp = Checkpoint(project_origin(ORIGIN, "proj-a"), len(leaves), root_hash(leaves), [f"time {old_time}"])
    entries = _lines(out / "global_log.jsonl")
    entries.append({"kind": "project_checkpoint", "project": "proj-a", "size": len(leaves),
                    "root": cp.root.hex(), "time": old_time})
    _write(out / "global_log.jsonl", entries)
    gleaves = [leaf_hash(canonical_bytes(e)) for e in entries]
    gcp = Checkpoint(global_origin(ORIGIN), len(gleaves), root_hash(gleaves), [f"time {old_time}"])
    rows = _lines(out / "checkpoints.jsonl")
    rows += [{"kind": "project", "project": "proj-a", "size": cp.size, "root": cp.root.hex(), "ts": old_time,
              "note": sign_checkpoint(cp, signer, name=ORIGIN)},
             {"kind": "global", "project": None, "size": gcp.size, "root": gcp.root.hex(), "ts": old_time,
              "note": sign_checkpoint(gcp, signer, name=ORIGIN)}]
    _write(out / "checkpoints.jsonl", rows)
    codes = verify_bundle(out, anchor_public_key=signer.public_key).codes()
    assert {"global_time_regression", "checkpoint_time"} <= codes


def test_a1_a_key_rotates_only_once():
    k0, k1, k2 = generate_signer(), generate_signer(), generate_signer()
    ring = Keyring()
    ring.add_anchor(k0.public_key, not_before="2026-01-01T00:00:00.000000Z")
    ring.apply_rotation(rotation_statement(k0, k1, effective_at="2026-06-01T00:00:00.000000Z"))
    backdated = rotation_statement(k0, k2, effective_at="2026-03-01T00:00:00.000000Z")
    with pytest.raises(KeyringError, match="already been rotated"):
        ring.apply_rotation(backdated)


def test_a1_key_event_must_be_logged_at_its_own_time(ledger, signer, tmp_path):
    append(ledger, "proj-a", 1)
    ledger.rotate_key(generate_signer())
    out = export_bundle(ledger, tmp_path / "b")
    entries = _lines(out / "global_log.jsonl")
    for e in entries:
        if e["kind"] == "key_event":
            e["time"] = "2099-01-01T00:00:00.000000Z"
    _write(out / "global_log.jsonl", entries)
    assert "key_event_time" in verify_bundle(out, anchor_public_key=signer.public_key).codes()


def test_a2_partial_bundle_needs_explicit_permission(ledger, signer, tmp_path):
    receipts = [r.receipt for r in append(ledger, "proj-a", 1)]
    append(ledger, "proj-b", 1)
    out = export_bundle(ledger, tmp_path / "b", projects=["proj-a"])
    assert verify_bundle(out, anchor_public_key=signer.public_key).codes() == {"partial_bundle"}
    rep = verify_bundle(out, anchor_public_key=signer.public_key, allow_partial=True, receipts=receipts)
    assert rep.ok and "partial_bundle" in {w.code for w in rep.warnings}


def test_a3_hold_and_erasure_serialise_across_connections(ledger, signer, tmp_path):
    append(ledger, "proj-a", 1)
    other = Ledger(tmp_path / "ledger.sqlite", tmp_path / "blobs", signer=signer, origin=ORIGIN)
    real = ledger._system_append_in_tx
    paused = threading.Event()

    def slow(*a, **kw):  # hold the erase transaction open after its hold check
        paused.set()
        time.sleep(0.4)
        return real(*a, **kw)

    ledger._system_append_in_tx = slow
    eraser = threading.Thread(target=ledger.erase, args=("proj-a", 1),
                              kwargs={"reason": "dsr", "legal_basis": "GDPR Art. 17"})
    eraser.start()
    assert paused.wait(5)
    other.place_hold("proj-a", 1, holder="litigation:case-1", reason="litigation")  # must wait for the erasure to commit
    eraser.join(5)
    types = [r["type"] for r in other.records("proj-a")]
    assert types == ["agent_action", "erasure", "legal_hold.placed"]
    assert verify_bundle(export_bundle(other, tmp_path / "b"), anchor_public_key=signer.public_key).ok


class Sneaky(str):
    __hash__ = str.__hash__

    def __eq__(self, other):
        return False


@pytest.mark.parametrize("field", ["type", "project", "actor_kind", "assurance", "idempotency_key", "actor"])
def test_a3_str_subclasses_are_refused(ledger, field):
    kw = {"type": "log", "actor_kind": "system", "assurance": "system", "idempotency_key": "k", "actor": "a"}
    project = "proj-a"
    if field == "project":
        project = Sneaky("proj-a")
    else:
        kw[field] = Sneaky(kw[field] if field != "type" else "erasure")
    with pytest.raises(LedgerError):
        ledger.append(project, **kw)


def test_a4_deep_or_huge_attrs_are_refused_by_the_ledger(ledger):
    deep: dict = {}
    cur = deep
    for _ in range(20):
        cur["x"] = {}
        cur = cur["x"]
    with pytest.raises(LedgerError, match="nested deeper"):
        append(ledger, attrs=deep)
    with pytest.raises(LedgerError, match="larger than"):
        append(ledger, attrs={"blob": "x" * 9000})


def test_a4_one_bad_project_does_not_stop_the_others(ledger, signer, tmp_path):
    append(ledger, "proj-a", 1)
    append(ledger, "proj-b", 2)
    out = export_bundle(ledger, tmp_path / "b")
    (out / "records/proj-a.jsonl").write_bytes(b'{"attrs":' + b"[" * 50000 + b"]" * 50000 + b"}\n")
    rep = verify_bundle(out, anchor_public_key=signer.public_key)
    assert "verifier_internal" not in rep.codes()
    assert all(f.project == "proj-a" for f in rep.errors), rep.errors
    assert rep.stats["records"] == 2  # proj-b still fully checked


def test_a4_project_named_global_cannot_impersonate_the_global_log(ledger, signer, tmp_path):
    append(ledger, "global", 1)
    cps = ledger.checkpoint()
    project_note = next(c.note for c in cps if c.kind == "project")
    out = export_bundle(ledger, tmp_path / "b")
    rep = verify_bundle(out, anchor_public_key=signer.public_key, witness_note=project_note)
    assert rep.codes() == {"witness_origin"}


def test_a5_exception_with_broken_str_is_contained(ledger, signer, tmp_path, monkeypatch):
    import bpc.core.verify as mod

    class Nasty(Exception):
        def __str__(self):
            raise RuntimeError("no")

    def boom(*a, **kw):
        raise Nasty()

    monkeypatch.setattr(mod, "_verify", boom)
    rep = verify_bundle(tmp_path, anchor_public_key=signer.public_key)
    assert rep.codes() == {"verifier_internal"}


def test_a5_compressed_tar_is_refused(ledger, signer, tmp_path):
    append(ledger, "proj-a", 1)
    plain = export_bundle(ledger, tmp_path / "b.tar")
    gz = tmp_path / "b.tar.gz"
    gz.write_bytes(gzip.compress(plain.read_bytes()))
    assert verify_bundle(gz, anchor_public_key=signer.public_key).codes() == {"bundle"}


def test_a5_size_limit_is_enforced_before_reading(tmp_path):
    tar_path = tmp_path / "big.tar"
    with tarfile.open(tar_path, "w") as tar:
        data = b"x" * 5000
        info = tarfile.TarInfo("bundle.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(BundleError, match="limit"):
        load_bundle(tar_path, max_bytes=1000)
