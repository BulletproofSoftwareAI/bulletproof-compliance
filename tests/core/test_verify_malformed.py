"""The verifier reports hostile or broken input as findings and never crashes."""

import base64
import json

import pytest

from bpc.core.bundle import export_bundle
from bpc.core.signing import dsse_sign
from bpc.core.verify import verify_bundle

from .conftest import append


@pytest.fixture
def bundle(ledger, signer, tmp_path):
    receipts = [r.receipt for r in append(ledger, "proj-a", 3)]
    ledger.checkpoint()
    return export_bundle(ledger, tmp_path / "b"), signer, receipts


def run(b, signer, **kw):
    return verify_bundle(b, anchor_public_key=signer.public_key, **kw)


def _append_line(path, line):
    path.write_bytes(path.read_bytes() + line + b"\n")


@pytest.mark.parametrize(
    "file,line,code",
    [
        ("records/proj-a.jsonl", b"{not json", "malformed"),
        ("records/proj-a.jsonl", b"[1,2]", "malformed"),
        ("global_log.jsonl", b"garbage", "malformed"),
        ("checkpoints.jsonl", b"{}", "malformed"),
        ("checkpoints.jsonl", b'{"kind":"weird","note":"x"}', "checkpoint_signature"),
        ("key_events.jsonl", b"{}", "key_event_invalid"),
        ("key_events.jsonl", b"nope", "key_event_invalid"),
    ],
)
def test_garbage_lines(bundle, file, line, code):
    b, signer, _ = bundle
    _append_line(b / file, line)
    assert code in run(b, signer).codes()


def test_unknown_key_event_type(bundle):
    b, signer, _ = bundle
    env = dsse_sign([signer], "application/other", b"{}")
    _append_line(b / "key_events.jsonl", json.dumps(env).encode())
    assert {"key_event_invalid", "key_event_unlogged"} <= run(b, signer).codes()


def test_checkpoint_naming_wrong_project_or_origin(ledger, bundle):
    b, signer, _ = bundle
    rows = [json.loads(x) for x in (b / "checkpoints.jsonl").read_bytes().splitlines()]
    proj = next(r for r in rows if r["kind"] == "project")
    glob = next(r for r in rows if r["kind"] == "global")
    extra = [{**proj, "project": "ghost"}, {**glob, "kind": "project", "project": "proj-a"},
             {**proj, "kind": "global"}]
    meta = json.loads((b / "bundle.json").read_text())
    meta["projects"] = ["proj-a", "ghost"]
    (b / "bundle.json").write_text(json.dumps(meta))
    (b / "records/ghost.jsonl").write_bytes(b"")
    for r in extra:
        _append_line(b / "checkpoints.jsonl", json.dumps(r).encode())
    assert {"checkpoint_origin"} <= run(b, signer).codes()


@pytest.mark.parametrize(
    "receipt",
    [{}, {"payload": "!!!"}, {"payload": base64.b64encode(b"{}").decode(), "signatures": []}],
)
def test_malformed_receipts(bundle, receipt):
    b, signer, _ = bundle
    assert run(b, signer, receipts=[receipt]).codes() == {"receipt_invalid"}


def test_receipt_of_wrong_type_or_unknown_project(bundle):
    b, signer, receipts = bundle
    body = json.loads(base64.b64decode(receipts[0]["payload"]))
    other_type = dsse_sign([signer], "application/not-a-receipt", json.dumps(body).encode())
    ghost = dsse_sign([signer], "application/vnd.bpc.receipt.v1+json", json.dumps({**body, "project": "ghost"}).encode())
    codes = run(b, signer, receipts=[other_type, ghost]).codes()
    assert codes == {"receipt_invalid", "receipt_record_missing"}


def test_invalid_anchor_metadata(bundle):
    b, signer, _ = bundle
    meta = json.loads((b / "bundle.json").read_text())
    meta["anchor"]["not_before"] = "whenever"
    (b / "bundle.json").write_text(json.dumps(meta))
    assert run(b, signer).codes() == {"anchor"}


def test_bundle_level_failures(bundle, tmp_path):
    b, signer, _ = bundle
    assert run(tmp_path / "missing", signer).codes() == {"bundle"}
    meta = json.loads((b / "bundle.json").read_text())
    for bad in ({**meta, "format": "other"}, {**meta, "projects": ["../etc"]}, {**meta, "origin": ""}):
        (b / "bundle.json").write_text(json.dumps(bad))
        assert run(b, signer).codes() == {"bundle"}


def test_witness_with_wrong_origin_or_bad_signature(ledger, bundle):
    b, signer, _ = bundle
    project_note = next(c["note"] for c in ledger.checkpoints() if c["kind"] == "project")
    assert run(b, signer, witness_note=project_note).codes() == {"witness_origin"}
    assert run(b, signer, witness_note="garbage").codes() == {"witness_signature"}
