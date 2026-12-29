"""Ledger refusal paths: reopen safety, bad inputs, idempotency comparisons, tampered blobs."""

import os

import pytest

from bpc.core.ledger import IdempotencyConflict, Ledger, LedgerError
from bpc.core.signing import generate_signer

from .conftest import ORIGIN, append


def _open(tmp_path, signer, origin=ORIGIN):
    return Ledger(tmp_path / "ledger.sqlite", tmp_path / "blobs", signer=signer, origin=origin)


def test_reopen_after_rotation_needs_the_new_key(ledger, signer, tmp_path):
    new = generate_signer()
    ledger.rotate_key(new)
    ledger.close()
    assert _open(tmp_path, new).current_kid() == new.kid
    with pytest.raises(LedgerError, match="not the ledger's current key"):
        _open(tmp_path, signer)


def test_reopen_with_a_stranger_key_or_other_origin_is_refused(ledger, tmp_path):
    ledger.close()
    with pytest.raises(LedgerError, match="current key"):
        _open(tmp_path, generate_signer())
    with pytest.raises(LedgerError, match="origin"):
        _open(tmp_path, generate_signer(), origin="bpc.test/other")


@pytest.mark.parametrize("origin", ["", "has space", "tab\there"])
def test_origin_must_be_a_single_token(tmp_path, signer, origin):
    with pytest.raises(LedgerError):
        Ledger(tmp_path / "x.sqlite", tmp_path / "b", signer=signer, origin=origin)


@pytest.mark.parametrize(
    "kw",
    [{"payload": "text, not bytes"}, {"attrs": ["not", "a", "dict"]}, {"actor": ""}, {"actor": "x" * 321},
     {"actor": "line\nbreak"}],
)
def test_bad_append_arguments(ledger, kw):
    with pytest.raises(LedgerError):
        append(ledger, **kw)


@pytest.mark.parametrize(
    "change",
    [{"attrs": {"pr": 2}}, {"actor": "eve@example.com"}, {"actor": None}, {"payload": None},
     {"client_ts": "2026-01-01T00:00:00.000000Z"}, {"classification": "restricted"}],
)
def test_replay_with_any_difference_conflicts(ledger, change):
    base = {"type": "log", "actor_kind": "human", "assurance": "declared", "idempotency_key": "same",
            "actor": "alice@example.com", "payload": b"p", "attrs": {"pr": 1}}
    ledger.append("p", **base)
    with pytest.raises(IdempotencyConflict):
        ledger.append("p", **{**base, **change})


def test_replay_after_erasure_conflicts_because_original_is_gone(ledger):
    base = {"type": "log", "actor_kind": "human", "assurance": "declared", "idempotency_key": "e", "payload": b"p"}
    ledger.append("p", **base)
    ledger.erase("p", 1, reason="dsr", legal_basis="GDPR Art. 17")
    with pytest.raises(IdempotencyConflict):
        ledger.append("p", **base)


@pytest.mark.parametrize("client_ts", ["\uff12\uff10\uff10\uff10-01-01T00:00:00.000000Z", "2000-01-01T00:00:00.00000\u0660Z"])
def test_a_time_is_written_in_ascii_digits(ledger, client_ts):
    with pytest.raises(ValueError, match="client_ts"):
        ledger.append("p", type="log", actor_kind="human", assurance="declared", idempotency_key="t", client_ts=client_ts)
    assert ledger.size("p") == 0


@pytest.mark.parametrize("left", [lambda b: b[:-1], lambda b: b[:-8], lambda b: b[:-1] + b"X", lambda b: b""])
def test_a_replay_whose_stored_file_is_damaged_is_a_conflict(ledger, left):
    base = {"type": "log", "actor_kind": "human", "assurance": "declared", "idempotency_key": "e", "payload": b"original"}
    path = ledger.blob_path("p", ledger.append("p", **base).record["payload_ref"])
    assert ledger.append("p", **base).replayed
    os.chmod(path, 0o600)
    path.write_bytes(left(path.read_bytes()))
    with pytest.raises(IdempotencyConflict):
        ledger.append("p", **base)


def test_read_payload_detects_a_tampered_blob(ledger):
    (res,) = append(ledger, payload=b"original")
    path = ledger.blob_path("proj-a", res.record["payload_ref"])
    os.chmod(path, 0o644)
    path.write_bytes(path.read_bytes()[:-1] + b"X")
    with pytest.raises(LedgerError, match="commitment"):
        ledger.read_payload("proj-a", 1)


def test_unknown_records_and_payloadless_erasure(ledger):
    append(ledger, payload=None)
    for call in (lambda: ledger.read_payload("proj-a", 9), lambda: ledger.erase("proj-a", 9, reason="r", legal_basis="b"),
                 lambda: ledger.place_hold("proj-a", 9, holder="h", reason="r")):
        with pytest.raises(LedgerError, match="no record"):
            call()
    with pytest.raises(LedgerError, match="no payload"):
        ledger.erase("proj-a", 1, reason="r", legal_basis="b")
    assert ledger.read_payload("proj-a", 1) is None


@pytest.mark.parametrize("project,ref", [("proj-a", "../../etc/passwd"), ("proj-a", "A" * 32), ("../x", "a" * 32)])
def test_blob_paths_cannot_escape(ledger, project, ref):
    with pytest.raises(LedgerError):
        ledger.blob_path(project, ref)


def test_cannot_revoke_the_key_in_use(ledger, signer):
    with pytest.raises(LedgerError, match="rotate away"):
        ledger.revoke_key(signer.kid, revoked_at="2026-01-01T00:00:00.000000Z", reason="x")


def test_failed_insert_removes_the_blob_it_wrote(ledger, monkeypatch):
    import bpc.core.ledger as mod

    real = mod.record_hash
    monkeypatch.setattr(mod, "record_hash", lambda body: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        append(ledger, payload=b"orphan?")
    monkeypatch.setattr(mod, "record_hash", real)
    assert not any((ledger.blob_dir / "proj-a").glob("*"))
    assert ledger.size("proj-a") == 0


@pytest.mark.parametrize("project", ["..", "../elsewhere", "a/b", "/abs", ""])
def test_the_blob_directory_of_a_name_that_leaves_blobs_is_refused(ledger, project):
    """blobs/<project> is built from a request's project (through evaluate, read_blob and erase): a name with a
    separator or `..` must never name a directory outside blobs/, even where no project rule ran first."""
    for create in (False, True):
        with pytest.raises(LedgerError, match="refusing the blob directory"):
            ledger._project_blob_dir(project, create=create)
    assert not (ledger.blob_dir.parent / "elsewhere").exists()


def test_blob_paths_stay_beneath_blobs(ledger):
    path = ledger.blob_path("proj-a", "0" * 32)
    assert path.is_absolute() and path.parent.parent == ledger.blob_dir.absolute()
    with pytest.raises(LedgerError, match="invalid blob reference"):
        ledger.blob_path("..", "0" * 32)
