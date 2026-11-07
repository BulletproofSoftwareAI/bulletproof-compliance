"""The portal's checkpoint signature check: valid notes pass, and any mismatch with the stored row fails."""

import uuid

import pytest

from bpc.core.ledger import Ledger
from bpc.core.signing import generate_signer
from bpc.server.integrity import checkpoint_signature_ok

ORIGIN = "x.test/acme"


@pytest.fixture
def ledger(tmp_path):
    led = Ledger(tmp_path / "ledger.sqlite", tmp_path / "blobs", signer=generate_signer(), origin=ORIGIN)
    yield led
    led.close()


def add(ledger, project="api", n=1):
    for _ in range(n):
        ledger.append(project, type="agent_action", actor="a@acme.test", actor_kind="agent", assurance="declared",
                      idempotency_key=uuid.uuid4().hex)


def test_every_stored_checkpoint_verifies_across_a_key_rotation(ledger):
    add(ledger, "api", 2)
    add(ledger, "web", 1)
    ledger.checkpoint()
    ledger.rotate_key(generate_signer())
    add(ledger, "api", 1)
    ledger.checkpoint()
    cps = ledger.checkpoints()
    assert {c["kind"] for c in cps} == {"project", "global"} and len(cps) >= 5
    assert all(checkpoint_signature_ok(ledger, c) for c in cps)


@pytest.mark.parametrize("change", [
    {"root": "00" * 32},  # row and note disagree
    {"size": 99},
    {"project": "web"},  # an api note presented as web's
    {"kind": "global"},  # a project note presented as global
    {"note": "not a signed note"},
])
def test_a_note_that_does_not_match_its_row_fails(ledger, change):
    add(ledger, "api", 2)
    add(ledger, "web", 1)
    ledger.checkpoint()
    cp = next(c for c in ledger.checkpoints() if c["kind"] == "project" and c["project"] == "api")
    assert checkpoint_signature_ok(ledger, cp)
    assert not checkpoint_signature_ok(ledger, {**cp, **change})


def test_a_note_signed_by_a_stranger_fails(tmp_path, ledger):
    add(ledger)
    ledger.checkpoint()
    other = Ledger(tmp_path / "o.sqlite", tmp_path / "ob", signer=generate_signer(), origin=ORIGIN)
    add(other)
    other.checkpoint()
    forged = next(c for c in other.checkpoints() if c["kind"] == "global")
    assert checkpoint_signature_ok(other, forged) and not checkpoint_signature_ok(ledger, forged)
    other.close()
