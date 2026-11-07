"""C2SP signed-note checkpoints."""

import pytest

from bpc.core.note import Checkpoint, NoteError, note_key_hash, open_checkpoint, sign_checkpoint
from bpc.core.signing import Keyring, generate_signer

TS = "2026-06-01T12:00:00.000000Z"


def _ring(*signers):
    ring = Keyring()
    for s in signers:
        ring.add_anchor(s.public_key, not_before="2026-01-01T00:00:00.000000Z")
    return ring


def test_checkpoint_text_format():
    cp = Checkpoint(origin="bpc.example/acme/proj-a", size=3, root=b"\x01" * 32, extensions=[f"time {TS}"])
    assert cp.body() == (
        "bpc.example/acme/proj-a\n3\nAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\ntime " + TS + "\n"
    )


def test_sign_and_open_round_trip():
    s = generate_signer()
    cp = Checkpoint(origin="bpc.example/acme/global", size=10, root=b"\x07" * 32, extensions=[f"time {TS}"])
    note = sign_checkpoint(cp, s, name="bpc.example/acme")
    assert "\n\n— bpc.example/acme " in note
    opened = open_checkpoint(note, _ring(s), name="bpc.example/acme")
    assert opened == cp
    assert opened.time == TS


def test_key_hash_is_first_four_bytes_of_sha256_name_newline_alg_key():
    import hashlib

    s = generate_signer()
    expected = hashlib.sha256(b"n\n\x01" + s.public_key).digest()[:4]
    assert note_key_hash("n", s.public_key) == expected


@pytest.mark.parametrize(
    "mutate",
    [
        lambda t: t.replace("\n10\n", "\n11\n"),
        lambda t: t.replace("bpc.example/acme/global", "bpc.example/acme/other"),
        lambda t: t.replace("time ", "tame "),
        lambda t: t[:-6] + ("A" if t[-6] != "A" else "B") + t[-5:],
    ],
)
def test_any_change_breaks_the_signature(mutate):
    s = generate_signer()
    cp = Checkpoint(origin="bpc.example/acme/global", size=10, root=b"\x07" * 32, extensions=[f"time {TS}"])
    note = sign_checkpoint(cp, s, name="bpc.example/acme")
    with pytest.raises(NoteError):
        open_checkpoint(mutate(note), _ring(s), name="bpc.example/acme")


def test_wrong_signer_or_expired_key_rejected():
    s, other = generate_signer(), generate_signer()
    cp = Checkpoint(origin="o", size=1, root=b"\x00" * 32, extensions=[f"time {TS}"])
    note = sign_checkpoint(cp, s, name="o")
    with pytest.raises(NoteError):
        open_checkpoint(note, _ring(other), name="o")
    ring = Keyring()
    ring.add_anchor(s.public_key, not_before="2026-07-01T00:00:00.000000Z")
    with pytest.raises(NoteError):
        open_checkpoint(note, ring, name="o")


@pytest.mark.parametrize(
    "text",
    ["", "o\n1\n", "o\nx\nAAAA\n\n— o AAAA\n", "o\n1\nnot base64!\n\n— o AAAA\n"],
)
def test_malformed_notes_rejected(text):
    with pytest.raises(NoteError):
        open_checkpoint(text, _ring(generate_signer()), name="o")


def test_checkpoint_without_time_extension_is_rejected_for_verification():
    s = generate_signer()
    cp = Checkpoint(origin="o", size=1, root=b"\x00" * 32, extensions=[])
    with pytest.raises(NoteError, match="time"):
        open_checkpoint(sign_checkpoint(cp, s, name="o"), _ring(s), name="o")
