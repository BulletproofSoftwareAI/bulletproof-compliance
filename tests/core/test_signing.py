"""Ed25519 keys, RFC 7638 key ids, DSSE envelopes, key rotation and revocation."""

import base64
import json
import os
import stat

import pytest

from bpc.core.signing import (
    DsseError,
    FileSigner,
    KeyringError,
    Keyring,
    UnsafeNameError,
    child_path,
    dsse_sign,
    dsse_verify,
    generate_signer,
    kid_for,
    pae,
    public_jwk,
    revocation_statement,
    rotation_statement,
    verify_signature,
)


def test_rfc7638_thumbprint_matches_rfc8037_example():
    # RFC 8037 appendix A.3: the JWK thumbprint of the example Ed25519 key.
    x = base64.urlsafe_b64decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo=")
    assert kid_for(x) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    assert public_jwk(x) == {
        "crv": "Ed25519",
        "kty": "OKP",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        "kid": "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
    }


def test_file_signer_creates_0600_key_and_reloads_same_key(tmp_path):
    path = tmp_path / "keys" / "ledger.pem"
    s1 = FileSigner.load_or_create(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    s2 = FileSigner.load_or_create(path)
    assert s1.kid == s2.kid and s1.public_key == s2.public_key
    sig = s1.sign(b"msg")
    assert verify_signature(s2.public_key, b"msg", sig)
    assert not verify_signature(s2.public_key, b"msh", sig)


def test_file_signer_refuses_group_or_world_readable_key(tmp_path):
    path = tmp_path / "ledger.pem"
    FileSigner.load_or_create(path)
    os.chmod(path, 0o644)
    with pytest.raises(KeyringError, match="permissions"):
        FileSigner.load_or_create(path)


def test_verify_signature_handles_garbage():
    s = generate_signer()
    assert not verify_signature(s.public_key, b"m", b"short")
    assert not verify_signature(b"not-a-key", b"m", s.sign(b"m"))


def test_pae_matches_dsse_spec_example():
    # DSSE protocol.md example: PAE("http://example.com/HelloWorld", "hello world")
    assert pae("http://example.com/HelloWorld", b"hello world") == (
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    )


def _ring(*signers, at="2026-01-01T00:00:00.000000Z"):
    ring = Keyring()
    for s in signers:
        ring.add_anchor(s.public_key, not_before=at)
    return ring


def test_dsse_round_trip_and_tamper_detection():
    s = generate_signer()
    env = dsse_sign([s], "application/vnd.bpc.receipt+json", b'{"seq":1}')
    ring = _ring(s)
    assert dsse_verify(env, ring, at="2026-06-01T00:00:00.000000Z") == (
        "application/vnd.bpc.receipt+json",
        b'{"seq":1}',
    )
    bad = json.loads(json.dumps(env))
    bad["payload"] = base64.b64encode(b'{"seq":2}').decode()
    with pytest.raises(DsseError):
        dsse_verify(bad, ring, at="2026-06-01T00:00:00.000000Z")
    bad = json.loads(json.dumps(env))
    bad["payloadType"] = "application/other"
    with pytest.raises(DsseError):
        dsse_verify(bad, ring, at="2026-06-01T00:00:00.000000Z")


def test_dsse_rejects_unknown_key_and_key_outside_validity():
    s, other = generate_signer(), generate_signer()
    env = dsse_sign([s], "t", b"x")
    with pytest.raises(DsseError, match="no valid signature"):
        dsse_verify(env, _ring(other), at="2026-06-01T00:00:00.000000Z")
    with pytest.raises(DsseError, match="no valid signature"):
        dsse_verify(env, _ring(s, at="2027-01-01T00:00:00.000000Z"), at="2026-06-01T00:00:00.000000Z")


def test_dsse_malformed_envelopes_raise_dsse_error():
    ring = _ring(generate_signer())
    for env in ({}, {"payloadType": "t"}, {"payloadType": "t", "payload": "!!", "signatures": []},
                {"payloadType": "t", "payload": "", "signatures": [{"keyid": "k", "sig": "%%"}]}):
        with pytest.raises(DsseError):
            dsse_verify(env, ring, at="2026-06-01T00:00:00.000000Z")


def test_rotation_needs_both_keys_and_moves_validity_window():
    old, new = generate_signer(), generate_signer()
    ring = _ring(old)
    stmt = rotation_statement(old, new, effective_at="2026-05-01T00:00:00.000000Z")
    ring.apply_rotation(stmt)
    assert ring.valid_at(old.kid, "2026-04-30T23:59:59.999999Z")
    assert not ring.valid_at(old.kid, "2026-05-01T00:00:00.000000Z")
    assert ring.valid_at(new.kid, "2026-05-01T00:00:00.000000Z")
    assert not ring.valid_at(new.kid, "2026-04-30T00:00:00.000000Z")


def test_rotation_signed_by_only_one_key_is_rejected():
    old, new, attacker = generate_signer(), generate_signer(), generate_signer()
    ring = _ring(old)
    stmt = rotation_statement(old, new, effective_at="2026-05-01T00:00:00.000000Z")
    # Drop the new key's signature: proof of possession of the new key is missing.
    stmt["signatures"] = [s for s in stmt["signatures"] if s["keyid"] == old.kid]
    with pytest.raises(KeyringError):
        ring.apply_rotation(stmt)
    # A key the ring has never trusted cannot rotate itself in.
    forged = rotation_statement(attacker, new, effective_at="2026-05-01T00:00:00.000000Z")
    with pytest.raises(KeyringError):
        ring.apply_rotation(forged)


def test_revocation_invalidates_key_from_revocation_time():
    old, new = generate_signer(), generate_signer()
    ring = _ring(old)
    ring.apply_rotation(rotation_statement(old, new, effective_at="2026-05-01T00:00:00.000000Z"))
    ring.apply_revocation(
        revocation_statement(new, old.kid, revoked_at="2026-03-01T00:00:00.000000Z", reason="compromise")
    )
    assert ring.valid_at(old.kid, "2026-02-28T00:00:00.000000Z")
    assert not ring.valid_at(old.kid, "2026-03-15T00:00:00.000000Z")


def test_revocation_must_be_signed_by_another_valid_key():
    old = generate_signer()
    ring = _ring(old)
    with pytest.raises(KeyringError):
        ring.apply_revocation(
            revocation_statement(old, old.kid, revoked_at="2026-03-01T00:00:00.000000Z", reason="x")
        )


def test_child_path_joins_plain_names_beneath_the_base(tmp_path):
    assert child_path(tmp_path, "p", "doc", "x.md") == tmp_path / "p" / "doc" / "x.md"
    assert child_path(os.path.relpath(tmp_path), "p").is_absolute()


@pytest.mark.parametrize("names", [("..",), ("p", ".."), ("p", "../../etc"), ("a/b",), ("/etc",), ("",), (".",),
                                   ("x\0y",), ("p", None)])
def test_child_path_refuses_any_name_that_is_not_one_plain_component(tmp_path, names):
    with pytest.raises(UnsafeNameError):
        child_path(tmp_path, *names)
