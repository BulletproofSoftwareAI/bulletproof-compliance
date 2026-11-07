"""TOTP (RFC 6238), password hashing, ingest tokens and the credential trust matrix."""

import pytest

from bpc.server.auth import (
    TrustError,
    check_password,
    hash_password,
    hash_token,
    mint_token,
    new_totp_secret,
    totp_at,
    totp_uri,
    verify_totp,
)
from bpc.server.trust import CREDENTIALS, authorise

RFC_SECRET = b"12345678901234567890"


@pytest.mark.parametrize(
    "t,code",
    [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"),
     (2000000000, "69279037"), (20000000000, "65353130")],
)
def test_totp_rfc6238_appendix_b_sha1_vectors(t, code):
    assert totp_at(RFC_SECRET, t, digits=8) == code


def test_verify_totp_window_and_replay_guard():
    secret = new_totp_secret()
    now = 1_800_000_000
    code = totp_at(secret, now)
    assert verify_totp(secret, code, now=now + 25, last_step=None) == now // 30
    assert verify_totp(secret, code, now=now + 95, last_step=None) is None  # outside ±1 step
    step = verify_totp(secret, code, now=now, last_step=None)
    assert verify_totp(secret, code, now=now, last_step=step) is None  # same code cannot be used twice
    assert verify_totp(secret, "12345", now=now, last_step=None) is None
    assert verify_totp(secret, "abcdef", now=now, last_step=None) is None


def test_totp_uri_is_an_otpauth_uri():
    uri = totp_uri(b"\x01" * 20, account="alice@example.com", issuer="Acme Compliance")
    assert uri.startswith("otpauth://totp/Acme%20Compliance:alice%40example.com?secret=AEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIB")
    assert "issuer=Acme%20Compliance" in uri and "period=30" in uri


def test_password_hash_round_trip_and_uniqueness():
    h1, h2 = hash_password("correct horse"), hash_password("correct horse")
    assert h1 != h2 and h1.startswith("scrypt$")
    assert check_password("correct horse", h1)
    assert not check_password("wrong horse", h1)
    assert not check_password("correct horse", "garbage")


def test_tokens_are_random_and_only_their_hash_is_stored():
    t1, t2 = mint_token("bpci"), mint_token("bpci")
    assert t1 != t2 and t1.startswith("bpci_") and len(t1) > 40
    assert hash_token(t1) == hash_token(t1) and hash_token(t1) != hash_token(t2)
    assert t1 not in hash_token(t1)


@pytest.mark.parametrize(
    "credential,rtype,ok",
    [
        ("ingest", "agent_session", True),
        ("ingest", "agent_action", True),
        ("ingest", "model_use", True),
        ("ingest", "evidence", True),
        ("ingest", "gate_request", True),
        ("ingest", "review", False),
        ("ingest", "approval", False),
        ("ingest", "gate_decision", False),
        ("ingest", "test_run", False),
        ("github_oidc", "test_run", True),
        ("github_oidc", "sbom", True),
        ("github_oidc", "approval", False),
        ("github_sync", "review", True),
        ("github_sync", "approval", True),
        ("github_sync", "gate_decision", False),
        ("portal_mfa", "gate_decision", True),
        ("portal_mfa", "agent_action", False),
    ],
)
def test_trust_matrix(credential, rtype, ok):
    if ok:
        assert authorise(credential, rtype) == CREDENTIALS[credential].assurance
    else:
        with pytest.raises(TrustError):
            authorise(credential, rtype)


def test_assurance_comes_from_the_credential_never_the_caller():
    assert authorise("ingest", "agent_action") == "declared"
    assert authorise("github_oidc", "scan") == "ci_verified"
    assert authorise("github_sync", "merge") == "platform_verified"
    assert authorise("portal_mfa", "risk_acceptance") == "human_mfa"
    with pytest.raises(TrustError):
        authorise("anonymous", "log")
