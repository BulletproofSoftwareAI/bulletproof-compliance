"""GitHub Actions OIDC verification: only GitHub-signed RS256 tokens for our audience pass."""

import json
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from bpc.core.signing import b64url
from bpc.server.oidc import GitHubOidc, OidcError, ci_attrs

from ..fake_github import FakeOidcIssuer

AUD = "https://bpcd.example"
REPO = "acme/api"


@pytest.fixture
def issuer():
    return FakeOidcIssuer()


@pytest.fixture
def oidc(issuer):
    return GitHubOidc(AUD, fetch_jwks=issuer.fetch)


def test_valid_token_returns_claims_and_ci_attrs(issuer, oidc):
    claims = oidc.verify(issuer.token(aud=AUD, repository=REPO, sha="b" * 40))
    assert claims["repository"] == REPO
    ci = ci_attrs(claims)
    assert ci["repository"] == REPO and ci["sha"] == "b" * 40 and ci["workflow_ref"].startswith(REPO)
    assert "aud" not in ci and "iss" not in ci


def test_audience_list_is_accepted_if_it_contains_ours(issuer, oidc):
    assert oidc.verify(issuer.token(aud=["other", AUD], repository=REPO))["repository"] == REPO


@pytest.mark.parametrize("overrides,msg", [
    ({"aud": "https://someone-else"}, "audience"),
    ({"iss": "https://evil.example"}, "issuer"),
    ({"exp": int(time.time()) - 3600}, "expired"),
    ({"iat": int(time.time()) + 3600}, "not valid yet"),
    ({"nbf": int(time.time()) + 3600}, "not valid yet"),
    ({"repository": "noslash"}, "repository"),
    ({"sha": None}, "sha"),
    ({"exp": "soon"}, "exp"),
])
def test_bad_claims_are_rejected(issuer, oidc, overrides, msg):
    with pytest.raises(OidcError, match=msg):
        oidc.verify(issuer.token(**{"aud": AUD, "repository": REPO, **overrides}))


def test_token_signed_by_another_key_is_rejected(issuer, oidc):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(OidcError, match="signature"):
        oidc.verify(issuer.token(aud=AUD, repository=REPO, key=other))


@pytest.mark.parametrize("header", [
    {"alg": "none", "kid": "test-kid"},
    {"alg": "HS256", "kid": "test-kid"},
    {"alg": "RS256"},
    {"alg": "RS256", "kid": "test-kid", "jwk": {"kty": "RSA"}},
    {"alg": "RS256", "kid": "test-kid", "jku": "https://evil.example/jwks"},
])
def test_header_attacks_are_rejected(issuer, oidc, header):
    with pytest.raises(OidcError):
        oidc.verify(issuer.token(aud=AUD, repository=REPO, header=header))


def test_alg_none_with_empty_signature_is_rejected(issuer, oidc):
    hdr = b64url(json.dumps({"alg": "none", "kid": "test-kid"}).encode())
    body = b64url(json.dumps({"iss": "https://token.actions.githubusercontent.com", "aud": AUD}).encode())
    with pytest.raises(OidcError):
        oidc.verify(f"{hdr}.{body}.")


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "!!.!!.!!", "x" * 20000, None, 42])
def test_malformed_tokens_are_rejected(oidc, token):
    with pytest.raises(OidcError):
        oidc.verify(token)


def test_unknown_kid_refetches_at_most_once_per_interval(issuer):
    now = [1000.0]
    oidc = GitHubOidc(AUD, fetch_jwks=issuer.fetch, clock=lambda: now[0], refetch_after_s=60)
    t = issuer.token(aud=AUD, repository=REPO, header={"alg": "RS256", "kid": "unknown"},
                     iat=1000, nbf=1000, exp=2000)
    for _ in range(5):
        with pytest.raises(OidcError, match="unknown key"):
            oidc.verify(t)
    assert issuer.fetches == 1
    now[0] += 61
    with pytest.raises(OidcError):
        oidc.verify(t)
    assert issuer.fetches == 2


def test_jwks_fetch_failure_fails_closed(issuer):
    def broken(_issuer):
        raise ConnectionError("down")
    oidc = GitHubOidc(AUD, fetch_jwks=broken)
    with pytest.raises(OidcError, match="could not fetch"):
        oidc.verify(issuer.token(aud=AUD, repository=REPO))


def test_weak_rsa_keys_in_jwks_are_ignored():
    weak = FakeOidcIssuer()
    weak.key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    oidc = GitHubOidc(AUD, fetch_jwks=weak.fetch)
    with pytest.raises(OidcError, match="unknown key"):
        oidc.verify(weak.token(aud=AUD, repository=REPO))


def test_audience_is_required():
    with pytest.raises(ValueError):
        GitHubOidc("")
