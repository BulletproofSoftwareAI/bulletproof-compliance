"""GitHub Actions OIDC tokens: the credential that makes CI evidence `ci_verified`.

A workflow with `permissions: id-token: write` can ask GitHub for a JWT naming
the repository, workflow, ref and commit it is running for. GitHub signs it
with RS256; we check the signature against GitHub's published JWKS and then
check issuer, audience and lifetime. Nothing else is accepted: no `none`, no
HMAC, no keys taken from the token header.

A valid signature only proves *some* workflow in the repository ran. Anyone who
can push a branch can add a workflow there and get a token for it, so the
token's ref and workflow are then checked against the project's CI policy
(`policy_problem`): by default only a workflow file of the repository itself,
running on its main or master branch, is trusted.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from fnmatch import fnmatchcase
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from ..core.signing import b64url_decode

GITHUB_ISSUER = "https://token.actions.githubusercontent.com"
MAX_TOKEN_BYTES = 16 * 1024
MIN_RSA_BITS = 2048
# Claims copied into a record's attrs under "ci". The caller cannot set them.
CI_CLAIMS = ("repository", "repository_id", "ref", "sha", "workflow_ref", "job_workflow_ref",
             "run_id", "run_attempt", "event_name", "actor", "environment")
# Refs trusted when a project's CI policy names none. Pull-request and feature-branch refs are not:
# their workflow files are written by whoever pushed the branch.
DEFAULT_CI_REFS = ("refs/heads/main", "refs/heads/master")


class OidcError(PermissionError):
    """The token is not a valid GitHub Actions OIDC token for this server."""


def _b64_int(value: str) -> int:
    return int.from_bytes(b64url_decode(value), "big")


def _load_jwks(doc: Any) -> dict[str, rsa.RSAPublicKey]:
    keys: dict[str, rsa.RSAPublicKey] = {}
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        raise OidcError("JWKS document has no keys")
    for jwk in doc["keys"]:
        if not isinstance(jwk, dict) or jwk.get("kty") != "RSA" or not isinstance(jwk.get("kid"), str):
            continue
        if jwk.get("use", "sig") != "sig" or jwk.get("alg", "RS256") != "RS256":
            continue
        try:
            key = rsa.RSAPublicNumbers(_b64_int(jwk["e"]), _b64_int(jwk["n"])).public_key()
        except (KeyError, ValueError, TypeError):
            continue
        if key.key_size >= MIN_RSA_BITS:
            keys[jwk["kid"]] = key
    return keys


def _default_fetch(issuer: str) -> Any:
    import httpx  # server extra only

    resp = httpx.get(f"{issuer}/.well-known/jwks", timeout=10, follow_redirects=False)
    resp.raise_for_status()
    return resp.json()


class GitHubOidc:
    def __init__(
        self,
        audience: str,
        *,
        issuer: str = GITHUB_ISSUER,
        fetch_jwks: Callable[[str], Any] | None = None,
        leeway_s: int = 60,
        refetch_after_s: int = 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not audience:
            raise ValueError("an OIDC audience is required")
        self.audience = audience
        self.issuer = issuer
        self._fetch = fetch_jwks or _default_fetch
        self._leeway = leeway_s
        self._refetch_after = refetch_after_s
        self._clock = clock
        self._keys: dict[str, rsa.RSAPublicKey] = {}
        self._fetched_at: float | None = None
        self._lock = threading.Lock()

    def _key(self, kid: str) -> rsa.RSAPublicKey:
        with self._lock:
            if kid not in self._keys:
                # Unknown kid: GitHub may have rotated. Refetch, but not more than once a minute,
                # so a stream of junk tokens cannot turn us into a JWKS request amplifier.
                now = self._clock()
                if self._fetched_at is None or now - self._fetched_at >= self._refetch_after:
                    self._fetched_at = now
                    try:
                        self._keys = _load_jwks(self._fetch(self.issuer))
                    except OidcError:
                        raise
                    except Exception as exc:
                        raise OidcError(f"could not fetch GitHub's signing keys: {type(exc).__name__}") from exc
            key = self._keys.get(kid)
        if key is None:
            raise OidcError("token signed by an unknown key")
        return key

    def verify(self, token: str) -> dict[str, Any]:
        """Return the token's claims, or raise OidcError."""
        if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
            raise OidcError("malformed token")
        parts = token.split(".")
        if len(parts) != 3:
            raise OidcError("malformed token")
        try:
            header = json.loads(b64url_decode(parts[0]))
            claims = json.loads(b64url_decode(parts[1]))
            signature = b64url_decode(parts[2])
        except (ValueError, UnicodeDecodeError) as exc:
            raise OidcError("malformed token") from exc
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise OidcError("malformed token")
        if header.get("alg") != "RS256":
            raise OidcError(f"unsupported algorithm {header.get('alg')!r}")
        if set(header) - {"alg", "kid", "typ", "x5t"}:
            raise OidcError("unexpected token header fields")  # e.g. jwk/jku/x5u: keys we must never trust
        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise OidcError("token has no key id")
        key = self._key(kid)
        try:
            key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as exc:
            raise OidcError("bad token signature") from exc
        self._check_claims(claims)
        return claims

    def _check_claims(self, claims: dict[str, Any]) -> None:
        now = self._clock()
        if claims.get("iss") != self.issuer:
            raise OidcError("wrong issuer")
        aud = claims.get("aud")
        if not (aud == self.audience or (isinstance(aud, list) and self.audience in aud)):
            raise OidcError("token is for a different audience")
        for name in ("exp", "iat"):
            if type(claims.get(name)) is not int:
                raise OidcError(f"token has no {name}")
        if claims["exp"] < now - self._leeway:
            raise OidcError("token expired")
        if claims["iat"] > now + self._leeway or claims.get("nbf", claims["iat"]) > now + self._leeway:
            raise OidcError("token not valid yet")
        repo = claims.get("repository")
        if not isinstance(repo, str) or repo.count("/") != 1:
            raise OidcError("token names no repository")
        for name in ("sha", "ref", "workflow_ref"):
            if not isinstance(claims.get(name), str):
                raise OidcError(f"token has no {name}")


def _own_workflow(value: str, repository: str, ref: str) -> bool:
    """Whether `value` names a workflow file of `repository` itself at exactly `ref`."""
    prefix, suffix = f"{repository}/.github/workflows/", f"@{ref}"
    if not (value.startswith(prefix) and value.endswith(suffix) and len(value) > len(prefix) + len(suffix)):
        return False
    return "/" not in value[len(prefix):-len(suffix)]


def policy_problem(claims: dict[str, Any], policy: dict[str, Any]) -> str | None:
    """Why a verified token's repository id, ref or workflow is not trusted by the project's CI policy.

    `policy` is Store.ci_policy(): `refs` and `workflows` are lists of patterns (`*` matches any run of
    characters). With no `refs`, DEFAULT_CI_REFS apply. With no `workflows`, the workflow must be a file
    of the repository itself at the token's own ref. Both `workflow_ref` (the workflow that started the
    run) and `job_workflow_ref` (the file the job is defined in, which differs for a reusable workflow)
    must pass, so an untrusted caller cannot borrow a trusted reusable workflow. Returns None when trusted.
    """
    repo, ref = claims["repository"], claims["ref"]
    bound = (policy.get("repository_ids") or {}).get(repo)
    if bound is not None and claims.get("repository_id") != bound:
        return (f"repository {repo} no longer has the id this project recorded for it (renamed, transferred "
                "or recreated); an admin must run `bpcd project ci-policy` with --forget-repository-ids")
    refs = policy.get("refs") or list(DEFAULT_CI_REFS)
    if not any(fnmatchcase(ref, pattern) for pattern in refs):
        return (f"ref {ref} is not trusted by this project's CI policy (trusted: {', '.join(refs)}); CI "
                "evidence is accepted only from those refs")
    workflows = policy.get("workflows") or []
    for name in ("workflow_ref", "job_workflow_ref"):
        value = claims.get(name)
        if value is None and name == "job_workflow_ref":
            continue
        if not isinstance(value, str):
            return f"token has no usable {name}"
        trusted = any(fnmatchcase(value, pattern) for pattern in workflows) if workflows \
            else _own_workflow(value, repo, ref)
        if not trusted:
            return f"{name} {value[:200]} is not trusted by this project's CI policy"
    return None


def ci_attrs(claims: dict[str, Any]) -> dict[str, Any]:
    """The server-set CI context stored with every ci_verified record."""
    out: dict[str, Any] = {}
    for name in CI_CLAIMS:
        value = claims.get(name)
        if isinstance(value, str) and value:
            out[name] = value[:512]
    return out
