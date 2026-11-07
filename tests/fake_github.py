"""A small stand-in for the GitHub REST API (pulls, commits, reviews), served via httpx.MockTransport.

Responses follow the shapes documented at docs.github.com/rest/pulls. It also
mints GitHub Actions OIDC tokens with a test RSA key and serves the JWKS.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from bpc.core.signing import b64url

API = "https://api.github.test"


@dataclass
class FakePR:
    number: int
    title: str
    author: str
    head_sha: str
    head_ref: str = "feature"
    base_ref: str = "main"
    commits: list[dict[str, Any]] = field(default_factory=list)
    reviews: list[dict[str, Any]] = field(default_factory=list)
    merged_at: str | None = None
    merged_by: str | None = None
    merge_commit_sha: str | None = None


class FakeGitHub:
    def __init__(self) -> None:
        self.repos: dict[str, list[FakePR]] = {}
        self.calls: list[str] = []
        self.fail_paths: set[str] = set()
        self.page_size = 50

    def add(self, repo: str, pr: FakePR) -> FakePR:
        self.repos.setdefault(repo, []).append(pr)
        return pr

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle), headers={"Authorization": "Bearer test"})

    def _pr_json(self, repo: str, pr: FakePR) -> dict[str, Any]:
        return {
            "number": pr.number, "title": pr.title, "user": {"login": pr.author},
            "head": {"sha": pr.head_sha, "ref": pr.head_ref}, "base": {"ref": pr.base_ref},
            "html_url": f"https://github.test/{repo}/pull/{pr.number}", "updated_at": "2026-10-24T10:00:00Z",
            "merged_at": pr.merged_at, "merge_commit_sha": pr.merge_commit_sha,
            "merged_by": {"login": pr.merged_by} if pr.merged_by else None,
        }

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path)
        if path in self.fail_paths:
            return httpx.Response(502)
        parts = path.strip("/").split("/")
        if parts[0] != "repos" or len(parts) < 4:
            return httpx.Response(404)
        repo = f"{parts[1]}/{parts[2]}"
        prs = self.repos.get(repo)
        if prs is None:
            return httpx.Response(404)
        if parts[3:] == ["pulls"]:
            page = int(request.url.params.get("page", "1"))
            chunk = prs[(page - 1) * self.page_size: page * self.page_size]
            headers = {}
            if page * self.page_size < len(prs):
                headers["link"] = f'<{API}/repos/{repo}/pulls?state=all&page={page + 1}>; rel="next"'
            return httpx.Response(200, json=[self._pr_json(repo, p) for p in chunk], headers=headers)
        pr = next((p for p in prs if str(p.number) == parts[4]), None) if len(parts) > 4 else None
        if pr is None:
            return httpx.Response(404)
        tail = parts[5:]
        if tail == []:
            return httpx.Response(200, json=self._pr_json(repo, pr))
        if tail == ["commits"]:
            return httpx.Response(200, json=pr.commits)
        if tail == ["reviews"]:
            return httpx.Response(200, json=pr.reviews)
        return httpx.Response(404)


def commit(sha: str, message: str, author: str = "dev", date: str = "2026-10-24T09:00:00Z") -> dict[str, Any]:
    return {"sha": sha, "author": {"login": author},
            "commit": {"message": message, "committer": {"date": date}}}


def review(rid: int, user: str, state: str, commit_id: str, at: str = "2026-10-24T09:30:00Z") -> dict[str, Any]:
    return {"id": rid, "user": {"login": user}, "state": state, "commit_id": commit_id, "submitted_at": at}


class FakeOidcIssuer:
    """Signs GitHub-Actions-shaped OIDC JWTs with a throwaway RSA key."""

    def __init__(self, kid: str = "test-kid") -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = kid
        self.fetches = 0

    def jwks(self) -> dict[str, Any]:
        nums = self.key.public_key().public_numbers()
        def enc(i: int) -> str:
            return b64url(i.to_bytes((i.bit_length() + 7) // 8, "big"))
        return {"keys": [{"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256",
                          "n": enc(nums.n), "e": enc(nums.e)}]}

    def fetch(self, issuer: str) -> dict[str, Any]:
        self.fetches += 1
        return self.jwks()

    def token(self, *, aud: str, repository: str, sha: str = "a" * 40, header: dict | None = None,
              key=None, **overrides: Any) -> str:
        now = int(time.time())
        claims = {"iss": "https://token.actions.githubusercontent.com", "aud": aud, "iat": now, "nbf": now,
                  "exp": now + 300, "repository": repository, "repository_id": "1", "sha": sha,
                  "ref": "refs/heads/main", "workflow_ref": f"{repository}/.github/workflows/ci.yml@refs/heads/main",
                  "run_id": "42", "run_attempt": "1", "event_name": "push", "actor": "dev",
                  "sub": f"repo:{repository}:ref:refs/heads/main"}
        claims.update(overrides)
        hdr = header or {"alg": "RS256", "kid": self.kid, "typ": "JWT"}
        signing_input = f"{b64url(json.dumps(hdr).encode())}.{b64url(json.dumps(claims).encode())}"
        sig = (key or self.key).sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
        return f"{signing_input}.{b64url(sig)}"
