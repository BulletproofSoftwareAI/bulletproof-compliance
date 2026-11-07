"""GitHub sync: bpcd reads pull requests, reviews and merges itself.

Reviews and approvals are the evidence an agent would most like to forge, so
they never come through an ingest token. bpcd fetches them from the GitHub API
with its own read-only token and records them as `platform_verified`.

Each observation has a deterministic idempotency key, so re-running the sync
is a no-op. A key is tied to the state it describes (a PR head commit, a
review's state), so a new push or a dismissed review appends a new record
instead of rewriting an old one.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from ..core.ledger import IdempotencyConflict, Ledger
from ..core.timefmt import TS_FORMAT
from .trust import CREDENTIALS, authorise

MAX_PAGES = 10
_TRAILER_RE = re.compile(r"^co-authored-by:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')
# Who counts as an AI co-author in a Co-Authored-By trailer. This is *declared*
# authorship: anyone can type a trailer, so it is evidence of disclosure, not proof.
_AI_HINTS = ("claude", "anthropic", "copilot", "openai", "codex", "gemini", "cursor", "devin", "[bot]",
             "noreply@anthropic.com")


class GitHubError(RuntimeError):
    pass


@dataclass
class SyncReport:
    repos: int = 0
    pulls: int = 0
    appended: int = 0
    replayed: int = 0
    conflicts: int = 0
    errors: list[str] = field(default_factory=list)


def gh_ts(value: str | None) -> str | None:
    """GitHub's 2026-01-02T03:04:05Z → the ledger's microsecond form."""
    if not value:
        return None
    return datetime.fromisoformat(value).astimezone(UTC).strftime(TS_FORMAT)


def ai_coauthors(messages: list[str]) -> list[str]:
    found: set[str] = set()
    for msg in messages:
        for who in _TRAILER_RE.findall(msg or ""):
            if any(h in who.lower() for h in _AI_HINTS):
                found.add(who[:200])
    return sorted(found)


class GitHubSync:
    def __init__(self, ledger: Ledger, *, client: Any, api: str = "https://api.github.com") -> None:
        """`client` is an httpx.Client carrying the Authorization header."""
        self.ledger = ledger
        self.client = client
        self.api = api.rstrip("/")
        self._cred = CREDENTIALS["github_sync"]

    # ── HTTP ────────────────────────────────────────────────────────────────

    def _get(self, url: str) -> Any:
        resp = self.client.get(url, headers={"Accept": "application/vnd.github+json",
                                             "X-GitHub-Api-Version": "2022-11-28"})
        if resp.status_code != 200:
            raise GitHubError(f"GET {url.split('?')[0]} → HTTP {resp.status_code}")
        return resp

    def _paged(self, url: str) -> list[Any]:
        out: list[Any] = []
        for _ in range(MAX_PAGES):
            resp = self._get(url)
            out.extend(resp.json())
            m = _NEXT_RE.search(resp.headers.get("link", ""))
            if not m:
                break
            url = m.group(1)
            if not url.startswith(self.api + "/"):
                raise GitHubError("pagination link points off the GitHub API")
        return out

    # ── sync ────────────────────────────────────────────────────────────────

    def sync_repo(self, project: str, repo: str, report: SyncReport | None = None) -> SyncReport:
        report = report or SyncReport()
        report.repos += 1
        base = f"{self.api}/repos/{repo}"
        pulls = self._paged(f"{base}/pulls?state=all&sort=updated&direction=desc&per_page=50")
        for pr in pulls:
            report.pulls += 1
            try:
                self._sync_pull(project, repo, base, pr, report)
            except GitHubError as exc:
                report.errors.append(f"{repo}#{pr.get('number')}: {exc}")
        return report

    def _sync_pull(self, project: str, repo: str, base: str, pr: dict[str, Any], report: SyncReport) -> None:
        n = int(pr["number"])
        author = (pr.get("user") or {}).get("login") or "unknown"
        commits = self._paged(f"{base}/pulls/{n}/commits?per_page=100")
        commit_rows = [
            {"sha": c["sha"], "author": (c.get("author") or {}).get("login"),
             "message": (c.get("commit") or {}).get("message", "").split("\n", 1)[0][:200],
             "coauthors": ai_coauthors([(c.get("commit") or {}).get("message", "")])}
            for c in commits
        ]
        head_sha = pr["head"]["sha"]
        head_commit = next((c for c in commits if c.get("sha") == head_sha), commits[-1] if commits else {})
        head_date = ((head_commit.get("commit") or {}).get("committer") or {}).get("date")
        self._record(project, "change", f"gh:{repo}#{n}@{head_sha}", actor=f"github:{author}",
                     client_ts=gh_ts(head_date), report=report,
                     attrs={"repo": repo, "pr": n, "title": (pr.get("title") or "")[:200], "author": author,
                            "head_sha": head_sha, "head_ref": pr["head"]["ref"][:200],
                            "base_ref": pr["base"]["ref"][:200], "url": pr.get("html_url", "")[:300],
                            "commit_count": len(commit_rows),
                            "ai_coauthors": ai_coauthors([(c.get("commit") or {}).get("message", "")
                                                          for c in commits])[:20]},
                     payload=json.dumps({"commits": commit_rows}, sort_keys=True).encode())

        for rv in self._paged(f"{base}/pulls/{n}/reviews?per_page=100"):
            reviewer = (rv.get("user") or {}).get("login") or "unknown"
            state = rv.get("state", "")
            if state == "PENDING":
                continue
            self._record(project, "approval" if state == "APPROVED" else "review",
                         f"gh:{repo}#{n}:review:{rv['id']}:{state}", actor=f"github:{reviewer}",
                         client_ts=gh_ts(rv.get("submitted_at")), report=report,
                         attrs={"repo": repo, "pr": n, "reviewer": reviewer, "author": author, "state": state,
                                "commit_id": rv.get("commit_id"), "independent": reviewer != author})

        if pr.get("merged_at"):
            full = self._get(f"{base}/pulls/{n}").json()
            merged_by = (full.get("merged_by") or {}).get("login") or "unknown"
            self._record(project, "merge", f"gh:{repo}#{n}:merge", actor=f"github:{merged_by}",
                         client_ts=gh_ts(full.get("merged_at")), report=report,
                         attrs={"repo": repo, "pr": n, "merged_by": merged_by, "author": author,
                                "merge_commit_sha": full.get("merge_commit_sha"), "head_sha": head_sha,
                                "base_ref": pr["base"]["ref"][:200]})

    def _record(self, project: str, rtype: str, key: str, *, actor: str, client_ts: str | None,
                attrs: dict[str, Any], report: SyncReport, payload: bytes | None = None) -> None:
        assurance = authorise("github_sync", rtype)
        try:
            res = self.ledger.append(project, type=rtype, actor=actor, actor_kind=self._cred.actor_kind,
                                     assurance=assurance, idempotency_key=key, client_ts=client_ts,
                                     attrs=attrs, payload=payload)
        except IdempotencyConflict:
            # Same state key, different details (e.g. a PR title edited after the push we
            # recorded). The first observation stands; the ledger is never rewritten.
            report.conflicts += 1
            return
        if res.replayed:
            report.replayed += 1
        else:
            report.appended += 1
