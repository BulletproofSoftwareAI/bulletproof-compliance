"""GitHub sync: PRs, reviews and merges become platform_verified records, idempotently."""

import json

import pytest

from bpc.core.verify import verify_bundle
from bpc.core.bundle import export_bundle
from bpc.server.github import GitHubError, GitHubSync, ai_coauthors, gh_ts

from ..fake_github import API, FakeGitHub, FakePR, commit, review

REPO = "acme/api"


@pytest.fixture
def gh():
    g = FakeGitHub()
    g.add(REPO, FakePR(
        7, "Add rate limiter", "alice", "c2" * 20, head_ref="feat/rl",
        commits=[commit("c1" * 20, "feat: limiter\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"),
                 commit("c2" * 20, "test: cover limiter\n\nCo-Authored-By: Bob <bob@acme.test>",
                        date="2026-10-24T09:10:00Z")],
        reviews=[review(1, "bob", "CHANGES_REQUESTED", "c1" * 20), review(2, "bob", "APPROVED", "c2" * 20),
                 review(3, "alice", "APPROVED", "c2" * 20), review(4, "carol", "PENDING", "c2" * 20)],
        merged_at="2026-10-24T10:00:00Z", merged_by="bob", merge_commit_sha="m1" * 20))
    return g


def sync(ledger, gh, project="api"):
    return GitHubSync(ledger, client=gh.client(), api=API).sync_repo(project, REPO)


def by_type(ledger, project="api"):
    out = {}
    for r in ledger.records(project):
        out.setdefault(r["type"], []).append(r)
    return out


def test_sync_records_change_reviews_and_merge(ledger, gh):
    rep = sync(ledger, gh)
    assert (rep.pulls, rep.appended, rep.replayed, rep.conflicts, rep.errors) == (1, 5, 0, 0, [])
    recs = by_type(ledger)
    assert {k: len(v) for k, v in recs.items()} == {"change": 1, "review": 1, "approval": 2, "merge": 1}
    assert all(r["assurance"] == "platform_verified" and r["actor_kind"] == "system"
               for rs in recs.values() for r in rs)
    change = recs["change"][0]
    assert change["attrs"]["ai_coauthors"] == ["Claude Opus 5.5 <noreply@anthropic.com>"]
    assert change["attrs"]["head_sha"] == "c2" * 20 and change["client_ts"] == "2026-10-24T09:10:00.000000Z"
    commits = json.loads(ledger.read_payload("api", change["seq"]))["commits"]
    assert [c["sha"] for c in commits] == ["c1" * 20, "c2" * 20]
    independent = {r["attrs"]["reviewer"]: r["attrs"]["independent"] for r in recs["approval"]}
    assert independent == {"bob": True, "alice": False}  # self-approval is recorded, but marked
    merge = recs["merge"][0]["attrs"]
    assert merge["merged_by"] == "bob" and merge["merge_commit_sha"] == "m1" * 20
    assert ledger.actor_identity(recs["merge"][0]["actor_ref"]) == "github:bob"


def test_resync_is_a_no_op(ledger, gh):
    sync(ledger, gh)
    size = ledger.size("api")
    rep = sync(ledger, gh)
    assert (rep.appended, rep.replayed) == (0, 5) and ledger.size("api") == size


def test_new_push_and_dismissed_review_append_new_records(ledger, gh):
    sync(ledger, gh)
    pr = gh.repos[REPO][0]
    pr.head_sha = "c3" * 20
    pr.commits.append(commit("c3" * 20, "fix", date="2026-10-24T11:00:00Z"))
    pr.reviews[1]["state"] = "DISMISSED"
    rep = sync(ledger, gh)
    assert rep.appended == 2
    recs = by_type(ledger)
    assert [r["attrs"]["head_sha"] for r in recs["change"]] == ["c2" * 20, "c3" * 20]
    assert [r["attrs"]["state"] for r in recs["review"]] == ["CHANGES_REQUESTED", "DISMISSED"]


def test_edited_title_for_same_head_is_a_conflict_not_a_rewrite(ledger, gh):
    sync(ledger, gh)
    gh.repos[REPO][0].title = "Renamed"
    rep = sync(ledger, gh)
    assert rep.conflicts == 1 and rep.appended == 0
    assert by_type(ledger)["change"][0]["attrs"]["title"] == "Add rate limiter"


def test_pagination_is_followed(ledger):
    g = FakeGitHub()
    g.page_size = 2
    for n in range(1, 6):
        g.add(REPO, FakePR(n, f"pr {n}", "alice", f"{n:040d}", commits=[commit(f"{n:040d}", "x")]))
    rep = GitHubSync(ledger, client=g.client(), api=API).sync_repo("api", REPO)
    assert rep.pulls == 5 and rep.appended == 5


def test_pagination_link_off_the_api_is_refused(ledger):
    g = FakeGitHub()
    g.add(REPO, FakePR(1, "x", "a", "1" * 40))
    original = g.handle

    def evil(request):
        resp = original(request)
        if request.url.path.endswith("/pulls"):
            resp.headers["link"] = '<https://evil.example/steal>; rel="next"'
        return resp
    g.handle = evil
    with pytest.raises(GitHubError, match="off the GitHub API"):
        GitHubSync(ledger, client=g.client(), api=API).sync_repo("api", REPO)


def test_one_failing_pr_does_not_stop_the_others(ledger, gh):
    gh.add(REPO, FakePR(8, "other", "carol", "d" * 40, commits=[commit("d" * 40, "x")]))
    gh.fail_paths.add(f"/repos/{REPO}/pulls/7/reviews")
    rep = sync(ledger, gh)
    assert len(rep.errors) == 1 and "acme/api#7" in rep.errors[0]
    assert any(r["attrs"].get("pr") == 8 for r in ledger.records("api"))


def test_repo_listing_failure_raises(ledger):
    with pytest.raises(GitHubError, match="HTTP 404"):
        GitHubSync(ledger, client=FakeGitHub().client(), api=API).sync_repo("api", "acme/missing")


def test_synced_ledger_still_verifies(ledger, gh, tmp_path, signer):
    sync(ledger, gh)
    out = export_bundle(ledger, tmp_path / "b.tar")
    report = verify_bundle(out, anchor_public_key=signer.public_key)
    assert report.ok, report.errors


def test_helpers():
    assert gh_ts("2026-01-02T03:04:05Z") == "2026-01-02T03:04:05.000000Z"
    assert gh_ts(None) is None
    assert ai_coauthors(["x\n\nCo-authored-by: Copilot <c@github.com>\nCo-Authored-By: Jo <jo@x.y>"]) == [
        "Copilot <c@github.com>"]
