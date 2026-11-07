"""Portal AI activity: sessions, models, AI-assisted changes and their independent-review coverage."""

import re

from bpc.core.timefmt import utc_now
from bpc.docs import agents as agent_doc
from bpc.docs import aibom
from bpc.docs.base import CheckpointRef
from bpc.server.app import run_sync_once
from bpc.server.trust import CREDENTIALS, authorise

from ..fake_github import FakePR, commit, review
from .conftest import REPO

TRAILER = "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"


def add_prs(server):
    """Beside the fixture's PR 7 (AI trailer, approved by bob, merged): a mix of AI and non-AI changes."""
    gh = server.github
    gh.add(REPO, FakePR(8, "Self-reviewed", "carol", "d8" * 20, head_ref="feat/eight",
                        commits=[commit("d8" * 20, f"work\n\n{TRAILER}")],
                        reviews=[review(81, "carol", "APPROVED", "d8" * 20)],
                        merged_at="2026-10-20T10:00:00Z", merged_by="carol", merge_commit_sha="e8" * 20))
    gh.add(REPO, FakePR(9, "Agent only", "dave", "d9" * 20, head_ref="feat/nine",
                        commits=[commit("d9" * 20, "plain message")],
                        reviews=[review(91, "erin", "APPROVED", "d9" * 20)],
                        merged_at="2026-10-21T10:00:00Z", merged_by="erin", merge_commit_sha="e9" * 20))
    gh.add(REPO, FakePR(10, "No AI at all", "dave", "da" * 20, head_ref="feat/ten",
                        commits=[commit("da" * 20, "plain")],
                        reviews=[review(101, "erin", "APPROVED", "da" * 20)],
                        merged_at="2026-10-21T11:00:00Z", merged_by="erin", merge_commit_sha="ea" * 20))
    gh.add(REPO, FakePR(11, "AI but open", "dave", "db" * 20, head_ref="feat/eleven",
                        commits=[commit("db" * 20, f"wip\n\n{TRAILER}")]))
    gh.add(REPO, FakePR(13, "Never reviewed", "frank", "dd" * 20, head_ref="feat/thirteen",
                        commits=[commit("dd" * 20, f"quick fix\n\n{TRAILER}")],
                        merged_at="2026-10-22T10:00:00Z", merged_by="frank", merge_commit_sha="ed" * 20))


def agent(server, rtype, key, **attrs):
    body = {"type": rtype, "idempotency_key": key, "attrs": {"repo": REPO, "agent": "claude-code", **attrs}}
    r = server.post_record(body)
    assert r.status_code == 201, r.text
    return r


def seed(server):
    add_prs(server)
    run_sync_once(server.svc)
    agent(server, "agent_session", "s1-start", session_id="s1", branch="feat/rl", model="claude-opus-5-5",
          event="start")
    agent(server, "agent_action", "s1-a1", session_id="s1", branch="feat/rl", tool="Bash")
    agent(server, "agent_action", "s1-a2", session_id="s1", branch="feat/rl", tool="mcp__github__create_pr")
    agent(server, "agent_session", "s1-stop", session_id="s1", branch="feat/rl", event="stop")
    agent(server, "agent_session", "s2-start", session_id="s2", branch="feat/nine", model="claude-opus-5-5")
    agent(server, "agent_session", "s3-start", session_id="s3", branch="feat/nine", model="gpt-x", agent="codex")


def tiles(text):
    return {k: v for k, v in re.findall(r'data-tile="(\w+)">([^<]*)<', text)}


def change_order(text):
    return re.findall(r'data-change="([^"]+)"', text)


def change_cell(text, change):
    row = re.search(rf'<tr data-change="{re.escape(change)}">(.*?)</tr>', text, re.S)
    assert row, change
    return row.group(1)


def test_counts_and_review_coverage_for_a_mix_of_reviewed_and_unreviewed_changes(server):
    seed(server)
    server.login("dev@acme.test")
    page = server.client.get("/projects/api/ai")
    assert page.status_code == 200
    t = page.text
    # 7 (bob approved) and 9 (agent activity on its branch, erin approved) are reviewed; 8 was approved
    # only by its own author and 13 never; 10 had no AI and 11 never merged.
    assert tiles(t) == {"sessions": "3", "models": "2", "changes": "4", "coverage": "50%"}
    assert "(2 of 4)" in t
    assert change_order(t) == [f"{REPO}#13", f"{REPO}#8", f"{REPO}#7", f"{REPO}#9"]  # gaps first, newest first
    assert "badge rejected\">no" in change_cell(t, f"{REPO}#8")
    assert "badge rejected\">no" in change_cell(t, f"{REPO}#13")
    seven = change_cell(t, f"{REPO}#7")
    assert "badge approved\">yes</span> bob" in seven and "AI co-author trailer: Claude Opus 5.5" in seven
    assert "claude-opus-5-5" in seven and "agent activity (4 records)" in seven
    nine = change_cell(t, f"{REPO}#9")
    assert "erin" in nine and "trailer" not in nine and "agent activity (2 records)" in nine
    assert "claude-opus-5-5, gpt-x" in nine
    assert "2026-10-24 10:00" in seven  # the merge time GitHub reported
    merge7 = next(r for r in server.svc.ledger.records("api") if r["type"] == "merge" and r["attrs"]["pr"] == 7)
    assert f'href="/projects/api/records/{merge7["seq"]}"' in seven
    assert "BPC-AGT-02" in t and "BPC-AGT-01" in t
    assert "BPC-SBOM-01" not in t and "BPC-CHG-01" not in t  # only the AI controls


def test_models_agents_and_tools_tables(server):
    seed(server)
    server.login("dev@acme.test")
    t = server.client.get("/projects/api/ai").text
    rows = re.findall(r'<tr data-model="([^"]+)"><td><code>[^<]*</code></td><td class="n">(\d+)</td>'
                      r'<td class="n">\d+</td>\s*<td class="n">(\d+)</td>', t)
    models = {m: (s, c) for m, s, c in rows}
    assert models == {"claude-opus-5-5": ("2", "2"), "gpt-x": ("1", "1")}  # (sessions, AI-assisted changes)
    assert list(models) == ["claude-opus-5-5", "gpt-x"]
    assert "<code>claude-code</code>" in t and "<code>codex</code>" in t
    assert "MCP server <code>github</code>: <code>create_pr</code> (1)" in t
    assert "<td><code>Bash</code></td>" in t


def test_sessions_are_newest_first_with_the_actor_and_where(server):
    seed(server)
    agent(server, "agent_session", "s4", session_id="s4", branch="main", model="m4")
    server.post_record({"type": "agent_session", "idempotency_key": "s5", "actor": "dev@acme.test",
                        "attrs": {"agent": "claude-code", "session_id": "s5"}})
    agent(server, "model_use", "no-session", model="m4")  # no session_id: not a session
    server.login("dev@acme.test")
    t = server.client.get("/projects/api/ai").text
    assert re.findall(r'data-session="([^"]+)"', t) == ["s5", "s4", "s3", "s2", "s1"]
    s5 = re.search(r'data-session="s5">(.*?)</tr>', t, re.S).group(1)
    assert "dev@acme.test" in s5 and s5.count("not sent") == 2  # no model, no repository
    s1 = re.search(r'data-session="s1">(.*?)</tr>', t, re.S).group(1)
    assert "not sent" in s1 and "feat/rl" in s1 and "claude-opus-5-5" in s1  # actor not sent by the hooks
    assert '<td class="n">4</td>' in s1  # start, two tool calls, stop
    first = next(r for r in server.svc.ledger.records("api") if r["attrs"].get("session_id") == "s1")
    assert f'href="/projects/api/records/{first["seq"]}"' in s1
    assert "Showing" not in t


def test_the_session_list_is_capped_but_the_count_is_complete(server):
    for i in range(52):
        agent(server, "agent_session", f"k{i}", session_id=f"cap{i:02d}", model="m")
    server.login("dev@acme.test")
    t = server.client.get("/projects/api/ai").text
    listed = re.findall(r'data-session="([^"]+)"', t)
    assert len(listed) == 50 and listed[0] == "cap51" and listed[-1] == "cap02"
    assert tiles(t)["sessions"] == "52" and "Showing 50 of 52." in t


def test_the_change_list_is_capped_and_merges_without_a_change_record_count_as_unreviewed(server):
    run_sync_once(server.svc)  # PR 7: AI trailer, approved by bob
    cred = CREDENTIALS["github_sync"]
    for pr in range(100, 201):
        server.svc.ledger.append("api", type="merge", actor="github:bob", actor_kind=cred.actor_kind,
                                 assurance=authorise("github_sync", "merge"), idempotency_key=f"m{pr}",
                                 attrs={"repo": REPO, "pr": pr, "merged_by": "bob"})
    server.login("dev@acme.test")
    t = server.client.get("/projects/api/ai").text
    assert tiles(t) == {"sessions": "0", "models": "0", "changes": "102", "coverage": "0%"}  # 1 of 102, rounded down
    order = change_order(t)
    assert len(order) == 100 and f"{REPO}#7" not in order and "Showing 100 of 102." in t
    assert "no change record" in change_cell(t, order[0])


def test_empty_project_shows_friendly_states(server):
    server.login("dev@acme.test")
    page = server.client.get("/projects/web/ai")
    assert page.status_code == 200
    assert tiles(page.text) == {"sessions": "0", "models": "0", "changes": "0", "coverage": "–"}
    assert page.text.count("No agent activity recorded yet") == 4
    assert "no AI-assisted changes yet" in page.text and "Showing" not in page.text


def test_hostile_names_are_escaped(server):
    run_sync_once(server.svc)
    agent(server, "agent_session", "h1", session_id="<b>sid</b>", branch="feat/rl",
          model="<script>alert(1)</script>", agent="<img src=x onerror=alert(2)>")
    agent(server, "agent_action", "h2", session_id="<b>sid</b>", tool="mcp__<i>srv</i>__<u>t</u>")
    server.login("dev@acme.test")
    t = server.client.get("/projects/api/ai").text
    for raw in ("<script>alert(1)", "<img src=x", "<b>sid", "<i>srv", "<u>t"):
        assert raw not in t, raw
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in t and "&lt;img src=x onerror=alert(2)&gt;" in t


def test_unknown_project_is_404_and_signed_out_redirects(server):
    assert server.client.get("/projects/api/ai", follow_redirects=False).headers["location"] == "/login"
    server.login("dev@acme.test")
    assert server.client.get("/projects/nope/ai").status_code == 404
    assert server.client.get("/projects/bpc.org/ai").status_code == 404


def test_the_page_matches_the_ai_bom_and_the_agent_inventory(server):
    seed(server)
    ledger = server.svc.ledger
    cp = CheckpointRef(size=ledger.size("api"), root="", time=utc_now())
    common = {"project": "api", "subject": {"scope": "project"}, "checkpoint": cp, "org_checkpoint": None,
              "org_name": "Acme", "version": 1, "supersedes": None}
    bom = aibom.build_model(ledger, **common)
    inventory = agent_doc.build_model(ledger, **common)
    server.login("dev@acme.test")
    t = server.client.get("/projects/api/ai").text
    shown = tiles(t)
    assert shown["sessions"] == str(bom["sessions"])
    assert shown["models"] == bom["checks_summary"]["models"]
    assert f'({bom["checks_summary"]["ai_changes_independently_approved"].replace("/", " of ")})' in t
    assert shown["changes"] == str(bom["approval"]["total"])
    assert sorted({m for i in inventory["identities"] for m, _ in i["models"]}) == \
        re.findall(r'data-model="([^"]+)"', t)
    assert sum(i["sessions"] for i in inventory["identities"]) == bom["sessions"]  # one identity per session here
