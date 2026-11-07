"""Portal flow: AI activity. Agent sessions, models used, and AI-assisted changes against human-review coverage.

Every number comes from the code the documents and controls use, read live
from the ledger up to its newest record:

- sessions, models, agents and tools are the AI-BOM's inventory
  (`bpc.docs.aibom.inventory` over `aibom.agent_records`): declared agent
  records only, sessions counted by distinct `session_id`;
- AI-assisted changes are the AI-BOM's `ai_changes`: every merged PR whose
  provenance model shows agent activity or an AI co-author trailer, plus every
  merge without a change record (it cannot be shown to be free of AI). A change
  counts as reviewed when its provenance check `independent-approval` holds: a
  platform-verified approval by someone other than the author, which is exactly
  how the `only_ai` control BPC-AGT-02 judges it;
- the AI controls' own results (90-day window for BPC-AGT-02) come from the
  controls engine, so the page shows where the whole-project figures and the
  control's window differ.

Agent, model and tool names are whatever the agent's tooling declared, so the
template shows them through autoescape only.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from ..controls.engine import ControlSet, evaluate
from ..core.ledger import Ledger
from ..core.timefmt import utc_now
from ..docs import aibom
from ..docs.agents import _actor
from ..docs.base import CheckpointRef

SESSION_LIMIT = 50  # sessions listed; the count is always complete
CHANGE_LIMIT = 100  # AI-assisted changes listed, gaps first; the count is always complete


def ai_controls(controls: ControlSet) -> ControlSet:
    """The controls about AI: pr_check rules limited to AI-assisted changes, and evidence of agent records."""
    picked = tuple(c for c in controls.controls
                   if (c.rule["kind"] == "pr_check" and c.rule.get("only_ai"))
                   or (c.rule["kind"] == "evidence" and set(c.rule["types"]) <= aibom.AGENT_TYPES))
    return ControlSet(controls.version, controls.title, picked)


def _sessions(ledger: Ledger, recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per distinct session_id (the AI-BOM's session count), newest start first."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for r in recs:
        sid = aibom.text_attr(r, "session_id")
        if sid:
            groups.setdefault(sid, []).append(r)
    rows = []
    for sid, group in groups.items():
        first = group[0]
        where = next((r for r in group if aibom.text_attr(r, "repo")), None)
        rows.append({
            "session_id": sid, "seq": first["seq"], "started": first["received_ts"],
            "last_seen": group[-1]["received_ts"], "records": len(group),
            "agent": next((a for r in group if (a := aibom.text_attr(r, "agent"))), aibom.UNNAMED_AGENT),
            "model": next((m for r in group if (m := aibom.text_attr(r, "model"))), None),
            "actor": _actor(ledger, first["actor_ref"])[0],
            "repo": aibom.text_attr(where, "repo") if where else None,
            "branch": aibom.text_attr(where, "branch") if where else None,
        })
    rows.sort(key=lambda s: (s["started"], s["seq"]), reverse=True)
    return rows


def _change_row(change: dict[str, Any]) -> dict[str, Any]:
    """A display row for one `ai_changes` entry whose refs are the cited records themselves."""
    refs = change["refs"]
    merge = refs[0]  # ai_changes always cites the merge record first
    agents = [r for r in refs if r["type"] in aibom.AGENT_TYPES]
    trailers = sorted({who for r in refs if r["type"] == "change" for who in r["attrs"].get("ai_coauthors", [])})
    signals = []
    if trailers:
        signals.append("AI co-author trailer: " + ", ".join(trailers))
    if agents:
        signals.append(f"agent activity ({len(agents)} records)")
    if change["detail"]:
        signals.append("no change record, so AI use cannot be ruled out")
    return {
        "repo": change["repo"], "pr": change["pr"], "title": change["title"], "seq": merge["seq"],
        "merged": merge["client_ts"] or merge["received_ts"], "reviewed": change["approved"],
        "reviewers": sorted({str(r["attrs"].get("reviewer")) for r in refs if r["type"] == "approval"}),
        "signals": signals,
        "models": sorted({m for r in agents if (m := aibom.text_attr(r, "model"))}),
    }


def ai_activity(ledger: Ledger, project: str, controls: ControlSet) -> dict[str, Any]:
    """Everything the AI activity page shows, from the AI-BOM's and the controls engine's own functions."""
    as_of = utc_now()
    cp = CheckpointRef(size=ledger.size(project), root="", time=as_of)
    recs = aibom.agent_records(ledger, project, cp)
    inv = aibom.inventory(recs, project)
    changes = [_change_row(c) for c in aibom.ai_changes(ledger, project, cp, None, lambda rec: rec)]
    reviewed = sum(1 for c in changes if c["reviewed"])
    per_model = Counter(m for c in changes for m in c["models"])
    changes.sort(key=lambda c: c["merged"], reverse=True)
    changes.sort(key=lambda c: c["reviewed"])  # stable: gaps first, newest merge first within each group
    sessions = _sessions(ledger, recs)
    return {
        "sessions": sessions[:SESSION_LIMIT], "session_count": inv["sessions"],
        "models": [{**m, "changes": per_model[m["name"]]} for m in inv["models"]],
        "agents": inv["agents"], "tools": inv["tools"], "servers": inv["servers"], "actions": inv["actions"],
        "changes": changes[:CHANGE_LIMIT], "change_count": len(changes), "reviewed": reviewed,
        "coverage": reviewed * 100 // len(changes) if changes else None,  # rounded down: never shows a gap as 100%
        "results": evaluate(ledger, project, ai_controls(controls), as_of=as_of, upto_seq=cp.size),
    }


def mount_ai(app: FastAPI, *, svc_of: Callable, session: Callable, page: Callable, checked_form: Callable,
             forbidden: Callable, refresh_mfa: Callable) -> None:

    @app.get("/projects/{project}/ai", response_class=HTMLResponse)
    def ai_page(project: str, request: Request) -> Response:
        s = session(request)
        if s is None:
            return RedirectResponse("/login", status_code=303)
        svc = svc_of(request)
        proj = svc.store.project(project)
        if proj is None:
            return forbidden(request, "No such project.", 404)
        return page(request, "ai.html", {"project": proj, **ai_activity(svc.ledger, project, svc.controls),
                                         "session_limit": SESSION_LIMIT, "change_limit": CHANGE_LIMIT}, s)
