"""Evaluate internal controls against the ledger, then roll results up to framework requirements.

A control is judged only on records it can trust for its purpose: each rule
names the assurance levels it accepts, so an agent declaring "tests passed"
never satisfies a control that needs CI-verified results. Every result cites
the ledger records it rests on, and evaluation is a pure function of the
records up to a given sequence number and time, so a report can be
regenerated exactly from the checkpoint it cites.

Statuses: satisfied, failing, stale (the newest evidence is past its freshness
window), no_population (nothing happened that the control applies to, such as
no merges in the window) and risk_accepted (failing or stale, but a person other
than the requester accepted the risk with MFA, until a date). Requirements roll
up as met, accepted, gap, attention, no_activity or not_covered (no control
maps to them). A law's entries roll up as evidence_incomplete or no_evidence instead: the ledger links no
passing test to an entry, so it never reads as shown, let alone met (laws.py).

Organisation-wide records (policy approvals, access reviews) live in the
reserved ledger project ORG_PROJECT and count for every project.
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any

from ..core.ledger import Ledger
from ..core.timefmt import TS_FORMAT, ascii_ts, check_ts, is_ts, utc_now
from ..docs.provenance import CheckpointRef, ProvenanceError, build_model
from .frameworks import FRAMEWORKS, FrameworkError, requirements
from .laws import with_law_mappings

log = logging.getLogger("bpc.controls")

DEFAULT_CONTROLS = Path(__file__).resolve().parent / "controls.json"
PR_CHECKS = frozenset({"independent-approval", "approval-covers-final-head", "ci-on-final-head",
                       "approved-before-merge"})
ASSURANCE = frozenset({"declared", "ci_verified", "platform_verified", "human_mfa", "system"})
RELATIONSHIPS = frozenset({"equivalent-to", "subset-of", "superset-of", "intersects-with"})
MAX_LIST = 50  # failing items listed per control; the count is always complete
ORG_PROJECT = "bpc.org"  # organisation-wide records; store refuses projects named bpc.*
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _for_log(value: object) -> str:
    """A value from a request or a record (a project, an agent's repo name) for one log line: line breaks
    are written escaped, so text an agent chose cannot start a forged log entry."""
    return str(value).replace("\r", "\\r").replace("\n", "\\n")


class ControlError(ValueError):
    pass


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    owner: str
    frequency: str
    procedure: str
    rule: dict[str, Any]
    mappings: tuple[dict[str, str], ...]


@dataclass(frozen=True)
class ControlSet:
    version: str
    title: str
    controls: tuple[Control, ...]

    def get(self, control_id: str) -> Control | None:
        return next((c for c in self.controls if c.id == control_id), None)


def _rule_problem(rule: dict[str, Any]) -> str | None:
    kind = rule.get("kind")
    if kind == "pr_check":
        checks = rule.get("checks")
        if not checks or not set(checks) <= PR_CHECKS:
            return f"checks must be a non-empty subset of {sorted(PR_CHECKS)}"
        if not isinstance(rule.get("window_days"), int) or rule["window_days"] < 1:
            return "window_days must be a positive integer"
        if not isinstance(rule.get("only_ai", False), bool):
            return "only_ai must be true or false"
    elif kind == "evidence":
        if not rule.get("types") or not all(isinstance(t, str) for t in rule["types"]):
            return "types must list record types"
        if not rule.get("assurance") or not set(rule["assurance"]) <= ASSURANCE:
            return f"assurance must be a non-empty subset of {sorted(ASSURANCE)}"
        if not isinstance(rule.get("freshness_days"), int) or rule["freshness_days"] < 1:
            return "freshness_days must be a positive integer"
        attrs = rule.get("attrs", {})
        if not isinstance(attrs, dict) or not all(isinstance(v, list) and v for v in attrs.values()):
            return "attrs must map attribute names to non-empty lists of accepted values"
    else:
        return f"unknown rule kind {kind!r}"
    return None


def parse_controls(data: dict[str, Any]) -> ControlSet:
    """Validate a controls document; every mapping must name a requirement that exists."""
    out: list[Control] = []
    for raw in data.get("controls", []):
        cid = raw.get("id")
        if not isinstance(cid, str) or not cid:
            raise ControlError("every control needs an id")
        if any(c.id == cid for c in out):
            raise ControlError(f"duplicate control id {cid}")
        for key in ("title", "owner", "frequency", "procedure"):
            if not isinstance(raw.get(key), str) or not raw[key]:
                raise ControlError(f"{cid}: {key} is required")
        problem = _rule_problem(raw.get("rule") or {})
        if problem:
            raise ControlError(f"{cid}: {problem}")
        for m in raw.get("mappings", []):
            fw, req, rel = m.get("framework"), m.get("requirement"), m.get("relationship")
            if fw not in FRAMEWORKS:
                raise ControlError(f"{cid}: unknown framework {fw!r}")
            if req not in requirements(fw):
                raise ControlError(f"{cid}: {fw} has no requirement {req!r}")
            if rel not in RELATIONSHIPS:
                raise ControlError(f"{cid}: relationship must be one of {sorted(RELATIONSHIPS)}")
        out.append(Control(cid, raw["title"], raw["owner"], raw["frequency"], raw["procedure"], dict(raw["rule"]),
                           tuple(dict(m) for m in raw.get("mappings", []))))
    if not out:
        raise ControlError("no controls defined")
    return ControlSet(str(data.get("version", "")), str(data.get("title", "")), tuple(out))


@cache
def default_controls() -> ControlSet:
    return load_controls(DEFAULT_CONTROLS)


def _read_controls_file(path: Path | str) -> bytes:
    """The controls file's bytes. It is public configuration the operator chose, so a symbolic link to it is
    followed (as before); it is opened without blocking and must be a regular file on that descriptor, so a
    FIFO or a directory is refused instead of hanging or failing later."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read()
    finally:
        os.close(fd)


def load_controls(path: Path | str) -> ControlSet:
    try:
        data = json.loads(_read_controls_file(path))
    except (OSError, ValueError) as exc:
        raise ControlError(f"cannot read controls from {path}: {exc}") from exc
    try:
        parse_controls(data)  # the file as it is, so that an error names what is in it
        return parse_controls(with_law_mappings(data))
    except FrameworkError as exc:
        raise ControlError(str(exc)) from exc


# ── evaluation ───────────────────────────────────────────────────────────────


@dataclass
class ControlResult:
    control: str
    title: str
    status: str
    detail: str
    population: int = 0
    failing_count: int = 0
    failing: list[dict[str, Any]] = field(default_factory=list)
    cite: list[int] = field(default_factory=list)  # seqs in the project's own chain
    last_evidence: str | None = None
    cite_org: list[int] = field(default_factory=list)  # seqs in the bpc.org chain

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def _ts(value: str) -> datetime:
    return datetime.strptime(value, TS_FORMAT)


def _minus(as_of: str, days: int) -> str:
    return (_ts(as_of) - timedelta(days=days)).strftime(TS_FORMAT)


class _Context:
    """The records visible to one evaluation, and per-PR provenance models shared between controls."""

    def __init__(self, ledger: Ledger, project: str, as_of: str, upto_seq: int, org_upto_seq: int | None) -> None:
        self.ledger, self.project, self.as_of = ledger, project, as_of
        self.records = [r for r in ledger.records(project) if r["seq"] <= upto_seq and r["received_ts"] <= as_of]
        # received_ts never goes backwards within a project, so this is also the cut-off for the PR models
        self.upto = max((r["seq"] for r in self.records), default=0)
        self.org = [] if project == ORG_PROJECT else \
            [r for r in ledger.records(ORG_PROJECT) if r["received_ts"] <= as_of
             and (org_upto_seq is None or r["seq"] <= org_upto_seq)]
        self._models: dict[tuple[str, int], dict[str, Any] | str] = {}

    def model(self, repo: str, pr: int) -> dict[str, Any] | str:
        key = (repo, pr)
        if key not in self._models:
            ref = CheckpointRef(size=self.upto, root="", time=self.as_of)
            try:
                self._models[key] = build_model(self.ledger, project=self.project, repo=repo, pr=pr,
                                                checkpoint=ref, org_name="")
            except ProvenanceError as exc:
                self._models[key] = str(exc)
            except Exception as exc:  # one record must never take the evaluation down: fail this PR only
                log.exception("provenance model for %s#%s in project %s failed", _for_log(repo), _for_log(pr),
                              _for_log(self.project))
                self._models[key] = f"the provenance model could not be built ({type(exc).__name__})"
        return self._models[key]


def _pr_check(ctx: _Context, c: Control) -> ControlResult:
    rule = c.rule
    since = _minus(ctx.as_of, rule["window_days"])
    merges = {}
    for r in ctx.records:
        a = r["attrs"]
        if r["type"] == "merge" and r["received_ts"] >= since and isinstance(a.get("repo"), str) \
                and isinstance(a.get("pr"), int):
            merges.setdefault((a["repo"], a["pr"]), r)
    population, failing, cite = 0, [], set()
    for (repo, pr), merge in sorted(merges.items()):
        model = ctx.model(repo, pr)
        if isinstance(model, str):
            population += 1
            failing.append({"repo": repo, "pr": pr, "merge_seq": merge["seq"], "failed": ["change-record"],
                            "detail": model})
            continue
        if rule.get("only_ai") and not model["ai"]["involved"]:
            continue
        population += 1
        checks = {ch["id"]: ch for ch in model["checks"]}
        bad = [cid for cid in rule["checks"] if checks[cid]["state"] != "satisfied"]
        if bad:
            failing.append({"repo": repo, "pr": pr, "merge_seq": merge["seq"], "failed": bad})
        else:
            cite.add(merge["seq"])
            for cid in rule["checks"]:
                cite.update(checks[cid]["cite"])
    scope = "AI-assisted changes" if rule.get("only_ai") else "changes"
    if population == 0:
        return ControlResult(c.id, c.title, "no_population",
                             f"No {scope} merged in the last {rule['window_days']} days.")
    if failing:
        return ControlResult(c.id, c.title, "failing",
                             f"{len(failing)} of {population} merged {scope} fail: {', '.join(rule['checks'])}.",
                             population, len(failing), failing[:MAX_LIST], sorted(cite))
    return ControlResult(c.id, c.title, "satisfied",
                         f"All {population} merged {scope} in the last {rule['window_days']} days pass.",
                         population, 0, [], sorted(cite))


def made_at(rec: dict[str, Any]) -> str:
    """When evidence counts as made: the time its sender gave, if that is before its arrival, else its arrival. A
    record can arrive long after it was made; the sender's word can make it older, never fresher."""
    sent, received = rec["client_ts"], rec["received_ts"]
    return min(ascii_ts(sent), received) if is_ts(sent) else received


def _evidence(ctx: _Context, c: Control) -> ControlResult:
    rule = c.rule
    wanted = [r for r in ctx.records + ctx.org if r["type"] in rule["types"] and r["assurance"] in rule["assurance"]
              and all(r["attrs"].get(k) in v for k, v in rule.get("attrs", {}).items())
              and not expired(r, ctx.as_of)]
    what = "/".join(rule["types"]) + (f" ({', '.join(f'{k}={v[0]}' for k, v in rule['attrs'].items())})"
                                      if rule.get("attrs") else "")
    accepted = ", ".join(rule["assurance"])
    if not wanted:
        return ControlResult(c.id, c.title, "failing", f"No {what} evidence with assurance {accepted}.")
    newest = max(wanted, key=lambda r: (made_at(r), r["seq"]))
    where = "cite" if newest["project"] == ctx.project else "cite_org"
    fresh_from = _minus(ctx.as_of, rule["freshness_days"])
    if made_at(newest) < fresh_from:
        return ControlResult(c.id, c.title, "stale",
                             f"The newest {what} evidence is older than {rule['freshness_days']} days.",
                             len(wanted), last_evidence=made_at(newest), **{where: [newest["seq"]]})
    return ControlResult(c.id, c.title, "satisfied",
                         f"{what} evidence within {rule['freshness_days']} days ({accepted}).",
                         len(wanted), last_evidence=made_at(newest), **{where: [newest["seq"]]})


def expired(rec: dict[str, Any], as_of: str) -> bool:
    """Evidence may carry `expires` (YYYY-MM-DD, last valid day). A malformed date counts as expired."""
    exp = rec["attrs"].get("expires")
    if exp is None:
        return False
    return not (isinstance(exp, str) and _DATE.fullmatch(exp) is not None and exp >= as_of[:10])


def _accepted(ctx: _Context, result: ControlResult) -> ControlResult:
    """A failing or stale control under an active, approved risk acceptance becomes risk_accepted."""
    if result.status not in ("failing", "stale"):
        return result
    active = [r for r in ctx.records if r["type"] == "risk_acceptance" and r["assurance"] == "human_mfa"
              and r["attrs"].get("control") == result.control and r["attrs"].get("decision") == "approved"
              and r["attrs"].get("approved_by") != r["attrs"].get("requested_by")
              and not expired(r, ctx.as_of) and r["attrs"].get("expires") is not None]
    if not active:
        return result
    acc = max(active, key=lambda r: r["seq"])
    a = acc["attrs"]
    result.status = "risk_accepted"
    result.detail += (f" Risk accepted until {a['expires']} by {a.get('approved_by')} (owner {a.get('owner')}): "
                      f"{a.get('reason', '')}")
    result.cite = sorted({*result.cite, acc["seq"]})
    return result


def evaluate(ledger: Ledger, project: str, controls: ControlSet | None = None, *, as_of: str | None = None,
             upto_seq: int | None = None, org_upto_seq: int | None = None) -> list[ControlResult]:
    """Results for every control, judged on records up to upto_seq received no later than as_of.

    org_upto_seq caps the organisation chain the same way, so a document can pin both chains to checkpoints.
    """
    controls = controls or default_controls()
    as_of = check_ts(as_of, "as_of") if as_of is not None else utc_now()
    ctx = _Context(ledger, project, as_of, ledger.size(project) if upto_seq is None else upto_seq, org_upto_seq)
    return [_accepted(ctx, _judge(ctx, c)) for c in controls.controls]


def _judge(ctx: _Context, c: Control) -> ControlResult:
    """One control's result. The ledger is append-only and agents choose their records' attrs, so a
    record that breaks a rule cannot be removed: the control it breaks is reported as failing (closed),
    and every other control and project is still evaluated."""
    try:
        return (_pr_check if c.rule["kind"] == "pr_check" else _evidence)(ctx, c)
    except Exception as exc:
        log.exception("control %s could not be evaluated for project %s", _for_log(c.id), _for_log(ctx.project))
        return ControlResult(c.id, c.title, "failing",
                             f"The control could not be evaluated ({type(exc).__name__}); it counts as failing "
                             "until the server log entry for this error is resolved.")


# ── requirements ─────────────────────────────────────────────────────────────


def requirement_status(results: list[ControlResult], controls: ControlSet, framework: str) -> list[dict[str, Any]]:
    """Each requirement of a framework with the controls mapped to it and a rolled-up status."""
    by_control = {r.control: r for r in results}
    law = FRAMEWORKS[framework].law
    entries = {e.id: e for e in law.entries} if law else {}
    mapped: dict[str, list[dict[str, str]]] = {}
    for c in controls.controls:
        for m in c.mappings:
            if m["framework"] == framework and c.id in by_control:
                mapped.setdefault(m["requirement"], []).append(
                    {"control": c.id, "status": by_control[c.id].status, "relationship": m["relationship"]})
    out = []
    for req in requirements(framework).values():
        rows = mapped.get(req.id, [])
        statuses = {r["status"] for r in rows}
        found = (by_control[r["control"]] for r in rows)
        if law:
            status = "evidence_incomplete" if any(r.population or r.cite or r.cite_org for r in found) else "no_evidence"
        elif not rows:
            status = "not_covered"
        elif "failing" in statuses:
            status = "gap"
        elif "stale" in statuses:
            status = "attention"
        elif "risk_accepted" in statuses:
            status = "accepted"
        elif "satisfied" in statuses:
            status = "met"
        else:
            status = "no_activity"
        out.append({"framework": framework, "requirement": req.id, "title": req.title, "group": req.group,
                    "text": req.text, "status": status, "controls": rows,
                    **({"limits": entries[req.id].limits, "duty": entries[req.id].duty} if law else {})})
    return out
