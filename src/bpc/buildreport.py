"""`bpc report`: a control-mapped compliance report for one conductor build, made on this machine.

    bpc report [--build ID] [--path DIR] [--framework ID ...] [--format markdown|json] [--out FILE] [--check]

The conductor leaves its evidence in the project directory while it builds:
`conductor-state.json` (tier, phase, verification gates, the security scan loop,
the code review, agent identities, failed tasks), `BRD-tracker.json` (every
requirement and its status) and `.conductor/change-log.jsonl` (one line per file
change, with agent and phase). This module reads those files, judges the build
against the build controls in `controls/build_controls.json`, and rolls the
results up to the same framework catalogs bpcd uses. It needs no server, no
network and no other Bulletproof tool, and it reads nothing outside the project
directory.

All of that evidence is written by the build agent, so every result here is
`declared`: it says what the build recorded, not what CI or a person verified.
The report says so on its first lines. For CI-verified and human-approved
evidence, connect the project to a bpcd server and use `bpcd report conformance`.

A build is named the way the conductor names it in its own audit events:
`governance.audit_session_id`, or else the first 16 hex characters of
sha256(project_name + initiated_at) (conductor `hooks/scripts/lib/audit_emitter.py`,
`_session_id`).

Statuses: a control is `pass`, `fail` or `no_evidence` (the build recorded
nothing that shows it, for example a gate still pending or skipped). A framework
requirement is `met` (every build control mapped to it passes), `gap` (one
fails), `no_evidence` (none fails, at least one has no evidence) or
`not_covered` (no build control maps to it). A law's entries have their own three states (controls/laws.py);
this report sees no test run, only what the tracker says, so here an entry is at most `evidence_incomplete`.

The yardstick a build is graded against comes first in the report (the
`yardstick` list in build_controls.json): NIST SSDF for the process, OWASP ASVS
5.0.0 Level 2 for application security, and SLSA Build Level 2 for signed,
traceable builds. ASVS's build-time chapter, V15, is what a build's evidence can
speak to; the other chapters verify the running application.

SLSA provenance is read from `compliance-evidence/attestations/` (the layout the
conductor's compliance scaffolding suggests): DSSE envelopes, alone, one per line
(`.jsonl`) or inside a Sigstore bundle. A signed envelope whose in-toto statement
carries a SLSA provenance predicate passes; its signature is not verified here,
and the report says so.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from dataclasses import dataclass, field
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

from .client.conductor import BRD_FILE, MAX_FILE_BYTES, STATE_FILE, requirement_state
from .controls.frameworks import FRAMEWORKS, requirements
from .controls.laws import LawError, check_refs, installed, judge, proposed, summary, with_law_mappings
from .controls.laws import markdown as law_markdown

CHANGE_LOG = ".conductor/change-log.jsonl"
ATTESTATIONS = "compliance-evidence/attestations"
MAX_ATTESTATION_FILES = 50
IN_TOTO_PAYLOAD = "application/vnd.in-toto+json"
BUILD_CONTROLS = Path(__file__).resolve().parent / "controls" / "build_controls.json"
SCHEMA = "bpc.build-report/v1"
EXIT_NO_EVIDENCE = 3
MAX_LISTED = 20  # items listed per control; counts are always complete

CONTROL_STATUSES = ("pass", "fail", "no_evidence")
REQUIREMENT_STATUSES = ("met", "gap", "no_evidence", "not_covered")
CHECK_KINDS = frozenset({"gate", "requirements", "adversarial_review", "hardening", "agents", "change_log",
                         "failed_tasks", "provenance"})
GATE_SATISFIED = frozenset({"pass", "advisory_pass_with_findings"})
RELATIONSHIPS = frozenset({"equivalent-to", "subset-of", "superset-of", "intersects-with"})


class BuildEvidenceError(Exception):
    """No usable conductor evidence for the requested build. `missing` lists what was looked for."""

    def __init__(self, message: str, missing: list[str]):
        super().__init__(message)
        self.missing = missing


class BuildControlError(ValueError):
    pass


# ---------- build controls ----------

@dataclass(frozen=True)
class BuildControl:
    id: str
    title: str
    evidence: str
    check: dict[str, Any]
    mappings: tuple[dict[str, str], ...]


def parse_build_controls(data: dict[str, Any]) -> tuple[BuildControl, ...]:
    """Validate the build controls document: known check kinds, and every mapping names a real requirement."""
    out: list[BuildControl] = []
    for raw in data.get("controls", []):
        cid = raw.get("id")
        if not isinstance(cid, str) or not cid or any(c.id == cid for c in out):
            raise BuildControlError(f"missing or duplicate control id {cid!r}")
        for key in ("title", "evidence"):
            if not isinstance(raw.get(key), str) or not raw[key]:
                raise BuildControlError(f"{cid}: {key} is required")
        check = raw.get("check") or {}
        if check.get("kind") not in CHECK_KINDS:
            raise BuildControlError(f"{cid}: unknown check kind {check.get('kind')!r}")
        if check["kind"] == "gate" and not isinstance(check.get("gate"), str):
            raise BuildControlError(f"{cid}: a gate check names its gate")
        mappings = raw.get("mappings") or []
        if not mappings:
            raise BuildControlError(f"{cid}: maps to no framework requirement")
        for m in mappings:
            fw, req = m.get("framework"), m.get("requirement")
            if fw not in FRAMEWORKS:
                raise BuildControlError(f"{cid}: unknown framework {fw!r}")
            if req not in requirements(fw):
                raise BuildControlError(f"{cid}: {fw} has no requirement {req!r}")
            if m.get("relationship") not in RELATIONSHIPS:
                raise BuildControlError(f"{cid}: relationship must be one of {sorted(RELATIONSHIPS)}")
        out.append(BuildControl(cid, raw["title"], raw["evidence"], dict(check),
                                tuple(dict(m) for m in mappings)))
    if not out:
        raise BuildControlError("no build controls")
    return tuple(out)


@cache
def build_controls() -> tuple[BuildControl, ...]:
    return parse_build_controls(with_law_mappings(json.loads(BUILD_CONTROLS.read_text(encoding="utf-8"))))


def parse_yardstick(data: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    """The frameworks a build is graded against, each with a label and, optionally, the requirements in focus."""
    out = []
    for y in data.get("yardstick") or []:
        fw = y.get("framework")
        if fw not in FRAMEWORKS or not isinstance(y.get("label"), str) or not y["label"]:
            raise BuildControlError(f"yardstick entry {y!r} needs a known framework and a label")
        focus = y.get("requirements")
        if focus is not None and (not focus or any(r not in requirements(fw) for r in focus)):
            raise BuildControlError(f"yardstick {fw}: requirements must name requirements of {fw}")
        note = y.get("note")
        if note is not None and not isinstance(note, str):
            raise BuildControlError(f"yardstick {fw}: note must be text")
        out.append({"framework": fw, "label": y["label"], "requirements": list(focus) if focus else None,
                    "note": note})
    if not out:
        raise BuildControlError("no yardstick")
    return tuple(out)


@cache
def yardstick() -> tuple[dict[str, Any], ...]:
    return parse_yardstick(json.loads(BUILD_CONTROLS.read_text(encoding="utf-8")))


# ---------- evidence ----------

UNSHOWABLE = "(a value too deeply nested or too large to show)"


def _str(value: Any) -> str:
    """str(value), as the conductor would format it, or UNSHOWABLE for hostile values."""
    try:
        return str(value)
    except (RecursionError, ValueError):
        return UNSHOWABLE


def _scalar(value: Any) -> Any:
    """A raw evidence value for the report: strings, booleans, small numbers and null as they are;
    anything else as bounded text, so no agent-written value can break the output."""
    if value is None or isinstance(value, (str, bool, float)):
        return value
    if isinstance(value, int) and abs(value) < 10 ** 18:
        return value
    return _text(value)


def build_id(state: dict[str, Any]) -> str:
    """The id the conductor gives this build in its audit events (audit_emitter.py `_session_id`)."""
    gov = state.get("governance")
    sid = gov.get("audit_session_id") if isinstance(gov, dict) else None
    if isinstance(sid, str) and sid:
        return sid
    seed = f"{_str(state.get('project_name', ''))}{_str(state.get('initiated_at', ''))}"
    return hashlib.sha256(seed.encode("utf-8", "surrogatepass")).hexdigest()[:16]  # same as the conductor for valid text


@dataclass
class Evidence:
    root: Path
    state: dict[str, Any]
    brd: dict[str, Any] | None
    changes: list[dict[str, Any]] | None  # change-log entries since the build started; None if no log
    files: dict[str, str | None] = field(default_factory=dict)  # relative path -> sha256, None when absent
    attestations: list[tuple[str, bytes]] | None = None  # (relative path, bytes) under ATTESTATIONS; None if no dir
    notes: list[str] = field(default_factory=list)  # problems reading the evidence, shown in the report


def _read_bytes(root: Path, rel: str) -> bytes | None:
    """A regular file under root, or None when absent. A symbolic link on the way is refused, so the
    report never reads outside the project directory."""
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        if (root.joinpath(*parts[:i])).is_symlink():
            link = "/".join(parts[:i])
            raise BuildEvidenceError(f"{link} is a symbolic link; bpc reads only files in the project",
                                     [f"{link}: a regular file or directory in the project, not a link"])
    path = root / rel
    if not path.is_file():
        return None
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise BuildEvidenceError(f"{rel} is over {MAX_FILE_BYTES // 1024 // 1024} MiB", [])
    return raw


def _loads(text: str) -> Any:
    """json.loads, with the errors hostile input can raise beyond JSONDecodeError (deep nesting,
    integers too long to convert) reported as ValueError."""
    try:
        return json.loads(text)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _json(raw: bytes, name: str) -> Any:
    try:
        return _loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BuildEvidenceError(f"{name} is not valid JSON: {exc}", [f"{name}: readable JSON"]) from None


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        out = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return out if out.tzinfo is not None else None


def load_evidence(root: Path, build: str | None) -> Evidence:
    """The conductor evidence for one build under root. Raises BuildEvidenceError naming what is missing."""
    root = Path(root)
    if not root.is_dir():
        raise BuildEvidenceError(f"{root} is not a directory", [f"{root}: the project directory"])
    raw_state = _read_bytes(root, STATE_FILE)
    if raw_state is None:
        what = f"build {build}" if build else "any build"
        raise BuildEvidenceError(
            f"no conductor evidence found for {what} in {root}",
            [f"{STATE_FILE}: written by the conductor while it builds (missing)",
             f"{BRD_FILE}: the requirements and their status ({'present' if (root / BRD_FILE).is_file() else 'missing'})",
             f"{CHANGE_LOG}: one line per file change ({'present' if (root / CHANGE_LOG).is_file() else 'missing'})"])
    state = _json(raw_state, STATE_FILE)
    if not isinstance(state, dict):
        raise BuildEvidenceError(f"{STATE_FILE} is not a JSON object", [f"{STATE_FILE}: a JSON object"])
    found = build_id(state)
    if build and build != found:
        raise BuildEvidenceError(
            f"no conductor evidence found for build {build} in {root}: {STATE_FILE} there is build {found} "
            f"(project {_text(state.get('project_name'), 80)!r}, started {_text(state.get('initiated_at'), 40)!r})",
            [f"{STATE_FILE} for build {build}"])
    ev = Evidence(root, state, None, None, {STATE_FILE: hashlib.sha256(raw_state).hexdigest()})

    raw_brd = _read_bytes(root, BRD_FILE)
    ev.files[BRD_FILE] = hashlib.sha256(raw_brd).hexdigest() if raw_brd is not None else None
    if raw_brd is not None:
        brd = _json(raw_brd, BRD_FILE)
        ev.brd = brd if isinstance(brd, dict) else {"requirements": brd} if isinstance(brd, list) else {}

    raw_log = _read_bytes(root, CHANGE_LOG)
    ev.files[CHANGE_LOG] = hashlib.sha256(raw_log).hexdigest() if raw_log is not None else None
    if raw_log is not None:
        started = _ts(state.get("initiated_at"))
        entries, bad, earlier = [], 0, 0
        for line in raw_log.decode("utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                entry = _loads(line)
            except ValueError:
                bad += 1
                continue
            if not isinstance(entry, dict):
                bad += 1
                continue
            when = _ts(entry.get("ts"))
            if started is not None and (when is None or when < started):
                earlier += 1
                continue
            entries.append(entry)
        ev.changes = entries
        if bad:
            ev.notes.append(f"{CHANGE_LOG}: {bad} lines are not JSON objects and were not counted")
        if earlier:
            ev.notes.append(f"{CHANGE_LOG}: {earlier} lines are from before this build started (or undated) "
                            "and were not counted")
        if started is None:
            ev.notes.append(f"{STATE_FILE}: initiated_at is not a timestamp, so every {CHANGE_LOG} line was counted")

    att_dir = root / ATTESTATIONS
    if (root / "compliance-evidence").is_symlink() or att_dir.is_symlink():
        ev.notes.append(f"{ATTESTATIONS}: a symbolic link, not read")
    elif att_dir.is_dir():
        ev.attestations = []
        names = sorted(p for p in att_dir.iterdir() if p.suffix in (".json", ".jsonl"))
        for p in names[:MAX_ATTESTATION_FILES]:
            rel = f"{ATTESTATIONS}/{p.name}"
            if p.is_symlink() or not p.is_file():
                ev.notes.append(f"{rel}: not a regular file, not read")
                continue
            raw = _read_bytes(root, rel)
            ev.files[rel] = hashlib.sha256(raw).hexdigest()
            ev.attestations.append((rel, raw))
        if len(names) > MAX_ATTESTATION_FILES:
            ev.notes.append(f"{ATTESTATIONS}: only the first {MAX_ATTESTATION_FILES} of {len(names)} files were read")
    return ev


# ---------- evaluation ----------

@dataclass(frozen=True)
class ControlResult:
    control: BuildControl
    status: str
    detail: str
    items: tuple[str, ...] = ()
    missing: str | None = None  # what the build would need to record, for no_evidence results


def _text(value: Any, limit: int = 120) -> str:
    """Agent-written text for the report: one line, bounded."""
    try:
        s = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    except (RecursionError, ValueError, TypeError):
        s = UNSHOWABLE
    s = " ".join(s.split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _check_gate(ev: Evidence, gate: str) -> tuple[str, str, list[str], str | None]:
    vs = ev.state.get("verification_status")
    value = vs.get(gate) if isinstance(vs, dict) else None
    field_ = f"verification_status.{gate}"
    if value is not None and not isinstance(value, str):
        shown = _text(value, 60)
        return "no_evidence", f"{field_} is {shown}, not a gate result", [], \
            f"{STATE_FILE}: {field_} = 'pass' (now {shown})"
    if value in GATE_SATISFIED:
        items = []
        if value == "advisory_pass_with_findings":
            findings = vs.get("advisory_findings") if isinstance(vs, dict) else None
            items = [_text(f) for f in findings] if isinstance(findings, list) else []
        return "pass", f"{field_} is {value!r}", items, None
    if value == "fail":
        return "fail", f"{field_} is 'fail'", [], None
    shown = "absent" if value is None else repr(value)
    return "no_evidence", f"{field_} is {shown}", [], f"{STATE_FILE}: {field_} = 'pass' (now {shown})"


def listed(reqs: Any) -> Any:
    """A tracker's requirements as a list, from either of the two shapes the conductor writes; anything else unchanged."""
    if isinstance(reqs, dict):
        return [{"id": k, **v} if isinstance(v, dict) else {"id": k, "status": v} for k, v in reqs.items()]
    return reqs


def tracked(ev: Evidence) -> list[dict[str, Any]]:
    reqs = listed(ev.brd.get("requirements")) if ev.brd else None
    return [r for r in reqs if isinstance(r, dict)] if isinstance(reqs, list) else []


def _check_requirements(ev: Evidence) -> tuple[str, str, list[str], str | None]:
    if ev.brd is None:
        return "no_evidence", f"no {BRD_FILE}", [], f"{BRD_FILE}: the build's requirements (missing)"
    reqs = tracked(ev)
    if not reqs:
        return "no_evidence", f"{BRD_FILE} lists no requirements", [], f"{BRD_FILE}: at least one requirement"
    counts: dict[str, int] = {}
    open_items = []
    for r in reqs:
        state = requirement_state(r.get("status"))
        counts[state] = counts.get(state, 0) + 1
        if state not in ("done", "closed_not_done"):
            open_items.append(f"{_text(r.get('id', '?'), 40)}: {_text(r.get('status', ''), 40)} ({state})")
    summary = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in sorted(counts.items()))
    if open_items:
        return "fail", f"{len(open_items)} of {len(reqs)} requirements are not in a final state ({summary})", \
            open_items, None
    return "pass", f"all {len(reqs)} requirements are in a final state ({summary})", [], None


def _check_adversarial_review(ev: Evidence) -> tuple[str, str, list[str], str | None]:
    review = ev.state.get("adversarialReview")
    if not isinstance(review, dict):
        review = ev.state.get("adversarial_review")
    if not isinstance(review, dict):
        return "no_evidence", "no adversarialReview", [], f"{STATE_FILE}: adversarialReview (missing)"
    status = review.get("status")
    agreed = review.get("agreedFindings")
    detail = f"adversarialReview.status is {status!r}, agreed findings: " \
             f"{agreed if isinstance(agreed, int) else 'not recorded'}, remediationComplete is " \
             f"{json.dumps(review.get('remediationComplete'))}"
    if status == "completed" and review.get("remediationComplete") is True:
        return "pass", detail, [], None
    if status == "failed" or (status == "completed" and review.get("remediationComplete") is not True):
        return "fail", detail, [], None
    return "no_evidence", detail, [], f"{STATE_FILE}: adversarialReview.status = 'completed' (now {status!r})"


def _check_hardening(ev: Evidence) -> tuple[str, str, list[str], str | None]:
    h = ev.state.get("hardening")
    if not isinstance(h, dict):
        return "no_evidence", "no hardening record", [], f"{STATE_FILE}: hardening (missing)"
    status = h.get("status")
    unfixable = h.get("unfixableFindings") if isinstance(h.get("unfixableFindings"), list) else []
    scans = h.get("scanHistory") if isinstance(h.get("scanHistory"), list) else []
    detail = f"hardening.status is {status!r}; scans recorded: {len(scans)}; findings recorded as unfixable: " \
             f"{len(unfixable)}"
    items = [_text(f) for f in unfixable]
    if status == "completed" and not scans:
        return "no_evidence", f"{detail}; completed with no scan recorded", items, \
            f"{STATE_FILE}: hardening.scanHistory, the scans that ran (none)"
    if status == "completed":
        return "pass", detail, items, None
    if status == "failed":
        return "fail", detail, items, None
    if isinstance(status, str) and status.startswith("skipped"):
        reason = _text(h.get("reason") or "no reason recorded")
        return "no_evidence", f"{detail}; the scan did not run: {reason}", items, \
            f"{STATE_FILE}: hardening.status = 'completed' (now {status!r}: the scan did not run)"
    return "no_evidence", detail, items, f"{STATE_FILE}: hardening.status = 'completed' (now {status!r})"


def _check_agents(ev: Evidence) -> tuple[str, str, list[str], str | None]:
    agents = ev.state.get("agent_instances")
    agents = [a for a in agents if isinstance(a, dict)] if isinstance(agents, list) else []
    if not agents:
        return "no_evidence", "no agent_instances", [], f"{STATE_FILE}: agent_instances (none recorded)"
    unnamed = [a for a in agents if not (isinstance(a.get("nhi_id"), str) and a["nhi_id"])]
    items = [f"{_text(a.get('nhi_id') or '(no nhi_id)', 60)}: {_text(a.get('agent') or '?', 60)} "
             f"({_text(a.get('status') or 'unknown', 20)})" for a in agents]
    if unnamed:
        return "fail", f"{len(unnamed)} of {len(agents)} agent instances have no nhi_id", items, None
    return "pass", f"{len(agents)} agent instances, each with an nhi_id", items, None


def _check_change_log(ev: Evidence) -> tuple[str, str, list[str], str | None]:
    if ev.changes is None:
        return "no_evidence", f"no {CHANGE_LOG}", [], f"{CHANGE_LOG}: written by the conductor's change tracker (missing)"
    if not ev.changes:
        return "no_evidence", f"{CHANGE_LOG} has no entries for this build", [], \
            f"{CHANGE_LOG}: entries dated after the build started (none)"
    unattributed = [e for e in ev.changes if not e.get("agent") or e.get("phase") is None]
    files = sorted({str(e.get("file")) for e in ev.changes if e.get("file")})
    detail = f"{len(ev.changes)} file changes to {len(files)} files"
    items = [f"{_text(e.get('ts'), 30)} {_text(e.get('tool'), 20)} {_text(e.get('file'), 80)}" for e in unattributed]
    if unattributed:
        return "fail", f"{detail}; {len(unattributed)} without an agent or phase", items, None
    return "pass", f"{detail}, each with an agent and phase", [], None


def _check_failed_tasks(ev: Evidence) -> tuple[str, str, list[str], str | None]:
    failed = ev.state.get("failed_tasks")
    if failed is None:
        return "no_evidence", "no failed_tasks list", [], f"{STATE_FILE}: failed_tasks (missing)"
    if isinstance(failed, dict):
        failed = list(failed.values())
    elif failed is not None and not isinstance(failed, list):
        failed = [failed]
    if failed:  # any entry counts, whatever its shape: an unreadable failure is still a failure
        items = [f"step {_text(f.get('step'), 10)} {_text(f.get('name') or '?', 60)}: "
                 f"{_text(f.get('failure_type') or 'failed', 40)}" if isinstance(f, dict) else _text(f, 110)
                 for f in failed]
        return "fail", f"{len(failed)} tasks are in failed_tasks", items, None
    return "pass", "failed_tasks is empty", [], None


def _b64(value: str) -> bytes:
    import base64
    import binascii

    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return base64.urlsafe_b64decode(padded)


def _envelopes(raw: bytes, name: str) -> tuple[list[Any], list[str]]:
    """Candidate DSSE envelopes in one file, and problems reading it."""
    text = raw.decode("utf-8", errors="replace")
    docs: list[Any] = []
    try:
        docs = [_loads(text)]
    except ValueError:
        for i, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    docs.append(_loads(line))
                except ValueError:
                    return [], [f"{name}: line {i} is not JSON"]
    return [d.get("dsseEnvelope", d) if isinstance(d, dict) else d for d in docs], []


def _provenance(envelope: Any) -> tuple[dict[str, Any] | None, str | None]:
    """(summary, None) for a signed SLSA provenance envelope, else (None, why not)."""
    if not isinstance(envelope, dict) or not {"payloadType", "payload"} <= set(envelope):
        return None, "not a DSSE envelope"
    if envelope["payloadType"] != IN_TOTO_PAYLOAD:
        return None, f"payloadType is {_text(envelope['payloadType'], 60)!r}, not {IN_TOTO_PAYLOAD}"
    try:
        statement = _loads(_b64(str(envelope["payload"])).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, "payload is not a base64 in-toto statement"
    if not isinstance(statement, dict) or not str(statement.get("_type", "")).startswith("https://in-toto.io/Statement/"):
        return None, "payload is not an in-toto statement"
    ptype = str(statement.get("predicateType", ""))
    if not ptype.startswith("https://slsa.dev/provenance/"):
        return None, f"predicateType is {_text(ptype, 80)!r}, not SLSA provenance"
    sigs = envelope.get("signatures")
    if not isinstance(sigs, list) or not any(isinstance(x, dict) and x.get("sig") for x in sigs):
        return None, "SLSA provenance without a signature"
    pred = statement.get("predicate") if isinstance(statement.get("predicate"), dict) else {}
    run = pred.get("runDetails") if isinstance(pred.get("runDetails"), dict) else {}
    builder = run.get("builder") if isinstance(run.get("builder"), dict) else pred.get("builder")
    builder_id = builder.get("id") if isinstance(builder, dict) else None
    subjects = []
    subject = statement.get("subject")
    for sub in subject if isinstance(subject, list) else []:
        if isinstance(sub, dict):
            digest = sub.get("digest") if isinstance(sub.get("digest"), dict) else {}
            sha = digest.get("sha256")
            subjects.append(f"{_text(sub.get('name') or '?', 60)}"
                            + (f" sha256:{str(sha)[:12]}" if isinstance(sha, str) else ""))
    return {"builder": _text(builder_id or "builder not named", 100), "subjects": subjects,
            "predicate": ptype}, None


def _check_provenance(ev: Evidence) -> tuple[str, str, list[str], str | None]:
    need = f"{ATTESTATIONS}/: signed SLSA provenance for the build's output"
    if not ev.attestations:
        where = "no files in" if ev.attestations is not None else "no"
        return "no_evidence", f"{where} {ATTESTATIONS}/", [], f"{need} (none)"
    good, problems = [], []
    for name, raw in ev.attestations:
        envs, errs = _envelopes(raw, name)
        problems += errs
        for i, env in enumerate(envs, 1):
            summary, why = _provenance(env)
            if summary:
                good.append(f"{name}: {', '.join(summary['subjects']) or 'no subjects'}; built by {summary['builder']}")
            else:
                problems.append(f"{name} #{i}: {why}")
    if good:
        return "pass", f"{len(good)} signed SLSA provenance statements; the signatures are not verified here " \
                       "(verify them with slsa-verifier or cosign against the builder's identity)", good + problems, None
    return "fail", f"{len(problems)} attestations, none of them signed SLSA provenance", problems, None


_CHECKS = {
    "requirements": _check_requirements, "adversarial_review": _check_adversarial_review,
    "hardening": _check_hardening, "agents": _check_agents, "change_log": _check_change_log,
    "failed_tasks": _check_failed_tasks, "provenance": _check_provenance,
}


def evaluate(ev: Evidence, controls: tuple[BuildControl, ...] | None = None) -> list[ControlResult]:
    out = []
    for c in controls or build_controls():
        kind = c.check["kind"]
        status, detail, items, missing = (_check_gate(ev, c.check["gate"]) if kind == "gate"
                                          else _CHECKS[kind](ev))
        out.append(ControlResult(c, status, detail, tuple(items), missing))
    return out


def roll_up(results: list[ControlResult], frameworks: list[str]) -> dict[str, dict[str, Any]]:
    """Per framework: every requirement's status from the build controls mapped to it."""
    out: dict[str, dict[str, Any]] = {}
    for fw in frameworks:
        mapped: dict[str, list[tuple[str, str, str]]] = {}
        for r in results:
            for m in r.control.mappings:
                if m["framework"] == fw:
                    mapped.setdefault(m["requirement"], []).append((r.control.id, r.status, m["relationship"]))
        reqs = []
        counts = dict.fromkeys(REQUIREMENT_STATUSES, 0)
        for rid, req in requirements(fw).items():
            ctl = mapped.get(rid)
            if not ctl:
                counts["not_covered"] += 1
                continue
            statuses = {s for _, s, _ in ctl}
            status = "gap" if "fail" in statuses else "no_evidence" if "no_evidence" in statuses else "met"
            counts[status] += 1
            reqs.append({"requirement": rid, "title": req.title, "text": req.text, "status": status,
                         "controls": [{"control": c, "status": s, "relationship": rel} for c, s, rel in ctl]})
        out[fw] = {"title": FRAMEWORKS[fw].title, "counts": counts, "requirements": reqs}
    return out


# ---------- the report ----------

def grade(results: list[ControlResult], rolled: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The build against each yardstick framework: every build control mapped to the requirements in focus, with
    its pass, fail or no_evidence, and one verdict (fail if any control fails, else no_evidence if any has none)."""
    out = []
    for y in yardstick():
        fw = y["framework"]
        if fw not in rolled:
            continue
        focus = y["requirements"]
        reqs = [r for r in rolled[fw]["requirements"] if focus is None or r["requirement"] in focus]
        in_focus = {r["requirement"] for r in reqs}
        controls = [{"control": r.control.id, "title": r.control.title, "status": r.status,
                     "requirements": [m["requirement"] for m in r.control.mappings
                                      if m["framework"] == fw and m["requirement"] in in_focus]}
                    for r in results]
        controls = [c for c in controls if c["requirements"]]
        counts = dict.fromkeys(CONTROL_STATUSES, 0)
        for c in controls:
            counts[c["status"]] += 1
        verdict = "fail" if counts["fail"] else "no_evidence" if counts["no_evidence"] or not controls else "pass"
        out.append({"framework": fw, "label": y["label"], "verdict": verdict, "note": y["note"], "controls": controls,
                    "counts": counts,
                    "requirements": [{"requirement": r["requirement"], "status": r["status"]} for r in reqs],
                    "requirements_in_scope": len(focus) if focus else len(requirements(fw))})
    return out


def report_model(ev: Evidence, frameworks: list[str] | None = None) -> dict[str, Any]:
    first = [y["framework"] for y in yardstick()]
    fws = list(frameworks) if frameworks else first + [f for f in FRAMEWORKS if f not in first]
    results = evaluate(ev)
    state = ev.state
    phase = state.get("current_phase") if isinstance(state.get("current_phase"), dict) else {}
    step = state.get("current_step") if isinstance(state.get("current_step"), dict) else {}
    tier = _scalar(state.get("tier"))
    tier = tier.get("name") if isinstance(tier, dict) else tier
    counts = dict.fromkeys(CONTROL_STATUSES, 0)
    for r in results:
        counts[r.status] += 1
    missing = [{"control": r.control.id, "needs": r.missing} for r in results if r.missing]
    rolled = roll_up(results, [f for f in fws if not FRAMEWORKS[f].law])
    reqs = tracked(ev)
    try:
        check_refs(reqs, installed().values())
    except LawError as exc:
        raise BuildEvidenceError(f"{BRD_FILE}: {exc}", []) from None
    cited = [(r["legal_refs"], {"id": _text(r["id"], 80), "verdict": f"tracker says {_text(r.get('status'), 40)}",
                                "proposed": proposed(r)}, False) for r in reqs if r.get("legal_refs")]
    statuses = {r.control.id: r.status for r in results}
    rolled = {f: judge(law, cited, statuses) if (law := FRAMEWORKS[f].law) else rolled[f] for f in fws}
    return {
        "schema": SCHEMA,
        "assurance": "declared",
        "build": {
            "id": build_id(state),
            "project": _scalar(state.get("project_name")),
            "tier": tier,
            "workflow_type": _scalar(state.get("workflow_type")),
            "started": _scalar(state.get("initiated_at")),
            "as_of": _scalar(state.get("last_updated")),
            "phase": {"number": _scalar(phase.get("number")), "name": _scalar(phase.get("name"))},
            "step": {"number": _scalar(step.get("number")), "name": _scalar(step.get("name")),
                     "status": _scalar(step.get("status"))},
        },
        "summary": counts,
        "yardstick": grade(results, rolled),
        "controls": [{
            "control": r.control.id, "title": r.control.title, "status": r.status, "detail": r.detail,
            "evidence": r.control.evidence, "items": list(r.items[:MAX_LISTED]), "items_total": len(r.items),
            "mappings": [dict(m) for m in r.control.mappings],
        } for r in results],
        "missing": missing,
        "frameworks": {f: info for f, info in rolled.items() if not FRAMEWORKS[f].law},
        "laws": {f: info for f, info in rolled.items() if FRAMEWORKS[f].law},
        "evidence_files": [{"path": p, "sha256": h} for p, h in sorted(ev.files.items())],
        "notes": list(ev.notes),
    }


def _md(value: Any) -> str:
    """Text safe inside a Markdown table cell or line: no pipes, backticks, HTML or line breaks."""
    s = "" if value is None else str(value)
    for ch, rep in (("\\", "\\\\"), ("|", "\\|"), ("`", "'"), ("<", "&lt;"), (">", "&gt;")):
        s = s.replace(ch, rep)
    return " ".join(s.split())


STATUS_LABEL = {"pass": "PASS", "fail": "FAIL", "no_evidence": "NO EVIDENCE",
                "met": "met", "gap": "GAP", "not_covered": "not covered"}
REQ_LABEL = {**STATUS_LABEL, "no_evidence": "no evidence"}


def render_markdown(model: dict[str, Any]) -> str:
    b = model["build"]
    s = model["summary"]
    lines = [
        f"# Build compliance report: {_md(b['project'] or 'unnamed project')}",
        "",
        "> Every result below rests on **declared** evidence: files the build agent wrote in the project "
        "directory. It records what the build did; it is not CI-verified or approved by a person. For "
        "audit-grade evidence, connect the project to a bulletproof-compliance server (`bpc connect`) and "
        "issue `bpcd report conformance`.",
        "",
        "| Build | |",
        "|---|---|",
        f"| Build id | `{_md(b['id'])}` |",
        f"| Project | {_md(b['project'])} |",
        f"| Tier | {_md(b['tier'])} |",
        f"| Started | {_md(b['started'])} |",
        f"| Evidence as of | {_md(b['as_of'])} |",
        f"| Phase | {_md(b['phase']['number'])} {_md(b['phase']['name'])} |",
        f"| Step | {_md(b['step']['number'])} {_md(b['step']['name'])} ({_md(b['step']['status'])}) |",
        "",
        "## Yardstick",
        "",
        "The build is graded against these frameworks. A verdict is FAIL when any build control mapped to the "
        "framework fails, NO EVIDENCE when none fails but one has no evidence, and PASS only when all pass.",
        "",
    ]
    for y in model["yardstick"]:
        c = y["counts"]
        mapped, scope = len(y["requirements"]), y["requirements_in_scope"]
        partial = f" on {mapped} of {scope} requirements" if mapped < scope else ""
        lines += [f"### {_md(y['label'])}: {STATUS_LABEL[y['verdict']]}{partial}", "",
                  f"`{y['framework']}`: {c['pass']} pass, {c['fail']} fail, {c['no_evidence']} no evidence. "
                  f"Build controls map to {mapped} of the {scope} requirements in scope"
                  + (f"; build evidence does not show the other {scope - mapped}." if mapped < scope else "."), ""]
        if y["note"]:
            lines += [_md(y["note"]), ""]
        if y["controls"]:
            lines += ["| Build control | Result | Requirements |", "|---|---|---|"]
            lines += [f"| {x['control']} {_md(x['title'])} | {STATUS_LABEL[x['status']]} | "
                      f"{', '.join(x['requirements'])} |" for x in y["controls"]]
            lines.append("")
    lines += [
        "## Summary",
        "",
        f"{len(model['controls'])} build controls: {s['pass']} pass, {s['fail']} fail, "
        f"{s['no_evidence']} no evidence.",
    ]
    laws, frameworks = model["laws"], model["frameworks"]
    if frameworks:
        lines += ["", "| Framework | Met | Gap | No evidence | Not covered |", "|---|---:|---:|---:|---:|"]
    for fw, info in frameworks.items():
        c = info["counts"]
        lines.append(f"| {_md(info['title'])} (`{fw}`) | {c['met']} | {c['gap']} | {c['no_evidence']} | "
                     f"{c['not_covered']} |")
    if laws:
        lines += ["", *(f"- {_md(info['title'])} (`{fw}`): {summary(info)}." for fw, info in laws.items())]
    if model["missing"]:
        lines += ["", "## What is missing", "",
                  "The build recorded nothing that shows these controls. Each line names what it would need:", ""]
        lines += [f"- {m['control']}: {_md(m['needs'])}" for m in model["missing"]]
    lines += ["", "## Build controls", ""]
    for c in model["controls"]:
        lines += [f"### {c['control']} {_md(c['title'])}: {STATUS_LABEL[c['status']]}", "",
                  f"- Result: {_md(c['detail'])}",
                  f"- Evidence: {_md(c['evidence'])}",
                  "- Maps to: " + ", ".join(f"{m['framework']} {m['requirement']} ({m['relationship']})"
                                            for m in c["mappings"])]
        if c["items"]:
            lines.append(f"- Items ({c['items_total']}):")
            lines += [f"  - {_md(i)}" for i in c["items"]]
            if c["items_total"] > len(c["items"]):
                lines.append(f"  - and {c['items_total'] - len(c['items'])} more")
        lines.append("")
    lines += ["## Framework requirements", "",
              "Only requirements a build control maps to are listed; the rest are counted as not covered above. "
              "Each build control intersects with the requirements it maps to and covers only this build's part "
              "of them, so `met` means every mapped control passes, not that the requirement is met in "
              "full for the organisation.",
              ""]
    for fw, info in frameworks.items():
        lines += [f"### {_md(info['title'])} (`{fw}`)", ""]
        if not info["requirements"]:
            lines += ["No build control maps to this framework.", ""]
            continue
        lines += ["| Requirement | Status | Build controls |", "|---|---|---|"]
        for r in info["requirements"]:
            ctl = ", ".join(f"{c['control']} ({REQ_LABEL[c['status']]})" for c in r["controls"])
            text = r["text"] if len(r["text"]) <= 140 else r["text"][:139].rstrip() + "…"
            lines.append(f"| {_md(r['requirement'])} {_md(text)} | {REQ_LABEL[r['status']]} | {ctl} |")
        lines.append("")
    for fw, info in laws.items():
        lines += [f"## {_md(info['title'])} (`{fw}`)", "",
                  "This report reads what the build says about itself and no test run, so no entry gets past "
                  "\"evidence incomplete\" here. `bpc dossier build --framework` works the states out from the "
                  "recorded test runs.", "", *law_markdown(info, _md, {})]
    lines += ["## Evidence files", "", "| File | sha256 |", "|---|---|"]
    lines += [f"| `{_md(f['path'])}` | {f['sha256'] or 'not present'} |" for f in model["evidence_files"]]
    if model["notes"]:
        lines += ["", "## Notes", ""] + [f"- {_md(n)}" for n in model["notes"]]
    return "\n".join(lines) + "\n"


# ---------- command line ----------

def cmd_report(args: argparse.Namespace) -> int:
    unknown = [f for f in args.framework if f not in FRAMEWORKS]
    if unknown:
        print(f"bpc: unknown framework {', '.join(unknown)}; choose from {', '.join(FRAMEWORKS)}", file=sys.stderr)
        return 2
    try:
        ev = load_evidence(Path(args.path), args.build)
    except OSError as exc:
        print(f"bpc: cannot read the build evidence in {args.path}: {exc}", file=sys.stderr)
        return EXIT_NO_EVIDENCE
    except BuildEvidenceError as exc:
        print(f"bpc: {exc}", file=sys.stderr)
        if exc.missing:
            print("Here is what is missing:", file=sys.stderr)
            for m in exc.missing:
                print(f"  - {m}", file=sys.stderr)
            print("Run the build with the conductor in that directory, or point --path at the project that "
                  "holds its conductor-state.json.", file=sys.stderr)
        return EXIT_NO_EVIDENCE
    try:
        try:
            model = report_model(ev, list(dict.fromkeys(args.framework)) or None)
        except BuildEvidenceError as exc:
            print(f"bpc: {exc}", file=sys.stderr)
            return EXIT_NO_EVIDENCE
        text = (json.dumps(model, indent=2, sort_keys=True, ensure_ascii=False) + "\n" if args.format == "json"
                else render_markdown(model))
    except (RecursionError, ValueError) as exc:  # a value no check anticipated; never a traceback or exit 1
        print(f"bpc: the build evidence in {args.path} holds a value the report cannot show: {exc}", file=sys.stderr)
        return EXIT_NO_EVIDENCE
    # Agent-written strings can hold lone surrogates, which UTF-8 cannot encode: show them escaped.
    text = text.encode("utf-8", "backslashreplace").decode("utf-8")
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        s = model["summary"]
        verdicts = "; ".join(f"{y['framework']} {STATUS_LABEL[y['verdict']]}" for y in model["yardstick"])
        line = (f"Wrote {args.out}: build {model['build']['id']}, {s['pass']} pass, {s['fail']} fail, "
                f"{s['no_evidence']} no evidence" + (f" ({verdicts})" if verdicts else ""))
        print(line.encode("utf-8", "backslashreplace").decode("utf-8"), file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 1 if args.check and model["summary"]["fail"] else 0


def add_report_command(sub: argparse._SubParsersAction) -> None:
    r = sub.add_parser("report", help="control-mapped compliance report for one conductor build, made locally "
                                      "from the build's own evidence (no server)")
    r.add_argument("--build", help="build id (the conductor's audit session id); default: the build in --path")
    r.add_argument("--path", default=".", help="project directory holding conductor-state.json (default: here)")
    r.add_argument("--framework", action="append", default=[], metavar="ID",
                   help="only this framework (repeatable), e.g. nist-ssdf-1.1; default: all")
    r.add_argument("--format", choices=["markdown", "json"], default="markdown")
    r.add_argument("--out", help="write the report to this file instead of standard output")
    r.add_argument("--check", action="store_true", help="exit 1 when any build control fails")
    r.set_defaults(func=cmd_report)
