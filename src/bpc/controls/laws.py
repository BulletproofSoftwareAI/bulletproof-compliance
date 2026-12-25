"""Laws as data: each file in catalogs/law/ is one law, and adding a law is adding one file.

A file is an OSCAL catalog, like every other catalog here, that also says for each entry (an article and
paragraph) what evidence supports it, what evidence cannot show, what stays an organisational or legal duty,
and which controls speak to it. The file name without .json is the law's id. A file that breaks the shape
below is refused by name; it never just drops out of a report.

A build requirement cites an entry in BRD-tracker.json: "legal_refs": ["gdpr-2016-679:Art.17.1"]. An entry
has one of three states, and none of them says that the law is met:

- evidence_shown: every test of every requirement that cites it passed in a run that counts for the release: the
  run names the commit, or whoever made the dossier states it, or gave the fingerprint of the code;
- evidence_incomplete: something speaks to it, but a citing requirement is not proven, no release commit was
  named, a control failed, or only a control speaks to it;
- no_evidence: nothing speaks to it.

`legal_refs_proposed` lists those of a requirement's references that an agent chose. Until a person takes one out
of that list, every report says beside it that nobody has confirmed that the entry fits.
"""

from __future__ import annotations

import difflib
import json
import re
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date
from functools import cache
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
LAW_DIR = HERE / "catalogs" / "law"
STATES = ("evidence_shown", "evidence_incomplete", "no_evidence")
STATE_LABEL = {"evidence_shown": "Evidence shown", "evidence_incomplete": "Evidence incomplete",
               "no_evidence": "No evidence"}
NEXT_STEP = ("To get an entry to \"evidence shown\", give the build a requirement that cites it (`legal_refs` in "
             "BRD-tracker.json) and a test for that requirement that passes in a run of the release. A scan or a gate "
             "alone stops at \"evidence incomplete\".")
SHOWN_MEANS = ("Every test of every requirement that cites the entry passed in a run that counts for the release, and no "
               "control mapped to it failed. A run counts when it names the release commit, or whoever made the dossier "
               "states it, or gave the fingerprint of the code. A run that names the commit does not show changes that "
               "were not committed when it ran.")
PARTS = ("statement", "evidence", "limits", "duty")
PROPOSED = "reference proposed by an agent, not confirmed by a person"
_ID = re.compile(r"[A-Za-z_][A-Za-z0-9._-]{0,63}")


class LawError(ValueError):
    pass


def _reads(parse: Callable[[str], Any], value: Any) -> bool:
    """Whether value is text that parse accepts and writes back unchanged."""
    try:
        return str(parse(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


@dataclass(frozen=True)
class Entry:
    id: str
    title: str
    text: str
    evidence: str
    limits: str
    duty: str
    controls: tuple[str, ...]


@dataclass(frozen=True)
class Law:
    id: str
    title: str
    text_version: str
    source: str
    checked: str
    rights: str
    notes: tuple[str, ...]
    entries: tuple[Entry, ...]


@cache
def _control_ids() -> frozenset[str]:
    return frozenset(c["id"] for name in ("controls.json", "build_controls.json")
                     for c in json.loads((HERE / name).read_text(encoding="utf-8"))["controls"])


def parse_law(raw: bytes, law_id: str, *, installed_file: bool = True) -> Law:
    """The law in one file, or LawError naming the file and what is wrong with it. A dossier's own copy
    (installed_file False) may name a control that this version no longer has."""
    def need(ok: Any, problem: str) -> None:
        if not ok:
            raise LawError(f"law file {law_id}.json: {problem}")

    def fields(value: Any, where: str, required: str, optional: str = "") -> dict[str, Any]:
        need(isinstance(value, dict), f"{where} is not an object")
        keys, must = set(value), set(required.split())
        need(must <= keys, f"{where} has no {', '.join(sorted(must - keys))}")
        extra = sorted(keys - must - set(optional.split()))
        need(not extra, f"{where} has unknown fields: {', '.join(extra)}")
        return value

    def text(value: Any, where: str) -> str:
        need(isinstance(value, str) and value.strip() == value and value and value.isprintable(),
             f"{where} is not one line of text (printable characters only)")
        return value

    def items(value: Any, where: str) -> list[Any]:
        need(isinstance(value, list), f"{where} is not a list")
        return value

    def props(value: Any, where: str, names: tuple[str, ...]) -> list[tuple[str, str]]:
        out = []
        for p in items(value, f"{where}: props"):
            fields(p, f"{where}: a prop", "name value", "ns")
            need(p["name"] in names, f"{where}: unknown prop {p['name']!r}")
            out.append((p["name"], text(p["value"], f"{where}: {p['name']}")))
        return out

    need(_ID.fullmatch(law_id), "the file name is not a plain id")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise LawError(f"law file {law_id}.json: not JSON ({type(exc).__name__})") from None
    cat = fields(fields(data, "the file", "catalog")["catalog"], "catalog", "uuid metadata groups")
    need(_reads(uuid.UUID, cat["uuid"]), "its uuid is not a UUID")
    meta = fields(cat["metadata"], "metadata", "title last-modified version oscal-version props links")
    said = props(meta["props"], "metadata", ("text-checked", "rights", "note"))
    one = dict(said)
    need(sum(n != "note" for n, _ in said) == len(set(one) - {"note"}), "metadata: a prop is there twice")
    need(_reads(date.fromisoformat, one.get("text-checked")), "metadata: text-checked is not a date (YYYY-MM-DD)")
    for key in ("last-modified", "oscal-version"):
        text(meta[key], f"metadata: {key}")
    need("rights" in one, "metadata: no rights prop")
    links = [fields(x, "a link", "href rel", "text") for x in items(meta["links"], "links")]
    source = [x["href"] for x in links if x["rel"] == "canonical"]
    need(len(source) == 1 and str(source[0]).startswith("https://"),
         "metadata: needs one canonical https link, the law's official text")

    entries: list[Entry] = []
    seen: set[str] = set()
    for g in items(cat["groups"], "groups"):
        fields(g, "a group", "id class title controls")
        for key in ("id", "class", "title"):
            text(g[key], f"a group's {key}")
        for c in items(g["controls"], "controls"):
            fields(c, "an entry", "id class title parts", "props")
            eid = c["id"]
            need(isinstance(eid, str) and _ID.fullmatch(eid), f"an entry's id is not a plain id: {eid!r:.80}")
            need(eid not in seen, f"{eid} is there twice")
            seen.add(eid)
            parts = [fields(p, f"{eid}: a part", "id name prose", "ns") for p in items(c["parts"], f"{eid}: parts")]
            for key in [c["class"], *(p["id"] for p in parts)]:
                text(key, f"{eid}: a class or part id")
            names = tuple(p["name"] for p in parts)
            need(names == PARTS, f"{eid}: its parts are not {', '.join(PARTS)}, in that order")
            prose = [text(p["prose"], f"{eid}: {p['name']}") for p in parts]
            entries.append(Entry(eid, text(c["title"], f"{eid}: title"), *prose,
                                 tuple(v for _, v in props(c.get("props", []), eid, ("control",)))))
    need(entries, "it has no entries")
    unknown = sorted({x for e in entries for x in e.controls} - _control_ids()) if installed_file else []
    need(not unknown, f"it names controls that do not exist: {', '.join(unknown)}")
    return Law(law_id, text(meta["title"], "title"), text(meta["version"], "version"),
               text(source[0], "the canonical link"), one["text-checked"], one["rights"],
               tuple(v for n, v in said if n == "note"), tuple(entries))


def law_file(law_id: str) -> bytes | None:
    """The installed file of a law, or None."""
    return (LAW_DIR / f"{law_id}.json").read_bytes() if law_id in installed() else None


@cache
def installed() -> dict[str, Law]:
    laws = {}
    for p in sorted(LAW_DIR.glob("*.json")):
        try:
            laws[p.stem] = parse_law(p.read_bytes(), p.stem)
        except OSError as exc:
            raise LawError(f"law file {p.name}: cannot be read ({type(exc).__name__})") from None
    return laws


def with_law_mappings(data: dict[str, Any]) -> dict[str, Any]:
    """A valid controls document with each law's own mappings added to the controls they name, once."""
    def mappings(c: dict[str, Any]) -> list[dict[str, Any]]:
        has = c.get("mappings") or []
        there = {(m["framework"], m["requirement"]) for m in has}
        return [*has, *({"framework": law.id, "requirement": e.id, "relationship": "intersects-with"}
                        for law in installed().values() for e in law.entries
                        if c["id"] in e.controls and (law.id, e.id) not in there)]
    return {**data, "controls": [{**c, "mappings": mappings(c)} for c in data["controls"]]}


# ---------- what a build says about a law ----------

def check_refs(reqs: Iterable[dict[str, Any]], laws: Iterable[Law], *, only: str | None = None,
               marks: bool = True) -> None:
    """LawError unless every legal_refs value names an entry of one of the laws, and every legal_refs_proposed value
    is one of its requirement's legal_refs: a mark that fits none would make a reference look confirmed. With `only`,
    a law's id, references to other laws are left alone. Without `marks`, legal_refs_proposed is not looked at."""
    valid = [f"{law.id}:{e.id}" for law in laws for e in law.entries]
    known = set(valid)

    def shown(value: Any) -> str:  # untrusted, and printed: nothing that moves the cursor or starts a line
        return "".join(c if c.isprintable() else "?" for c in str(value)[:200])

    for r in reqs:
        refs = r.get("legal_refs", [])
        name = shown(r.get("id") or "a requirement with no id")[:80]
        if not isinstance(refs, list):
            raise LawError(f'{name}: legal_refs is not a list such as ["{valid[0]}"]')
        marked = r.get("legal_refs_proposed", []) if marks else []
        if not isinstance(marked, list):
            raise LawError(f'{name}: legal_refs_proposed is not a list such as ["{valid[0]}"]')
        if refs and not (isinstance(r.get("id"), str) and r["id"].strip()):
            raise LawError(f"{name} has legal_refs; give it an id")
        for ref in refs:
            if only and isinstance(ref, str) and not ref.startswith(f"{only}:"):
                continue
            if not isinstance(ref, str) or ref not in known:
                near = ", ".join(difflib.get_close_matches(str(ref)[:200], valid, 3, 0))
                raise LawError(f'{name} cites "{shown(ref)}", which is not an entry of a law here; nearest: {near}')
        have = set(refs)
        for ref in marked:
            if not isinstance(ref, str) or ref not in have:
                raise LawError(f'{name}: legal_refs_proposed holds "{shown(ref)}", which is not one of its legal_refs; '
                               "write it exactly as it stands there, or take it out")


def proposed(req: dict[str, Any]) -> list[str]:
    """The requirement's references that an agent chose and no person has confirmed."""
    listed = req.get("legal_refs_proposed") or []
    return [ref for ref in req.get("legal_refs") or [] if ref in listed]


def judge(law: Law, cited: list[tuple[list[str], dict[str, Any], bool]], controls: dict[str, str]) -> dict[str, Any]:
    """Each entry's state. `cited` holds (a requirement's legal_refs, its row for the reader, whether it is
    proven); `controls` holds pass, fail or no_evidence per build control. A row's `proposed` holds the references
    an agent chose; in the result it is True beside the entries it names, and absent elsewhere."""
    rows = []
    for e in law.entries:
        ref = f"{law.id}:{e.id}"
        by = [({**{k: v for k, v in row.items() if k != "proposed"},
                **({"proposed": True} if ref in row.get("proposed", ()) else {})}, ok)
              for refs, row, ok in cited if ref in refs]
        found = [{"control": c, "status": controls[c]} for c in e.controls if c in controls]
        statuses = {c["status"] for c in found}
        if by and all(ok for _, ok in by) and "fail" not in statuses:
            state = "evidence_shown"
        else:
            state = "evidence_incomplete" if by or statuses - {"no_evidence"} else "no_evidence"
        rows.append({"entry": e.id, "title": e.title, "text": e.text, "state": state, "supports": e.evidence,
                     "limits": e.limits, "duty": e.duty, "requirements": [row for row, _ in by], "controls": found})
    shown = [r for r in rows if r["state"] == "evidence_shown"]
    unsure = sum(any("proposed" in q for q in r["requirements"]) for r in rows)
    ties = [max((q["commit"] for q in r["requirements"]), key=list(TIES).index) for r in shown]  # the weakest
    return {"id": law.id, "title": law.title, "text_version": law.text_version, "source": law.source,
            "checked": law.checked, "notes": list(law.notes),
            "counts": {s: sum(r["state"] == s for r in rows) for s in STATES},
            **({"proposed": unsure} if unsure else {}),
            "shown_by": {t: ties.count(t) for t in ("run", "code", "stated")}, "entries": rows}


def summary(info: dict[str, Any]) -> str:
    """All entries counted; the shown ones apart by what ties the run to the release, because a
    statement is not a proof."""
    counts, by = info["counts"], info["shown_by"]
    out = [f"{counts[s]} {STATE_LABEL[s].lower()}" for s in STATES]
    if counts["evidence_shown"]:
        out[0] += (f" ({by['run']} whose runs name the commit, "
                   + (f"{by['code']} by a code fingerprint that whoever made the dossier gave, " if by["code"] else "")
                   + f"{by['stated']} only by the statement of whoever made the dossier)")
    unsure = info.get("proposed", 0)
    return (f"{sum(counts.values())} entries: {', '.join(out)}"
            + (f"; {unsure} cited by a {PROPOSED}" if unsure else ""))


# How a proven requirement's tests are tied to the release, strongest first. A given fingerprint must at least
# equal the one the run recorded; a run that names nothing is compared with nothing.
TIES = {"run": "each test passed in a run that names the release commit",
        "code": "a run counts by a code fingerprint that whoever made the dossier gave; it names another commit or none",
        "stated": "a run names no commit; whoever made the dossier states it",
        "none": "no release commit is named"}
_CONTROL_SAYS = {"pass": "the build recorded a pass", "fail": "the build recorded a failure",
                 "no_evidence": "nothing recorded"}


def markdown(info: dict[str, Any], esc: Callable[[Any], str], verdicts: dict[str, str]) -> list[str]:
    """One law as a table: what stands behind each entry, beside what that cannot show and what stays a duty."""
    lines = [f"**{summary(info)}.**", "",
             f"Text: {esc(info['text_version'])}, {esc(info['source'])} (entries checked against it on "
             f"{esc(info['checked'])}).", "",
             *(f"- {esc(n)}" for n in info["notes"]), "",
             f"Evidence shown: {SHOWN_MEANS} Evidence incomplete: a citing requirement is not proven by "
             "recorded test runs, no release commit was named, a control failed, or only a build control speaks to the "
             "entry. No evidence: nothing in this build speaks to it.", "", NEXT_STEP, "",
             "| Entry | State and what stands behind it | What this cannot show | Stays an organisational or legal "
             "duty |", "|---|---|---|---|"]
    for r in info["entries"]:
        behind = [f"{esc(q['id'])}: {esc(verdicts.get(q['verdict'], q['verdict']))}"
                  + (f" ({TIES[q['commit']]})" if "commit" in q else "")
                  + (f" ({PROPOSED})" if q.get("proposed") else "") for q in r["requirements"]]
        behind += [f"{esc(c['control'])}: {_CONTROL_SAYS[c['status']]}" for c in r["controls"]]
        if r["state"] == "no_evidence":
            behind.append(f"Would support it: {esc(r['supports'])}")
        lines.append(f"| {esc(r['entry'])}: {esc(r['title'])}. {esc(r['text'])} | **{STATE_LABEL[r['state']]}**. "
                     f"{'; '.join(behind)} | {esc(r['limits'])} | {esc(r['duty'])} |")
    return [*lines, ""]
