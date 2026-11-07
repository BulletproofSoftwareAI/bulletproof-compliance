"""Build OSCAL catalogs for NIST SP 800-218A and NIST AI 600-1 from the official PDFs (deterministic).

    python tools/build_nist_profiles.py NIST.SP.800-218A.pdf NIST.AI.600-1.pdf

NIST publishes no OSCAL for these two profiles, so the catalogs are extracted from the PDFs (needs
`pdftotext` from poppler). Both are US Government works, so the task and action text is kept verbatim.
Each PDF is pinned by sha256 below, and the extraction is checked rather than trusted:

- 800-218A: every SSDF v1.1 task must appear, with the 39 tasks the profile marks as unchanged
  matching the vendored SSDF catalog's wording apart from three wording edits NIST made (listed in
  KNOWN_218A_EDITS); six tasks are new.
- AI 600-1: 212 suggested actions, each with at least one of the twelve GAI risks from section 2.
  Columns are assigned from word coordinates, so a cramped line cannot move a word into the wrong column.
  One misprinted action id and NIST's shortened risk tags are corrected from explicit tables, and the
  corrections are written into the catalog's metadata.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import subprocess
import sys
import tempfile
import unicodedata
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "src" / "bpc" / "controls" / "catalogs" / "nist-derived"
sys.path.insert(0, str(ROOT / "src"))

NS = uuid.UUID("7d1b3f0e-2a4c-5e6f-8a9b-0c1d2e3f4a5b")
MODIFIED = "2026-10-24T00:00:00.000000Z"
PDF_218A = ("https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218A.pdf",
            "e088c8bc75716824dae7c36a987f408364638561d381ed001b5c12254a7b10d8")
PDF_600_1 = ("https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf",
             "6e73620ab6b64e90ef2c04bf0e0d6246185a2f4b1b13cab0df494496cff89b6a")
# tasks 800-218A leaves unmarked whose wording still differs from the SSDF v1.1 OSCAL catalog
KNOWN_218A_EDITS = {"PO.5.2", "PW.1.3"}  # PO.5.2 reworded by NIST; PW.1.3 has a stray ".Formerly PW.4.3" in OSCAL
RIGHTS = ("US Government work, not subject to copyright in the United States (17 U.S.C. 105). Text extracted "
          "verbatim from the NIST PDF by tools/build_nist_profiles.py; the PDF is authoritative.")


def _uuid(*parts: str) -> str:
    return str(uuid.uuid5(NS, "/".join(parts)))


def _check_pdf(path: Path, pin: tuple[str, str]) -> None:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != pin[1]:
        raise SystemExit(f"{path} has sha256 {digest}, expected {pin[1]} ({pin[0]})")


def _pdftotext(path: Path, *args: str) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out"
        subprocess.run(["pdftotext", *args, str(path), str(out)], check=True)
        return out.read_text(encoding="utf-8")


def _clean(text: str) -> str:
    """Join wrapped lines: pdftotext keeps the hyphen of a word wrapped across lines and adds a space."""
    return re.sub(r"(\w)- (\w)", r"\1-\2", " ".join(unicodedata.normalize("NFKC", text).split()))


# ── NIST SP 800-218A ─────────────────────────────────────────────────────────

_SEG = re.compile(r"\S+(?: \S+)*")
_TASK = re.compile(r"^((?:PO|PS|PW|RV)\.\d+\.\d+): ?(.*)$")
_PRACTICE = re.compile(r"(?:^| )([A-Z][^()]*?) \(((?:PO|PS|PW|RV)\.\d+)\): ")
_GROUP = re.compile(r"(.*) \((PO|PS|PW|RV)\)")


def parse_218a(layout: str) -> dict:
    lines = layout.replace("\f", "").split("\n")
    rows, i = [], 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith(" Practice ") and "Priority" in ln and "Task" in ln:
            hdr0 = lines[i - 1]
            starts = [0, ln.index("Task"), ln.index("Priority"), hdr0.index("Recommendations"),
                      hdr0.index("Informative")]
            i += 2
            while i < len(lines) and not lines[i].startswith(("NIST SP 800-218A", "References")):
                text = lines[i]
                if text.strip() and not re.fullmatch(r"\s*\d+\s*", text):
                    cols = ["", "", "", "", ""]
                    for m in _SEG.finditer(text):
                        col = max(k for k, s in enumerate(starts) if s <= m.start() + 3)
                        cols[col] = (cols[col] + " " + m.group()).strip()
                    rows.append(cols)
                i += 1
            continue
        i += 1
    groups, tasks, order, col1, current, group = {}, {}, [], "", None, None
    for c1, c2, c3, c4, _refs in rows:
        g = _GROUP.fullmatch(c1)
        if g and not c2 and not c3:
            group = g.group(2)
            groups[group] = g.group(1)
            continue
        col1 += " " + c1
        m = _TASK.match(c2)
        if m:
            current = m.group(1)
            order.append(current)
            tasks[current] = {"id": current, "text": m.group(2), "priority": c3, "notes": c4, "group": group}
        elif current:
            t = tasks[current]
            t["text"], t["priority"], t["notes"] = (f"{t['text']} {c2}".strip(), f"{t['priority']} {c3}".strip(),
                                                    f"{t['notes']} {c4}".strip())
    practices = {m.group(2): re.split(r"(?<=[.\]])\s+", m.group(1).strip())[-1]
                 for m in _PRACTICE.finditer(" ".join(col1.split()))}
    out = []
    for tid in order:
        t = tasks[tid]
        text = _clean(t["text"])
        relation = "unchanged"
        for marker, rel in (("[Modified from SSDF 1.1]", "modified"), ("[Not part of SSDF 1.1]", "added")):
            if marker in text:
                text, relation = text.replace(marker, "").strip(), rel
        notes = _clean(t["notes"])
        out.append({**t, "text": text, "relation": relation, "priority": t["priority"].strip(),
                    "notes": "" if notes == "No additions to SSDF 1.1" else notes,
                    "practice": tid.rsplit(".", 1)[0]})
    return {"groups": groups, "practices": practices, "tasks": out}


def check_218a(parsed: dict) -> None:
    from bpc.controls.frameworks import requirements

    ssdf = requirements("nist-ssdf-1.1")
    ids = [t["id"] for t in parsed["tasks"]]
    assert len(ids) == len(set(ids)) == 48, len(ids)
    assert set(ssdf) <= set(ids), sorted(set(ssdf) - set(ids))
    assert {t["priority"] for t in parsed["tasks"]} == {"High", "Medium", "Low"}
    assert set(parsed["practices"]) == {t["practice"] for t in parsed["tasks"]}

    def norm(x: str) -> str:
        return re.sub(r"\s+", " ", x.replace("’", "'")).strip()

    for t in parsed["tasks"]:
        if t["id"] not in ssdf:
            assert t["relation"] == "added", t["id"]
        elif t["relation"] == "unchanged" and t["id"] not in KNOWN_218A_EDITS:
            assert norm(t["text"]) == norm(ssdf[t["id"]].text), (t["id"], t["text"], ssdf[t["id"]].text)


def catalog_218a(parsed: dict) -> dict:
    groups = []
    for gid, gtitle in parsed["groups"].items():
        practices = []
        for pid, ptitle in parsed["practices"].items():
            if not pid.startswith(gid + "."):
                continue
            controls = []
            for t in (t for t in parsed["tasks"] if t["practice"] == pid):
                parts = [{"id": f"{t['id']}_smt", "name": "statement", "prose": t["text"]}]
                if t["notes"]:
                    parts.append({"id": f"{t['id']}_gdn", "name": "guidance", "prose": t["notes"]})
                controls.append({"id": t["id"], "class": "task", "title": t["id"],
                                 "props": [{"name": "priority", "ns": "https://bulletproof.dev/ns/oscal",
                                            "value": t["priority"]},
                                           {"name": "ssdf-1.1-relation", "ns": "https://bulletproof.dev/ns/oscal",
                                            "value": t["relation"]}],
                                 "parts": parts})
            practices.append({"id": pid, "class": "practice", "title": ptitle, "controls": controls})
        groups.append({"id": gid, "class": "group", "title": gtitle, "controls": practices})
    return {"catalog": {
        "uuid": _uuid("catalog", "nist-sp-800-218a"),
        "metadata": {
            "title": "NIST SP 800-218A: Secure Software Development Practices for Generative AI and Dual-Use "
                     "Foundation Models (SSDF Community Profile)",
            "last-modified": MODIFIED, "version": "July 2024", "oscal-version": "1.2.3",
            "props": [{"name": "keywords", "value": "nist-sp-800-218a"}],
            "remarks": f"Source: {PDF_218A[0]} (sha256 {PDF_218A[1]}), Table 1.\n\n{RIGHTS}\n\n"
                       "Each task carries its priority and how it relates to SSDF v1.1 (unchanged, modified or "
                       "added); the profile's recommendations, considerations and notes are the guidance part.",
        },
        "groups": groups,
    }}


# ── NIST AI 600-1 ────────────────────────────────────────────────────────────

_WORD = re.compile(r'<word xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">(.*?)</word>')
_ACTION = re.compile(r"^(?:GV|MP|MS|MG)-\d+\.\d+-\d{3}$")
_FN = {"GOVERN": "GV", "MAP": "MP", "MEASURE": "MS", "MANAGE": "MG"}
ID_FIXES = {"GV4.3--001": "GV-4.3-001"}  # misprinted in the PDF; the numbering implies GV-4.3-001
GAI_RISKS = ["CBRN Information or Capabilities", "Confabulation", "Dangerous, Violent, or Hateful Content",
             "Data Privacy", "Environmental Impacts", "Harmful Bias and Homogenization", "Human-AI Configuration",
             "Information Integrity", "Information Security", "Intellectual Property",
             "Obscene, Degrading, and/or Abusive Content", "Value Chain and Component Integration"]
RISK_ALIASES = {"CBRN Information and Capability": "CBRN Information or Capabilities",
                "Human AI Configuration": "Human-AI Configuration", "Environmental": "Environmental Impacts"}
# tags printed in the PDF that are not among the twelve risks; kept in risks-as-printed, not mapped
UNLISTED_TAGS = {"Civil Rights violations"}


def parse_600_1(bbox: str) -> dict:
    pages = []
    for page in bbox.split("<page ")[1:]:
        words = []
        for m in _WORD.finditer(page):
            t = unicodedata.normalize("NFKC", html.unescape(m.group(5)))
            words.append({"x": float(m.group(1)), "y": float(m.group(2)), "t": ID_FIXES.get(t, t)})
        pages.append(sorted(words, key=lambda w: (round(w["y"], 1), w["x"])))

    def lines_of(words: list[dict]) -> list[list[dict]]:
        out, cur, y = [], [], None
        for w in words:
            if y is not None and abs(w["y"] - y) > 1.0:
                out.append(cur)
                cur = []
            cur.append(w)
            y = w["y"]
        return out + ([cur] if cur else [])

    def text_of(words: list[dict]) -> str:
        return _clean(" ".join(w["t"] for w in words))

    subcats: list[str] = []
    actions: list[dict] = []
    current, table = None, None  # table: (text_x, risk_x); tables run on across pages

    def flush(block: list[dict]) -> None:
        if not block:
            return
        ids = [w for w in block if _ACTION.match(w["t"]) and w["x"] < table[0] - 3]
        if not ids:
            return  # footnotes and prose inside a table region
        if len(ids) > 1:
            raise SystemExit(f"a block holds several action ids: {[w['t'] for w in ids]}")
        body = sorted((w for w in block if w is not ids[0]), key=lambda w: (round(w["y"], 1), w["x"]))
        risk_text = text_of([w for w in body if w["x"] >= table[1]])
        tags, rest = [], risk_text
        for name in [*GAI_RISKS, *RISK_ALIASES, *UNLISTED_TAGS]:
            pat = rf"(?<![\w-]){re.escape(name)}(?![\w-])"
            if re.search(pat, rest):
                rest = re.sub(pat, "", rest, count=1)
                if name not in UNLISTED_TAGS:
                    tags.append(RISK_ALIASES.get(name, name))
        if rest.strip(" ;,"):
            raise SystemExit(f"{ids[0]['t']}: unrecognised risk text {rest!r} in {risk_text!r}")
        actions.append({"id": ids[0]["t"], "subcategory": current,
                        "text": text_of([w for w in body if w["x"] < table[1]]),
                        "risks": sorted(set(tags), key=GAI_RISKS.index), "risks_as_printed": risk_text})

    for words in pages:
        block: list[dict] = []
        last_y = None
        for line in lines_of(words):
            texts = [w["t"] for w in line]
            if texts[0] in _FN and len(line) > 1 and re.fullmatch(r"\d+\.\d+:", texts[1]) and line[0]["x"] < 60:
                if table:
                    flush(block)
                block, table = [], None
                current = f"{_FN[texts[0]]}-{texts[1][:-1]}"
                subcats.append(current)
                continue
            if "Suggested" in texts and "Risks" in texts and "Action" in texts:  # one header says just "Risks"
                sx = next(w["x"] for w in line if w["t"] == "Suggested")
                gx = next(w["x"] for w in line if w["t"] in ("GAI", "Risks") and w["x"] > sx + 100)
                table, block, last_y = (sx, gx - 4), [], None
                continue
            if table is None:
                continue
            if " ".join(texts[:3]).startswith(("AI Actor Tasks", "AI Actors:")):
                flush(block)
                block, table = [], None
                continue
            if len(line) == 1 and re.fullmatch(r"\d+", texts[0]):  # page number
                continue
            y = min(w["y"] for w in line)
            if last_y is not None and y - last_y > 20:  # a blank line separates actions
                flush(block)
                block = []
            block.extend(line)
            last_y = max(w["y"] for w in line)
        if table:
            flush(block)  # an action never runs across a page break
    return {"subcategories": subcats, "actions": actions}


def check_600_1(parsed: dict) -> None:
    from bpc.controls.frameworks import requirements

    ids = [a["id"] for a in parsed["actions"]]
    assert len(ids) == len(set(ids)) == 212, len(ids)
    rmf = requirements("nist-ai-rmf-1.0")
    for a in parsed["actions"]:
        assert a["id"].rsplit("-", 1)[0] == a["subcategory"], a["id"]
        assert a["risks"], a["id"]
        assert a["text"].endswith((".", ")")), (a["id"], a["text"][-40:])
    for sc in parsed["subcategories"]:
        fn, num = sc.split("-")
        assert f"{dict((v, k) for k, v in _FN.items())[fn]}_{num}" in rmf, sc


def catalog_600_1(parsed: dict) -> dict:
    from bpc.controls.frameworks import requirements

    rmf = requirements("nist-ai-rmf-1.0")
    names = {v: k for k, v in _FN.items()}
    functions = []
    for fn in ("GV", "MP", "MS", "MG"):
        subs = []
        for sc in (s for s in parsed["subcategories"] if s.startswith(fn + "-")):
            ref = f"{names[fn]}_{sc.split('-')[1]}"
            controls = [{
                "id": a["id"], "class": "action", "title": a["id"],
                "props": [{"name": "gai-risk", "ns": "https://bulletproof.dev/ns/oscal", "value": r}
                          for r in a["risks"]],
                "parts": [{"id": f"{a['id']}_smt", "name": "statement", "prose": a["text"]}],
            } for a in parsed["actions"] if a["subcategory"] == sc]
            subs.append({"id": sc, "class": "subcategory", "title": f"{names[fn].title()} {sc.split('-')[1]}",
                         "props": [{"name": "ai-rmf-subcategory", "ns": "https://bulletproof.dev/ns/oscal",
                                    "value": ref}],
                         "parts": [{"id": f"{sc}_smt", "name": "statement", "prose": rmf[ref].text}],
                         "controls": controls})
        functions.append({"id": fn, "class": "function", "title": names[fn].title(), "groups": subs})
    printed = {a["id"]: a["risks_as_printed"] for a in parsed["actions"]
               if set(re.split(r";\s*", a["risks_as_printed"])) - set(GAI_RISKS)}
    return {"catalog": {
        "uuid": _uuid("catalog", "nist-ai-600-1"),
        "metadata": {
            "title": "NIST AI 600-1: Artificial Intelligence Risk Management Framework: Generative Artificial "
                     "Intelligence Profile (suggested actions)",
            "last-modified": MODIFIED, "version": "July 2024", "oscal-version": "1.2.3",
            "props": [{"name": "keywords", "value": "nist-ai-600-1"}],
            "remarks": (
                f"Source: {PDF_600_1[0]} (sha256 {PDF_600_1[1]}), section 3.\n\n{RIGHTS}\n\n"
                "Each subcategory's statement is the AI RMF 1.0 wording from NIST's AI RMF OSCAL catalog. "
                f"Corrections made during extraction: action id {json.dumps(ID_FIXES)}; risk tags printed in a "
                f"shortened or variant form were mapped to the twelve risks of section 2 ({json.dumps(RISK_ALIASES)}); "
                f"tags not among the twelve were left out of gai-risk ({json.dumps(sorted(UNLISTED_TAGS))}). "
                f"Risk tags as printed, where they differ: {json.dumps(printed, ensure_ascii=False)}."),
        },
        "groups": functions,
    }}


def main(argv: list[str]) -> None:
    if len(argv) != 2:
        raise SystemExit(__doc__)
    p218a, p600 = Path(argv[0]), Path(argv[1])
    _check_pdf(p218a, PDF_218A)
    _check_pdf(p600, PDF_600_1)
    a = parse_218a(_pdftotext(p218a, "-layout"))
    check_218a(a)
    b = parse_600_1(_pdftotext(p600, "-bbox"))
    check_600_1(b)
    OUT.mkdir(parents=True, exist_ok=True)
    for name, cat in (("nist-sp-800-218a.json", catalog_218a(a)), ("nist-ai-600-1.json", catalog_600_1(b))):
        (OUT / name).write_text(json.dumps(cat, indent=1, ensure_ascii=False) + "\n")
        print(f"wrote {OUT / name}")


if __name__ == "__main__":
    main(sys.argv[1:])
