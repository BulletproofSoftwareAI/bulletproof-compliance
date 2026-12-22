"""Framework catalogs: which requirements exist, where their text came from, and under what terms.

NIST catalogs are vendored byte-for-byte from usnistgov/oscal-content and
pinned by sha256 here, so a changed file fails loudly instead of silently
changing what a report says. NIST publishes no OSCAL for SP 800-218A or AI 600-1;
tools/build_nist_profiles.py extracts those from the pinned NIST PDFs (public
domain, verbatim) and the generated files are pinned here too. Catalogs for
frameworks whose text is not free to copy (SOC 2, ISO/IEC 27001, SLSA) are
written by tools/build_catalogs.py with identifiers and our own summaries only.
Laws in catalogs/law/ describe themselves (laws.py): each file there is a framework, with no entry here.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from .laws import Law, LawError, installed

CATALOG_DIR = Path(__file__).resolve().parent / "catalogs"
OSCAL_CONTENT = "https://github.com/usnistgov/oscal-content/blob/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/"


class FrameworkError(ValueError):
    pass


@dataclass(frozen=True)
class Framework:
    id: str
    title: str
    file: str
    source: str
    rights: str
    sha256: str | None = None  # pinned for vendored third-party catalogs
    leaf_class: str | None = None  # the catalog class a control maps to (e.g. SSDF tasks, AI RMF subcategories)
    law: Law | None = None  # set for a law from catalogs/law/

    @property
    def catalog_href(self) -> str:
        """Where an OSCAL document should point for this catalog: upstream for vendored files, else ours."""
        return self.source if self.file.startswith("nist/") else f"catalogs/{self.file}"


FRAMEWORKS: dict[str, Framework] = {f.id: f for f in (
    Framework("nist-ssdf-1.1", "NIST SP 800-218 Secure Software Development Framework v1.1",
              "nist/NIST_SP800-218_ver1_catalog.json",
              OSCAL_CONTENT + "nist.gov/SP800-218/ver1/json/NIST_SP800-218_ver1_catalog.json",
              "US Government work, public domain; CC0 1.0 worldwide (usnistgov/oscal-content LICENSE.md)",
              "fb864f27ccfe2c501737455180db91d8c05285a2ebb3fe1bdf1e193b06081634", "task"),
    Framework("nist-ai-rmf-1.0", "NIST AI 100-1 Artificial Intelligence Risk Management Framework 1.0",
              "nist/NIST_AI-RMF_v1_catalog.json",
              OSCAL_CONTENT + "nist.gov/AI100-1/ver1/json/NIST_AI-RMF_v1_catalog.json",
              "US Government work, public domain; CC0 1.0 worldwide (usnistgov/oscal-content LICENSE.md)",
              "09de09ecd15f861c4ec05aa192872dc2faafc3bef41c4bc57e19247e84f92545", "subcategory"),
    Framework("nist-sp-800-218a", "NIST SP 800-218A SSDF Community Profile for Generative AI and Dual-Use "
              "Foundation Models", "nist-derived/nist-sp-800-218a.json",
              "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218A.pdf via "
              "tools/build_nist_profiles.py",
              "US Government work, public domain; extracted verbatim from the NIST PDF",
              "88ff0e5be927ca7ac3324837337a937b65fa82ac33db6435d99c8679e33e41cc", "task"),
    Framework("nist-ai-600-1", "NIST AI 600-1 Generative AI Profile (suggested actions)",
              "nist-derived/nist-ai-600-1.json",
              "https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf via tools/build_nist_profiles.py",
              "US Government work, public domain; extracted verbatim from the NIST PDF",
              "3af3ad8831ad9f4c0c9d7b58996431e166050ff03090c3fadf961c51de09ed60", "action"),
    Framework("aicpa-tsc-2017", "SOC 2 Trust Services Criteria (selected common criteria)", "bpc/aicpa-tsc-2017.json",
              "tools/build_catalogs.py", "identifiers only; summaries are bulletproof-compliance's own wording"),
    Framework("iso-27001-2022-a8", "ISO/IEC 27001:2022 Annex A 8.25 to 8.34", "bpc/iso-27001-2022-a8.json",
              "tools/build_catalogs.py", "identifiers only; summaries are bulletproof-compliance's own wording"),
    Framework("slsa-1.2", "SLSA v1.2 Build and Source tracks", "bpc/slsa-1.2.json", "tools/build_catalogs.py",
              "summaries of an attribution-licensed specification; slsa.dev is normative"),
    Framework("iso-42001-2023", "ISO/IEC 42001:2023 Annex A AI management system controls",
              "bpc/iso-42001-2023.json", "tools/build_catalogs.py",
              "identifiers only; summaries are bulletproof-compliance's own wording"),
    Framework("eu-ai-act-2024", "EU AI Act, Regulation (EU) 2024/1689 (selected obligations)",
              "bpc/eu-ai-act-2024.json", "tools/build_catalogs.py",
              "article numbers only; summaries are bulletproof-compliance's own wording, not legal advice"),
    Framework("nydfs-500-2023", "NYDFS 23 NYCRR Part 500 (as amended 2023)", "bpc/nydfs-500-2023.json",
              "tools/build_catalogs.py", "section numbers only; summaries are bulletproof-compliance's own wording"),
    Framework("sox-itgc", "IT general controls for SOX 404 (bulletproof-compliance model)", "bpc/sox-itgc.json",
              "tools/build_catalogs.py", "bulletproof-compliance's own model; not a published standard"),
    Framework("naic-668", "NAIC Insurance Data Security Model Law (#668)", "bpc/naic-668.json",
              "tools/build_catalogs.py", "section numbers only; summaries are bulletproof-compliance's own wording"),
    Framework("owasp-asvs-5.0", "OWASP ASVS 5.0.0 Level 2, V15 Secure Coding and Architecture",
              "bpc/owasp-asvs-5.0.json", "tools/build_catalogs.py",
              "requirement identifiers only (ASVS is CC BY-SA 4.0); summaries are bulletproof-compliance's own "
              "wording; the other ASVS chapters verify the running application"),
)}
for _law in installed().values():
    if _law.id in FRAMEWORKS:
        raise LawError(f"law file {_law.id}.json: {_law.id} is already the id of another framework")
    FRAMEWORKS[_law.id] = Framework(_law.id, _law.title, f"law/{_law.id}.json", _law.source, _law.rights, law=_law)


@dataclass(frozen=True)
class Requirement:
    framework: str
    id: str
    title: str
    text: str
    group: str


def _prose(parts: list[dict[str, Any]] | None, names: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for p in parts or []:
        if p.get("name") in names and p.get("prose"):
            out.append(p["prose"])
        out += _prose(p.get("parts"), names)
    return out


@cache
def catalog(framework_id: str) -> dict[str, Any]:
    fw = FRAMEWORKS.get(framework_id)
    if fw is None:
        raise FrameworkError(f"unknown framework {framework_id!r}")
    raw = (CATALOG_DIR / fw.file).read_bytes()
    if fw.sha256 and hashlib.sha256(raw).hexdigest() != fw.sha256:
        raise FrameworkError(f"{fw.file} does not match its pinned sha256; re-vendor it deliberately")
    return json.loads(raw)["catalog"]


@cache
def requirements(framework_id: str) -> dict[str, Requirement]:
    """Every mappable requirement in a framework, keyed by its catalog id."""
    fw = FRAMEWORKS[framework_id]
    out: dict[str, Requirement] = {}

    def walk(items: list[dict[str, Any]], group: str) -> None:
        for it in items:
            children = it.get("controls", [])
            leaf = it.get("class") == fw.leaf_class if fw.leaf_class else not children
            if leaf:  # AI RMF states each subcategory in its overview; SSDF and ours in the statement
                text = " ".join(_prose(it.get("parts"), ("overview",)) or _prose(it.get("parts"), ("statement",)))
                out[it["id"]] = Requirement(framework_id, it["id"], it.get("title", it["id"]),
                                            re.sub(r"\s+", " ", text).strip(), group)
            label = f"{it['id']} {it['title']}" if it.get("title") and it["title"] != it["id"] else it["id"]
            walk(children, label if not leaf else group)
            walk(it.get("groups", []), label)

    walk(catalog(framework_id).get("groups", []), "")
    return out
