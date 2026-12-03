"""What every generated document shares: evidence cut-offs, ids, escaping, templates, OSCAL helpers.

A document is built from records inside signed checkpoints only, and every id
and timestamp in it derives from those checkpoints, so its Markdown and JSON
outputs regenerate byte for byte from the same ledger.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from importlib import resources
from typing import Any

from ..core.canonical import canonical_bytes
from ..core.ledger import Ledger

OSCAL_VERSION = "1.2.3"
SELF_ASSESSMENT = "Management self-assessment generated from the evidence ledger. Not an independent audit opinion."
NS = "https://bulletproofsoftware.ai/ns/bpc"  # OSCAL prop namespace
_NS = uuid.UUID("6f0f0c4e-8d43-5d2a-9b51-3c3b1f0e2a77")  # bpc document namespace (fixed forever)
ASSURANCE_NOTE = (
    "Assurance levels: *platform_verified* = read from GitHub by bpcd; *ci_verified* = delivered with a GitHub "
    "Actions OIDC token; *human_mfa* = decided in the portal with a fresh TOTP code; *system* = written by bpcd "
    "itself; *declared* = reported by the developer's or agent's own tooling.")


class DocumentError(ValueError):
    """The document cannot be generated from the evidence available."""


@dataclass(frozen=True)
class CheckpointRef:
    size: int
    root: str
    time: str

    @classmethod
    def latest(cls, ledger: Ledger, project: str) -> CheckpointRef:
        cps = [c for c in ledger.checkpoints() if c["kind"] == "project" and c["project"] == project]
        if not cps:
            raise DocumentError(f"project {project!r} has no signed checkpoint yet")
        cp = max(cps, key=lambda c: c["size"])
        return cls(cp["size"], cp["root"], cp["ts"])

    @classmethod
    def latest_or_none(cls, ledger: Ledger, project: str) -> CheckpointRef | None:
        try:
            return cls.latest(ledger, project)
        except DocumentError:
            return None

    def to_dict(self) -> dict[str, Any]:
        return {"size": self.size, "root": self.root, "time": self.time}


def subject_key(subject: dict[str, Any]) -> str:
    return canonical_bytes(subject).decode()


def doc_uuid(origin: str, project: str, doc_type: str, subject: dict[str, Any], version: int,
             part: str = "doc") -> str:
    return str(uuid.uuid5(_NS, f"{origin}|{project}|{doc_type}|{subject_key(subject)}|v{version}|{part}"))


def cite(rec: dict[str, Any]) -> dict[str, Any]:
    """How a document lists one ledger record it relies on."""
    return {"project": rec["project"], "seq": rec["seq"], "hash": rec["hash"], "type": rec["type"],
            "assurance": rec["assurance"], "received_ts": rec["received_ts"], "client_ts": rec["client_ts"]}


def ref(project: str, seq: int, home: str) -> str:
    """A footnote label for a record: `r12` in the document's own chain, `org-r3` in another."""
    return f"r{seq}" if project == home else f"{'org' if project == 'bpc.org' else project}-r{seq}"


# ── text ─────────────────────────────────────────────────────────────────────

# Values are always placed mid-line, where only these characters can start markup
# (emphasis, code, links/images, raw HTML, table cells, strikethrough).
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|~])")


def md_escape(value: Any) -> str:
    """Escape untrusted text (PR titles, branch names) so it renders as literal Markdown text."""
    text = " ".join(str("" if value is None else value).split())
    return _MD_SPECIAL.sub(r"\\\1", text)


def line(value: Any) -> str:
    """OSCAL strings may not start or end with whitespace, nor be empty."""
    text = " ".join(str("" if value is None else value).split())
    return text or "none"


def env():  # type: ignore[no-untyped-def]
    """The document templates. HTML templates (*.html.j2) are always autoescaped; Markdown templates (*.md.j2)
    are not, since their values go through the `md` filter (md_escape) instead. Any other template, and a
    template from a string, is escaped: a new kind of template is safe until it is listed here."""
    import jinja2

    e = jinja2.Environment(
        loader=jinja2.PackageLoader("bpc.docs", "templates"),
        autoescape=jinja2.select_autoescape(enabled_extensions=("html.j2", "html", "xml"),
                                            disabled_extensions=("md.j2",), default_for_string=True,
                                            default=True),
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True, lstrip_blocks=True,
    )
    e.filters["md"] = md_escape
    e.filters["counts"] = lambda items: ", ".join(f"{md_escape(name)} ({n})" for name, n in items)
    e.filters["short"] = lambda h: (h or "")[:12]
    e.globals["ref"] = ref
    e.globals["assurance_note"] = ASSURANCE_NOTE
    return e


def render_markdown(template: str, model: dict[str, Any]) -> str:
    return env().get_template(template).render(m=model)


def render_html(template: str, model: dict[str, Any]) -> str:
    css = resources.files("bpc.docs").joinpath("templates/document.css").read_text()
    return env().get_template(template).render(m=model, css=css)


def json_bytes(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


oscal_bytes = json_bytes


# ── OSCAL ────────────────────────────────────────────────────────────────────


def evidence_href(origin: str, project: str, seq: int) -> str:
    return f"bpc://{origin}/project/{project}/record/{seq}"


def oscal_observations(model: dict[str, Any], uid) -> list[dict[str, Any]]:  # type: ignore[no-untyped-def]
    """One OSCAL observation per cited ledger record."""
    out = []
    for e in model["evidence"]:
        label = ref(e["project"], e["seq"], model["project"])
        out.append({
            "uuid": uid(f"obs:{e['project']}:{e['seq']}"),
            "title": line(f"Ledger record {e['project']}/{e['seq']}: {e['type']}"),
            "description": line(f"{e['type']} record, assurance {e['assurance']}, received {e['received_ts']}."),
            "props": [{"name": "assurance", "ns": NS, "value": e["assurance"]},
                      {"name": "record-hash", "ns": NS, "value": e["hash"]},
                      {"name": "footnote", "ns": NS, "value": label}],
            "methods": ["EXAMINE"],
            "relevant-evidence": [{"href": evidence_href(model["origin"], e["project"], e["seq"]),
                                   "description": line(f"sha256 {e['hash']}")}],
            "collected": e["received_ts"],
        })
    return out


def oscal_metadata(model: dict[str, Any], *, extra_props: list[dict[str, str]] = ()) -> dict[str, Any]:  # type: ignore[assignment]
    props = [{"name": "doc-type", "ns": NS, "value": model["doc_type"]},
             {"name": "checkpoint-size", "ns": NS, "value": str(model["checkpoint"]["size"])},
             {"name": "checkpoint-root", "ns": NS, "value": model["checkpoint"]["root"]},
             {"name": "self-assessment", "ns": NS, "value": "true"}, *extra_props]
    return {"title": line(model["title"]), "last-modified": model["generated_at"], "version": str(model["version"]),
            "oscal-version": OSCAL_VERSION, "props": props, "remarks": model["label"]}
