"""Where issued documents are read from, and how their templates escape.

A document's files live at documents/<project>/<doc_type>/<doc_id>/<stem>.<name>. The project comes from the
request and the rest from the stored issuance record, so every part must stay one plain name: a `..` or a
separator would otherwise serve a file from another project's documents or from outside documents/.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from bpc.docs import base
from bpc.docs.base import DocumentError
from bpc.docs.issue import output_path, stored_output


def _attrs(**over):
    return {"doc_type": "poam", "doc_id": "d1", "stem": "report", **over}


def _docs(tmp_path):
    docs = tmp_path / "documents"
    for d in (docs, docs / "p", docs / "p" / "poam", docs / "p" / "poam" / "d1", docs / "q"):
        d.mkdir(mode=0o700)
    (docs / "p" / "poam" / "d1" / "report.md").write_text("ok\n")
    return docs


def test_a_stored_document_is_found(tmp_path):
    docs = _docs(tmp_path)
    assert stored_output(docs, "p", _attrs(), "md") == docs / "p" / "poam" / "d1" / "report.md"


@pytest.mark.parametrize(("project", "attrs"), [
    ("p", _attrs(doc_type="..", doc_id="..")),                       # outside documents/
    ("p", _attrs(doc_type="..", doc_id="q")),                        # another project's directory
    ("..", _attrs(doc_type="documents", doc_id="q")),
    ("p", _attrs(stem="../../../q/report")),
])
def test_a_name_that_leaves_the_documents_directory_is_never_served(tmp_path, project, attrs):
    docs = _docs(tmp_path)
    # where a plain join of the names lands: plant a file there, so only the name check can refuse it
    planted = Path(os.path.normpath(docs / project / attrs["doc_type"] / attrs["doc_id"] / f"{attrs['stem']}.md"))
    assert planted.is_relative_to(tmp_path) and not planted.is_relative_to(docs / "p")
    planted.write_text("not this document's\n")
    assert stored_output(docs, project, attrs, "md") is None
    with pytest.raises(DocumentError, match="refusing the document path"):
        output_path(docs, project, attrs, "md")


def test_html_templates_are_escaped_and_markdown_templates_are_not():
    e = base.env()
    assert e.select_template(["poam.html.j2"]).render  # the loader still finds them
    assert e.autoescape("poam.html.j2") is True
    assert e.autoescape("poam.md.j2") is False
    assert e.autoescape("anything.else") is True and e.autoescape(None) is True
    assert e.from_string("{{ v }}").render(v="<script>") == "&lt;script&gt;"
