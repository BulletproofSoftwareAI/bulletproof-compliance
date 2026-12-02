"""The repository's GitHub Actions put no `${{ }}` expression inside a step's shell script.

An expression in `run:` is pasted into the script before the shell parses it, so a value that holds quotes
or `$(...)` becomes code. Values reach the scripts through `env:` (or a variable the runner sets, such as
GITHUB_ACTION_PATH) and are quoted there, where the shell only ever sees them as data.
"""

from __future__ import annotations

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")  # PyYAML comes with the server extra (through pyhanko)

ROOT = Path(__file__).resolve().parents[2]
ACTIONS = sorted((ROOT / "action").glob("*/action.yml"))


def _steps(doc):
    if "runs" in doc:  # a composite action
        yield from doc["runs"].get("steps", [])
    for job in (doc.get("jobs") or {}).values():  # a workflow
        yield from job.get("steps", [])


def test_the_actions_are_found():
    assert {p.parent.name for p in ACTIONS} >= {"ingest", "witness"}


@pytest.mark.parametrize("path", ACTIONS + sorted((ROOT / ".github" / "workflows").glob("*.yml")),
                         ids=lambda p: str(p.relative_to(ROOT)))
def test_no_expression_is_pasted_into_a_run_script(path):
    doc = yaml.safe_load(path.read_text())
    pasted = [s.get("name", "?") for s in _steps(doc) if "${{" in str(s.get("run", ""))]
    assert not pasted, f"{path.name}: move these steps' expressions into env: {pasted}"
