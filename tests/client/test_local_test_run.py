"""A test run on a machine without GitHub Actions is recorded as declared evidence carrying the JUnit file.

Only a GitHub OIDC token may write a `test_run` record (it becomes `ci_verified`). A local run has an
ingest token, so it is sent as an `evidence` record with the JUnit XML as its payload and labelled
`source=local`; bpcd records it as `declared`, so it never passes for CI evidence. This needs no code:
`bpc evidence add` already does it. The test pins that it keeps working.
"""

import httpx

from bpc.cli import main

from .test_client import connect

JUNIT = (b'<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest" tests="2" failures="0" '
         b'errors="0" skipped="0"><testcase classname="t" name="a"/><testcase classname="t" name="b"/>'
         b"</testsuite></testsuites>")


def test_a_local_run_is_a_declared_evidence_record_with_the_junit_file(live, monkeypatch, capsys, tmp_path):
    connect(live, monkeypatch, capsys)
    junit = tmp_path / "junit.xml"
    junit.write_bytes(JUNIT)
    assert main(["evidence", "add", str(junit), "--name", "pytest", "--attr", "source=local",
                 "--attr", "format=junit", "--attr", "status=passed"]) == 0
    rec = live.svc.ledger.get("api", 1)
    assert rec["type"] == "evidence"
    assert (rec["assurance"], rec["actor_kind"]) == ("declared", "agent")
    assert {k: rec["attrs"][k] for k in ("name", "source", "format", "status")} == {
        "name": "pytest", "source": "local", "format": "junit", "status": "passed"}
    assert rec["attrs"]["size"] == len(JUNIT)
    assert live.svc.ledger.read_payload("api", 1) == JUNIT
    status = httpx.get(f"{live.url}/v1/projects/api/status", headers={"Authorization": f"Bearer {live.token}"})
    assert status.status_code == 200 and status.json()["records"] == 1


def test_the_same_token_cannot_claim_a_test_run(live):
    r = httpx.post(f"{live.url}/v1/projects/api/records", headers={"Authorization": f"Bearer {live.token}"},
                   json={"type": "test_run", "idempotency_key": "local-1", "attrs": {"name": "pytest"}})
    assert r.status_code == 403
    assert live.svc.ledger.size("api") == 0
