"""bp-audit end to end: one build's timeline from every trail, tamper detection, degrade, export."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bpc.audit import sources
from bpc.audit.cli import EXIT_EMPTY, EXIT_FAILED, EXIT_OK, EXIT_USAGE, main
from bpc.audit.keys import public_key
from bpc.audit.model import AuditError, Event, normalize_ts
from bpc.audit.timeline import Timeline, merge, verify_export
from bpc.core.signing import b64url

from .conftest import BUILD, OTHER, S1, _transcript, all_sources_args

# (source, kind) of every step of S1's build, in the order it happened.
EXPECTED = [
    ("claude-code", "prompt"),
    ("compliance", "session"),
    ("governance", "decision"),
    ("claude-code", "tool_call"),
    ("event-router", "tool_call"),
    ("claude-code", "tool_result"),
    ("compliance", "tool_call"),
    ("claude-code", "message"),
    ("memory", "decision"),
    ("memory", "refusal"),
    ("authz-broker", "decision"),
    ("authz-broker", "refusal"),
    ("conductor-kernel", "refusal"),
    ("governance", "refusal"),
    ("claude-code", "tool_call"),
    ("claude-code", "refusal"),
    ("validation-gate", "refusal"),
    ("claude-code", "refusal"),
    ("conductor-kernel", "phase"),
    ("compliance", "session_end"),
]


def show(w, *extra: str, ids=(BUILD, "--session", S1)) -> int:
    return main(["show", *ids, *all_sources_args(w), *extra])


def export(w, *extra: str) -> tuple[int, list[dict]]:
    out = w["out"] / "audit.jsonl"
    rc = show(w, "--jsonl", str(out), *extra)
    return rc, [json.loads(line) for line in out.read_text().splitlines()]


# ── the timeline ─────────────────────────────────────────────────────────────


def test_every_step_of_the_build_in_order(world, capsys):
    rc, lines = export(world)
    assert rc == EXIT_OK
    events = [ln for ln in lines if ln["_type"] == "event"]
    assert [(e["source"], e["kind"]) for e in events] == EXPECTED
    assert [e["ts"] for e in events] == sorted(e["ts"] for e in events)
    assert all(OTHER not in json.dumps(e) for e in events), "another session's entries leaked in"
    integrity = {e["source"]: e["integrity"] for e in events}
    assert integrity == {"compliance": "verified", "authz-broker": "verified", "memory": "verified",
                         "governance": "unverified", "validation-gate": "unverified", "conductor-kernel": "unverified",
                         "event-router": "unverified", "claude-code": "unverified"}
    # the same tool call, seen by the transcript and by the ledger, shares its tool_use_id
    assert {e["source"] for e in events if e["tool_use_id"] == "toolu_01"} == {"claude-code", "compliance"}
    report = capsys.readouterr().out
    assert "| 20 | 2026-12-11T06:34:04.000000Z | compliance | session_end |" in report


def test_every_trail_is_named_in_the_header(world):
    _, lines = export(world)
    header = lines[0]
    assert header["format"] == "bp-audit.v1" and header["ids"] == [BUILD, S1]
    assert {s["name"]: (s["status"], s["matched"]) for s in header["sources"]} == {
        "compliance": ("ok", 3), "authz-broker": ("ok", 2), "governance": ("ok", 2), "validation-gate": ("ok", 1),
        "conductor-kernel": ("ok", 2), "event-router": ("ok", 1), "memory": ("ok", 2), "bp-chain": ("absent", 0), "claude-code": ("ok", 7)}
    assert header["integrity"] == "unverified"


def test_merge_breaks_ties_by_kind_then_source():
    def ev(source, kind, seq):
        return Event(ts="2026-12-11T00:00:00.000000Z", source=source, source_seq=seq, kind=kind, summary="",
                     ref="r", integrity="unverified")
    r = sources.SourceResult("x", status="ok", events=[ev("b", "tool_result", 1), ev("a", "tool_call", 2),
                                                       ev("c", "prompt", 3), ev("a", "refusal", 1)])
    assert [e.kind for e in merge([r])] == ["prompt", "refusal", "tool_call", "tool_result"]


@pytest.mark.parametrize("raw, want", [
    ("2026-12-11T06:34:01.291Z", "2026-12-11T06:34:01.291000Z"),
    ("2026-12-11T08:34:01.291+02:00", "2026-12-11T06:34:01.291000Z"),
    ("2026-12-11T06:34:01.123456789Z", "2026-12-11T06:34:01.123456Z"),
    ("20261211T063402Z", "2026-12-11T06:34:02.000000Z"),
    ("2026-12-11T06:34:01", None),  # no zone: refused, never guessed
    ("yesterday", None),
    (None, None),
])
def test_timestamps_from_every_tool(raw, want):
    assert normalize_ts(raw) == want


def test_an_entry_without_a_time_keeps_its_place(world, tmp_path):
    path = world["transcript"]
    lines = path.read_text().splitlines()
    broken = json.loads(lines[2])
    broken["timestamp"] = "not a time"
    lines[2] = json.dumps(broken)
    path.write_text("\n".join(lines) + "\n")
    result = sources.read_transcript(path, frozenset({S1}))
    assert [e.ts for e in result.events][1:3] == ["2026-12-11T06:34:00.600000Z"] * 2
    assert any("no usable time" in w for w in result.warnings)


# ── tamper detection in the trails ───────────────────────────────────────────


def test_an_edited_broker_decision_fails(world, tmp_path):
    lines = world["broker"].read_text().splitlines()
    rec = json.loads(lines[3])
    rec["decision"] = "allow"  # turn the refusal into an approval
    lines[3] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    tampered = tmp_path / "broker.jsonl"
    tampered.write_text("\n".join(lines) + "\n")
    world["broker"] = tampered
    assert show(world) == EXIT_FAILED
    result = sources.read_broker(tampered, frozenset({BUILD}), public=public_key(world["broker_key"]))
    assert result.integrity == "failed" and "seq 4: bad signature" in result.detail
    assert all(e.integrity == "failed" for e in result.events)


def test_a_deleted_broker_record_fails_even_without_the_key(world, tmp_path):
    lines = world["broker"].read_text().splitlines()
    tampered = tmp_path / "broker.jsonl"
    tampered.write_text("\n".join(lines[:1] + lines[2:]) + "\n")
    result = sources.read_broker(tampered, frozenset({BUILD}))
    assert result.integrity == "failed" and "sequence gap" in result.detail


def test_broker_without_its_key_is_only_chained(world):
    result = sources.read_broker(world["broker"], frozenset({BUILD}))
    assert result.integrity == "chained" and {e.integrity for e in result.events} == {"chained"}


def test_an_edited_memory_proof_fails(world):
    con = sqlite3.connect(world["memory"])
    con.execute("UPDATE guardrail_proofs SET policy_decision = 'ALLOW' WHERE policy_decision = 'DENY'")
    con.commit()
    con.close()
    assert show(world) == EXIT_FAILED
    result = sources.read_memory(world["memory"], frozenset({S1}))
    assert result.integrity == "failed" and "h2 does not match" in result.detail


def test_a_memory_proof_signed_by_another_key_fails(world):
    other = Ed25519PrivateKey.generate().public_key()
    result = sources.read_memory(world["memory"], frozenset({S1}), public=other)
    assert result.integrity == "failed" and "bad signature" in result.detail


def test_an_edited_ledger_record_fails(world):
    records = world["compliance"] / "records" / "app.jsonl"
    text = records.read_text()
    assert '"tool":"Bash"' in text
    records.write_text(text.replace('"tool":"Bash"', '"tool":"Read"', 1))
    assert show(world) == EXIT_FAILED
    result = sources.read_compliance(world["compliance"], frozenset({S1}))
    assert result.integrity == "failed" and "hash_mismatch" in result.detail


def test_an_unpinned_ledger_anchor_is_only_chained(world):
    result = sources.read_compliance(world["compliance"], frozenset({S1}))
    assert result.integrity == "chained" and {e.integrity for e in result.events} == {"chained"}


def test_a_wrong_ledger_anchor_fails(world):
    wrong = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    result = sources.read_compliance(world["compliance"], frozenset({S1}), anchor=wrong)
    assert result.integrity == "failed" and "anchor_mismatch" in result.detail


# ── degrade: whatever is installed is enough ─────────────────────────────────


def test_only_a_transcript(world, capsys):
    rc = main(["show", S1, "--transcript", str(world["transcript"])])
    assert rc == EXIT_OK
    report = capsys.readouterr().out
    assert "| compliance | absent | - | 0 / 0 | `not given` |" in report
    assert "| claude-code | ok | unverified | 7 / 8 |" in report


def test_missing_and_broken_trails_do_not_hide_the_others(world, tmp_path, capsys):
    """An absent trail is fine; a trail that was given but cannot be read cannot be verified: exit 1."""
    (tmp_path / "junk.db").write_bytes(b"this is not a database at all, not even close" * 20)
    rc = main(["show", S1, "--transcript", str(world["transcript"]), "--governance", str(tmp_path / "junk.db"),
               "--broker", str(tmp_path / "nope.jsonl")])
    assert rc == EXIT_FAILED
    captured = capsys.readouterr()
    report = captured.out
    assert "| governance | error | - | 0 / 0 | `cannot read:" in report
    assert "| authz-broker | error | - | 0 / 0 | `not found, though it was given on the command line` |" in report
    assert "could not read, so could not verify:" in captured.err
    assert "governance (" in captured.err and "authz-broker (" in captured.err
    assert "| claude-code | ok | unverified | 7 / 8 |" in report


def test_discover_reads_the_default_places(world, tmp_path, monkeypatch, capsys):
    claude = tmp_path / "claude-home"
    (claude / "projects" / "-work-app").mkdir(parents=True)
    _transcript(claude / "projects" / "-work-app" / f"{S1}.jsonl")
    (claude / "plugins" / "data" / "governance-bulletproof").mkdir(parents=True)
    os.replace(world["governance"], claude / "plugins" / "data" / "governance-bulletproof" / "audit.db")
    (claude / "validation-gate").mkdir()
    os.replace(world["validation_gate"], claude / "validation-gate" / "completion")
    for var in ("GOVERNANCE_AUDIT_DB", "GOVERNANCE_DATA_DIR", "VALIDATION_GATE_VERDICT_DIR",
                "VALIDATION_GATE_STATE_DIR", "PROOF_DB_PATH", "PROOF_STATE_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude))
    assert main(["show", S1, "--discover"]) == EXIT_OK
    report = capsys.readouterr().out
    assert "| governance | ok | unverified | 2 / 3 |" in report
    assert "| validation-gate | ok | unverified | 1 / 2 |" in report
    assert "| claude-code | ok | unverified | 7 / 8 |" in report


def test_reading_never_writes_to_a_trail(world):
    paths = [world["governance"], world["memory"], world["transcript"], world["broker"]]
    before = {p: p.read_bytes() for p in paths}
    listing = sorted(os.listdir(world["tmp"]))
    assert show(world) == EXIT_OK
    assert {p: p.read_bytes() for p in paths} == before
    assert sorted(os.listdir(world["tmp"])) == listing  # no -journal, -wal or -shm left behind


def test_no_match_and_bad_ids(world, capsys):
    assert main(["show", "no-such-build", "--transcript", str(world["transcript"])]) == EXIT_EMPTY
    assert main(["show", "bad id; rm -rf /", "--transcript", str(world["transcript"])]) == EXIT_USAGE
    assert main(["show", S1, "--broker", str(world["broker"]), "--broker-key", "did:key:zNotAKey"]) == EXIT_USAGE


# ── redaction ────────────────────────────────────────────────────────────────


def test_redact_keeps_hashes_not_text(world, capsys):
    rc, lines = export(world, "--redact")
    assert rc == EXIT_OK
    text = "\n".join(json.dumps(x) for x in lines) + capsys.readouterr().out
    for secret in ("signup form", "pytest -q", "rm -rf build", "no writes to .env", "tests were not run",
                   "everything passes", "repo:example/app", "within grant", "outside grant"):
        assert secret not in text
    prompt = next(x for x in lines if x.get("kind") == "prompt")
    assert prompt["summary"].startswith("sha256:") and len(prompt["attrs"]["sha256"]) == 64
    assert lines[0]["redacted"] is True


# ── the export ───────────────────────────────────────────────────────────────


def _key_files(tmp: Path) -> tuple[Path, str]:
    key = Ed25519PrivateKey.generate()
    pem = tmp / "signer.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    pem.chmod(0o600)
    return pem, b64url(key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def test_export_verifies(world):
    rc, _ = export(world)
    assert rc == EXIT_OK
    report = verify_export(world["out"] / "audit.jsonl")
    assert report.ok and report.count == 20 and report.signed is None


def test_signed_export_verifies_with_the_key_and_not_with_another(world, tmp_path, capsys):
    pem, pub = _key_files(tmp_path)
    rc, lines = export(world, "--sign-key", str(pem))
    assert rc == EXIT_OK and lines[-1]["checkpoint"].startswith(f"bp-audit/{BUILD}\n20\n")
    path = world["out"] / "audit.jsonl"
    assert main(["verify", str(path), f"--key={pub}"]) == EXIT_OK
    assert "VERIFIED: 20 entries; signed checkpoint verified" in capsys.readouterr().out
    (tmp_path / "other").mkdir()
    _, other = _key_files(tmp_path / "other")
    assert main(["verify", str(path), f"--key={other}"]) == EXIT_FAILED
    assert main(["verify", str(path)]) == EXIT_OK
    out = capsys.readouterr().out  # without the key nothing is authenticated, so it never says VERIFIED
    assert "CONSISTENT (unsigned or no key): 20 entries; signature not checked" in out and "VERIFIED" not in out


@pytest.mark.parametrize("attack", ["edit", "delete", "swap", "truncate", "append"])
def test_any_change_to_an_export_is_caught(world, attack):
    export(world)
    path = world["out"] / "audit.jsonl"
    lines = path.read_bytes().split(b"\n")[:-1]
    if attack == "edit":
        edited = lines[5].replace(b'"integrity":"unverified"', b'"integrity":"verified"')
        assert edited != lines[5]
        lines[5] = edited
    elif attack == "delete":
        del lines[10]
    elif attack == "swap":
        lines[3], lines[4] = lines[4], lines[3]
    elif attack == "truncate":
        lines = lines[:-2]
    else:
        lines.insert(-1, lines[-2])
    path.write_bytes(b"\n".join(lines) + b"\n")
    assert not verify_export(path).ok


def test_a_resealed_edit_still_breaks_the_chain(world):
    """Recomputing an edited line's own hash is not enough: the next line names the old one."""
    from bpc.audit.timeline import line_hash
    from bpc.core.canonical import canonical_bytes

    export(world)
    path = world["out"] / "audit.jsonl"
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    lines[5]["summary"] = "nothing happened here"
    lines[5]["hash"] = line_hash({k: v for k, v in lines[5].items() if k != "hash"})
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    report = verify_export(path)
    assert any("line 7: prev_hash" in e for e in report.errors)


def test_markdown_cells_cannot_break_the_table():
    ev = Event(ts="2026-12-11T00:00:00.000000Z", source="claude-code", source_seq=1, kind="prompt",
               summary="a | b <script>x</script>\nnext", ref="r", integrity="unverified")
    from bpc.audit.timeline import markdown
    text = markdown(Timeline(ids=["x"], sources=[], events=[ev]))
    row = text.splitlines()[-1]
    assert "| `a \\| b <script>x</script> next` |" in row  # inert inside a code span


def test_links_and_images_in_text_do_not_render():
    from bpc.audit.timeline import markdown
    ev = Event(ts="2026-12-11T00:00:00.000000Z", source="claude-code", source_seq=1, kind="prompt",
               summary="![x](https://example.invalid/b.png) [ok](https://example.invalid) `code`", ref="r",
               integrity="unverified")
    row = markdown(Timeline(ids=["x"], sources=[], events=[ev])).splitlines()[-1]
    assert "| `![x](https://example.invalid/b.png) [ok](https://example.invalid) 'code'` |" in row


def test_keys_in_every_format(world, tmp_path):
    raw = public_key(world["broker_key"])
    assert public_key(world["memory_key"])
    pem = tmp_path / "pub.pem"
    pem.write_bytes(raw.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert public_key(str(pem)).public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == \
        raw.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with pytest.raises(AuditError):
        public_key("not a key")


def test_event_router_rows_as_json_lines(world, tmp_path):
    rows = json.loads(world["event_router"].read_text())["events"]
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    result = sources.read_event_router(path, frozenset({S1}))
    assert result.status == "ok" and [e.summary for e in result.events] == ["Bash dispatch"]


def test_the_person_declining_a_tool_is_a_refusal(tmp_path):
    entry = {"type": "user", "uuid": "u1", "sessionId": S1, "timestamp": "2026-12-11T06:34:00.000Z",
             "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_09", "is_error": True,
                         "content": "The user doesn't want to proceed with this tool use. The tool use was rejected."}]}}
    path = tmp_path / "t.jsonl"
    path.write_text(json.dumps(entry) + "\n")
    [event] = sources.read_transcript(path, frozenset({S1})).events
    assert (event.kind, event.tool_use_id, event.attrs) == ("refusal", "toolu_09", {"by": "person"})


def test_ledger_records_without_client_time_are_flagged(tmp_path):
    from bpc.client.hooks import record_for
    from bpc.core.bundle import export_bundle
    from bpc.core.ledger import Ledger
    from bpc.core.signing import generate_signer

    signer = generate_signer()
    lg = Ledger(tmp_path / "l.sqlite", tmp_path / "blobs", signer=signer, origin="bpc.test/acme")
    body = record_for("session-start", {"session_id": S1, "cwd": str(tmp_path)})
    lg.append("app", type=body["type"], actor_kind="agent", assurance="declared",
              idempotency_key=body["idempotency_key"], attrs=body["attrs"])
    bundle = export_bundle(lg, tmp_path / "bundle")
    result = sources.read_compliance(bundle, frozenset({S1}), anchor=signer.public_key)
    assert result.integrity == "verified" and len(result.events) == 1
    assert any("no client_ts" in w for w in result.warnings)


# ── hardening found in review ────────────────────────────────────────────────


def test_a_stripped_signature_is_refused_when_a_key_is_given(world, tmp_path):
    """Drop entries, re-seal every line and null the checkpoint: --key must not pass it."""
    from bpc.audit.timeline import line_hash
    from bpc.core.canonical import canonical_bytes
    from bpc.core.merkle import leaf_hash, root_hash

    pem, pub = _key_files(tmp_path)
    _, lines = export(world, "--sign-key", str(pem))
    kept = [lines[0]] + [x for x in lines[1:-1] if x["kind"] != "refusal"]
    out, prev = [], None
    for i, x in enumerate(kept):
        x = {k: v for k, v in x.items() if k not in ("hash", "prev_hash")}
        if i:
            x["n"], x["prev_hash"] = i, prev
        x["hash"] = line_hash(x)
        out.append(x)
        prev = x["hash"]
    root = root_hash([leaf_hash(bytes.fromhex(x["hash"])) for x in out[1:]]).hex()
    trailer = {"_type": "trailer", "count": len(out) - 1, "head": prev, "merkle_root": root, "checkpoint": None,
               "prev_hash": prev}
    trailer["hash"] = line_hash(trailer)
    forged = tmp_path / "forged.jsonl"
    forged.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in [*out, trailer]))
    assert verify_export(forged).ok  # unsigned and self-consistent...
    report = verify_export(forged, base64_key(pub))
    assert not report.ok and "no signed checkpoint" in report.errors[0]  # ...but not with the key


def base64_key(text: str) -> bytes:
    from bpc.audit.keys import raw_public_key
    return raw_public_key(text)


@pytest.mark.parametrize("header", [
    {"_type": "header", "format": "bp-audit.v1", "ids": ["x"]},
    {"_type": "header", "format": "bp-audit.v1", "ids": {"0": "x"}, "hash": "00"},
])
def test_hostile_exports_do_not_crash_verify(tmp_path, header):
    from bpc.core.canonical import canonical_bytes
    path = tmp_path / "x.jsonl"
    trailer = {"_type": "trailer", "count": 0, "head": "00", "merkle_root": "", "checkpoint": "x\n\n— a b\n",
               "prev_hash": "00", "hash": "00"}
    path.write_bytes(canonical_bytes(header) + b"\n" + canonical_bytes(trailer) + b"\n")
    report = verify_export(path, b"\x01" * 32)
    assert not report.ok


@pytest.mark.parametrize("value", [[], {"a": 1}, 7])
def test_non_string_ids_never_crash_a_reader(tmp_path, value):
    entry = {"type": "user", "uuid": "u1", "sessionId": value, "timestamp": "2026-12-11T06:34:00.000Z",
             "message": {"role": "user", "content": "hi"}}
    path = tmp_path / "t.jsonl"
    path.write_text(json.dumps(entry) + "\n")
    assert sources.read_transcript(path, frozenset({S1})).events == []


def test_a_broker_list_build_id_cannot_turn_a_failure_into_an_error(world, tmp_path):
    lines = world["broker"].read_text().splitlines()
    rec = json.loads(lines[3])
    rec["decision"], rec["context"]["build_id"] = "allow", []
    lines[3] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    tampered = tmp_path / "broker.jsonl"
    tampered.write_text("\n".join(lines) + "\n")
    world["broker"] = tampered
    assert show(world) == EXIT_FAILED


def test_cut_from_the_end_is_caught_with_the_head(world, tmp_path):
    lines = world["broker"].read_text().splitlines()
    key = public_key(world["broker_key"])
    full = sources.read_broker(world["broker"], frozenset({BUILD}), public=key)
    assert any("cannot be detected without the ledger head" in w for w in full.warnings)
    import hashlib
    head = "sha256:" + hashlib.sha256(lines[-1].encode()).hexdigest()
    assert sources.read_broker(world["broker"], frozenset({BUILD}), public=key, head=head).integrity == "verified"
    cut = tmp_path / "cut.jsonl"
    cut.write_text("\n".join(lines[:-1]) + "\n")
    result = sources.read_broker(cut, frozenset({BUILD}), public=key, head=head)
    assert result.integrity == "failed" and "cut from the end" in result.detail


def test_memory_cut_from_the_end_is_caught_with_the_head(world):
    con = sqlite3.connect(world["memory"])
    newest = con.execute("SELECT h2 FROM guardrail_proofs ORDER BY rowid DESC LIMIT 1").fetchone()[0]
    con.execute("DROP TRIGGER IF EXISTS none")
    con.execute("DELETE FROM guardrail_proofs WHERE h2 = ?", (newest,))
    con.commit()
    con.close()
    key = public_key(world["memory_key"])
    result = sources.read_memory(world["memory"], frozenset({S1}), public=key, head=newest)
    assert result.integrity == "failed" and "cut from the end" in result.detail


def test_an_edited_memory_request_fails_even_with_its_chain_intact(world):
    """h1 binds the request: editing it (to rename the tool or move the proof to another
    session) leaves h2 and the signature intact but breaks h1."""
    con = sqlite3.connect(world["memory"])
    con.execute("UPDATE guardrail_proofs SET operation_request = replace(operation_request, 'memory_forget', "
                "'memory_recall') WHERE policy_decision = 'DENY'")
    assert con.total_changes == 1
    con.commit()
    con.close()
    result = sources.read_memory(world["memory"], frozenset({S1}), public=public_key(world["memory_key"]))
    assert result.integrity == "failed" and "does not hash to its h1" in result.detail
    assert {e.integrity for e in result.events} == {"failed"}
    assert show(world) == EXIT_FAILED


def _two_project_bundle(tmp_path):
    from bpc.client.hooks import record_for
    from bpc.core.bundle import export_bundle
    from bpc.core.ledger import Ledger
    from bpc.core.signing import generate_signer

    signer = generate_signer()
    lg = Ledger(tmp_path / "l.sqlite", tmp_path / "blobs", signer=signer, origin="bpc.test/acme")
    for project, tool in (("app", "Bash"), ("infra", "Write")):
        body = record_for("post-tool-use", {"cwd": str(tmp_path), "session_id": S1, "tool_name": tool,
                                            "tool_use_id": f"toolu_{project}", "tool_input": {"command": "x"}})
        lg.append(project, type=body["type"], actor_kind="agent", assurance="declared",
                  idempotency_key=body["idempotency_key"], attrs=body["attrs"], client_ts=T_CLIENT)
    lg.checkpoint()
    try:
        return export_bundle(lg, tmp_path / "bundle"), signer.public_key
    finally:
        lg.close()


T_CLIENT = "2026-12-11T06:34:01.000000Z"


def test_a_project_dropped_from_a_bundle_fails(tmp_path):
    from bpc.core.canonical import canonical_bytes
    bundle, anchor = _two_project_bundle(tmp_path)
    full = sources.read_compliance(bundle, frozenset({S1}), anchor=anchor)
    assert full.integrity == "verified" and len(full.events) == 2
    meta = json.loads((bundle / "bundle.json").read_text())
    meta["projects"] = ["app"]
    (bundle / "bundle.json").write_bytes(canonical_bytes(meta) + b"\n")
    (bundle / "records" / "infra.jsonl").unlink()
    dropped = sources.read_compliance(bundle, frozenset({S1}), anchor=anchor)
    assert dropped.integrity == "failed" and "partial_bundle" in dropped.detail
    assert main(["show", S1, "--compliance", str(bundle), f"--compliance-anchor={b64url(anchor)}"]) == EXIT_FAILED
    scoped = sources.read_compliance(bundle, frozenset({S1}), anchor=anchor, allow_partial=True)
    assert scoped.integrity == "verified" and any("partial_bundle" in w for w in scoped.warnings)


def test_a_discovered_trail_that_is_gone_is_absent_but_a_named_one_is_an_error(world, tmp_path, capsys):
    gone = tmp_path / "gone.db"
    assert main(["show", S1, "--transcript", str(world["transcript"]), "--memory", str(gone)]) == EXIT_FAILED
    assert "| memory | error |" in capsys.readouterr().out
    assert main(["show", S1, "--transcript", str(world["transcript"])]) == EXIT_OK


def test_a_signed_export_of_a_failed_trail_does_not_verify(world, tmp_path, capsys):
    """The export is genuine, but it records that a trail failed: verify must say so, as show did."""
    lines = world["broker"].read_text().splitlines()
    lines[3] = lines[3].replace('"decision":"deny"', '"decision":"allow"')
    tampered = tmp_path / "broker.jsonl"
    tampered.write_text("\n".join(lines) + "\n")
    world["broker"] = tampered
    pem, pub = _key_files(tmp_path)
    rc, _ = export(world, "--sign-key", str(pem))
    assert rc == EXIT_FAILED
    capsys.readouterr()
    assert main(["verify", str(world["out"] / "audit.jsonl"), f"--key={pub}"]) == EXIT_FAILED
    out = capsys.readouterr().out
    assert "the export records trail 'authz-broker' as FAILED verification" in out and "labelled failed" in out


def test_trail_text_cannot_drive_the_terminal(tmp_path, capsys):
    entry = {"type": "user", "uuid": "u1", "sessionId": S1, "timestamp": "2026-12-11T06:34:00.000Z",
             "message": {"role": "user", "content": "hello \x1b[2K\x1b[1A\x1b]0;title\x07 \u202eevil\x9b"}}
    path = tmp_path / "t.jsonl"
    path.write_text(json.dumps(entry) + "\n")
    assert main(["show", S1, "--transcript", str(path)]) == EXIT_OK
    out = capsys.readouterr().out
    assert "hello" in out
    assert not any(c in out for c in ("\x1b", "\x07", "\x9b", "\u202e"))


def test_a_lone_surrogate_in_a_trail_never_crashes_the_run(tmp_path, capsys):
    """A row key that is a lone surrogate cannot be canonical JSON: the row fails its hash,
    and the run still ends with a report and exit 1, never a traceback."""
    raw = ('{"v":1,"chain":"x","seq":1,"ts":"2026-12-11T06:34:00.000000Z","build_id":"%s","session_id":"%s",'
           '"tool_use_id":null,"type":"t","attrs":{"\\ud800":1},"prev_hash":"%s","hash":"%s"}'
           % (BUILD, S1, "0" * 64, "1" * 64))
    path = tmp_path / "chain.jsonl"
    path.write_text(raw + "\n")
    assert main(["show", S1, "--chain", str(path), "--json"]) == EXIT_FAILED
    err = capsys.readouterr().err
    assert "verification FAILED for: x" in err and "cannot build" not in err


def test_a_key_file_that_is_not_text_is_a_usage_error(world, tmp_path, capsys):
    export(world)
    key = tmp_path / "binkey"
    key.write_bytes(b"\xff\xfe\x00garbage")
    assert main(["verify", str(world["out"] / "audit.jsonl"), "--key", str(key)]) == EXIT_USAGE
    assert "cannot read the key file" in capsys.readouterr().err
    assert main(["show", S1, "--broker", str(world["broker"]), "--broker-key", str(key)]) == EXIT_USAGE


def test_lines_that_are_not_json_are_counted_not_hidden(world, tmp_path):
    kernel = tmp_path / "kernel.jsonl"
    kernel.write_text(world["kernel"].read_text() + '{"truncated": \n')
    result = sources.read_kernel(kernel, frozenset({BUILD, S1}))
    assert "1 line(s) are not JSON objects and were skipped" in result.warnings
    transcript = tmp_path / "t.jsonl"
    transcript.write_text(world["transcript"].read_text() + "not json\n")
    result = sources.read_transcript(transcript, frozenset({S1}))
    assert "1 line(s) are not JSON objects and were skipped" in result.warnings


def test_verify_output_cannot_drive_the_terminal(world, capsys):
    """Export values quoted in verify's messages are made inert too."""
    from bpc.audit.timeline import line_hash
    from bpc.core.canonical import canonical_bytes
    export(world)
    path = world["out"] / "audit.jsonl"
    lines = [json.loads(x) for x in path.read_text().splitlines()]
    trailer = {k: v for k, v in lines[-1].items() if k != "hash"}
    trailer["count"] = "\x1b]0;title\x07\x1b[2J\u202e"
    trailer["hash"] = line_hash(trailer)
    lines[-1] = trailer
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    capsys.readouterr()
    assert main(["verify", str(path)]) == EXIT_FAILED
    out = capsys.readouterr().out
    assert "trailer count" in out and not any(c in out for c in ("\x1b", "\x07", "\u202e"))


def test_json_output_carries_no_control_characters(world, tmp_path, capsys):
    kernel = tmp_path / "kernel.jsonl"
    rows = [json.loads(x) for x in world["kernel"].read_text().splitlines()]
    rows[0]["severity"] = "\u009b2J\u202e"
    kernel.write_text("".join(json.dumps(r) + "\n" for r in rows))
    world["kernel"] = kernel
    capsys.readouterr()
    show(world, "--json")
    out = capsys.readouterr().out
    assert "\u009b" not in out and "\u202e" not in out and "\\u009b" not in out.lower()


def test_an_encrypted_signing_key_is_a_usage_error(world, tmp_path, capsys):
    key = Ed25519PrivateKey.generate()
    pem = tmp_path / "enc.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.BestAvailableEncryption(b"pw")))
    pem.chmod(0o600)
    assert main(["show", S1, "--transcript", str(world["transcript"]), "--sign-key", str(pem)]) == EXIT_USAGE
    assert "cannot load the signing key" in capsys.readouterr().err


@pytest.mark.parametrize("raw", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_an_out_of_range_time_is_no_time(raw):
    assert normalize_ts(raw) is None


def test_an_older_bundle_is_caught_with_the_witness(tmp_path, capsys):
    """A bundle exported before later records (a history cut short) verifies on its own;
    the witness checkpoint of the newer global log catches it."""
    from bpc.client.hooks import record_for
    from bpc.core.bundle import export_bundle
    from bpc.core.ledger import Ledger
    from bpc.core.signing import generate_signer

    signer = generate_signer()
    lg = Ledger(tmp_path / "l.sqlite", tmp_path / "blobs", signer=signer, origin="bpc.test/acme")
    try:
        for n in range(2):
            body = record_for("post-tool-use", {"cwd": str(tmp_path), "session_id": S1, "tool_name": "Bash",
                                                "tool_use_id": f"toolu_{n}", "tool_input": {"command": "x"}})
            lg.append("app", type=body["type"], actor_kind="agent", assurance="declared",
                      idempotency_key=body["idempotency_key"], attrs=body["attrs"], client_ts=T_CLIENT)
            cps = lg.checkpoint()
            if n == 0:
                old = export_bundle(lg, tmp_path / "old")
        witness = next(c.note for c in cps if c.kind == "global")
    finally:
        lg.close()
    (tmp_path / "witness.txt").write_text(witness)
    anchor = f"--compliance-anchor={b64url(signer.public_key)}"
    assert main(["show", S1, "--compliance", str(old), anchor]) == EXIT_OK
    assert "no_witness" in capsys.readouterr().out
    assert main(["show", S1, "--compliance", str(old), anchor,
                 "--compliance-witness", str(tmp_path / "witness.txt")]) == EXIT_FAILED
    assert "rollback" in capsys.readouterr().out


def test_refs_in_json_output_are_inert(tmp_path, capsys):
    entry = {"type": "user", "uuid": "ok\u009b2J\u202eevil\u007f", "sessionId": S1,
             "timestamp": "2026-12-11T06:34:00.000Z", "message": {"role": "user", "content": "hi"}}
    path = tmp_path / "t.jsonl"
    path.write_text(json.dumps(entry) + "\n")
    assert main(["show", S1, "--transcript", str(path), "--json"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "evil" in out and not any(c in out for c in ("\u009b", "\u202e", "\u007f"))


def test_an_output_that_is_a_trail_is_refused(world, capsys):
    before = world["transcript"].read_bytes()
    rc = main(["show", S1, "--transcript", str(world["transcript"]), "--jsonl", str(world["transcript"])])
    assert rc == EXIT_USAGE and world["transcript"].read_bytes() == before
    assert "write the export elsewhere" in capsys.readouterr().err


def test_a_field_boundary_moved_inside_a_memory_proof_fails(world):
    """h1 = sha256(policy_version ":" request): moving the ":" keeps every hash and signature,
    and makes the request unparseable, which would hide the proof. It fails instead."""
    con = sqlite3.connect(world["memory"])
    rid, pv, req = con.execute("SELECT rowid, policy_version, operation_request FROM guardrail_proofs "
                               "WHERE policy_decision = 'DENY'").fetchone()
    cut = req.index(":")
    con.execute("UPDATE guardrail_proofs SET policy_version = ?, operation_request = ? WHERE rowid = ?",
                (pv + ":" + req[:cut], req[cut + 1:], rid))
    con.commit()
    newest = con.execute("SELECT h2 FROM guardrail_proofs ORDER BY rowid DESC LIMIT 1").fetchone()[0]
    con.close()
    result = sources.read_memory(world["memory"], frozenset({S1}), public=public_key(world["memory_key"]),
                                 head=newest)
    assert result.integrity == "failed" and "not a JSON object" in result.detail


@pytest.mark.parametrize("field, value, why", [
    ("policy_decision", "DENY:2026", "is not one the engine writes"),
    ("timestamp", "34:00.000Z", "timestamp is not a time"),
])
def test_memory_fields_must_be_what_the_engine_writes(field, value, why):
    row = {"operation_request": '{"tool_name":"memory_recall"}', "policy_decision": "ALLOW",
           "timestamp": "2026-12-11T06:34:00.000Z", field: value}
    assert why in sources._memory_fields(row)
    assert sources._memory_fields({**row, field: {"policy_decision": "WARN",
                                                  "timestamp": "2026-12-11T06:34:00Z"}[field]}) is None


def test_a_huge_governance_row_id_does_not_sink_the_run(world, capsys):
    con = sqlite3.connect(world["governance"])
    con.execute("UPDATE audit_events SET id = ? WHERE id = (SELECT MAX(id) FROM audit_events)", (2**62,))
    con.commit()
    con.close()
    assert show(world, "--json") == EXIT_OK


def test_an_output_inside_a_trail_directory_is_refused(world, capsys):
    gate = world["validation_gate"]
    before = sorted(os.listdir(gate))
    rc = main(["show", S1, "--validation-gate", str(gate), "--markdown", str(gate / "z.json")])
    assert rc == EXIT_USAGE and sorted(os.listdir(gate)) == before


def test_a_public_key_this_build_cannot_load_is_a_usage_error(world, tmp_path, monkeypatch, capsys):
    """cryptography raises UnsupportedAlgorithm (not ValueError) for some curves."""
    from cryptography.exceptions import UnsupportedAlgorithm

    from bpc.audit import keys

    def unsupported(data):
        raise UnsupportedAlgorithm("Curve 1.3.132.0.6 is not supported")

    monkeypatch.setattr(keys.serialization, "load_pem_public_key", unsupported)
    key = tmp_path / "pub.txt"
    key.write_text("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")
    with pytest.raises(AuditError):
        keys.raw_public_key(str(key))
    export(world)
    capsys.readouterr()
    assert main(["verify", str(world["out"] / "audit.jsonl"), "--key", str(key)]) == EXIT_USAGE
    assert "not a usable PEM public key" in capsys.readouterr().err


def test_an_output_that_is_a_trail_under_another_name_is_refused(world, tmp_path, capsys):
    """Compared by file identity: a hard link (or another case on a case-insensitive disk) is the trail."""
    link = tmp_path / "alias.jsonl"
    os.link(world["kernel"], link)
    before = world["kernel"].read_bytes()
    rc = main(["show", S1, "--kernel", str(world["kernel"]), "--markdown", str(link)])
    assert rc == EXIT_USAGE and world["kernel"].read_bytes() == before


def test_a_symlink_loop_is_an_error_not_a_traceback(world, tmp_path, capsys):
    (tmp_path / "loop1").symlink_to(tmp_path / "loop2")
    (tmp_path / "loop2").symlink_to(tmp_path / "loop1")
    rc = main(["show", S1, "--transcript", str(world["transcript"]), "--kernel", str(tmp_path / "loop1"),
               "--jsonl", str(world["out"] / "out.jsonl")])
    assert rc == EXIT_FAILED
    assert "| conductor-kernel | error |" in capsys.readouterr().out


def test_a_lone_surrogate_id_never_crashes_the_report(tmp_path, capsys):
    raw = ('{"type":"assistant","uuid":"a1","sessionId":"%s","timestamp":"2026-12-11T06:34:00.000Z",'
           '"message":{"role":"assistant","content":[{"type":"tool_use","id":"\\ud800x","name":"Bash",'
           '"input":{"command":"ls"}}]}}' % S1)
    path = tmp_path / "t.jsonl"
    path.write_text(raw + "\n")
    (tmp_path / "r").mkdir()
    assert main(["show", S1, "--transcript", str(path), "--markdown", str(tmp_path / "r" / "r.md")]) == EXIT_OK
    assert "Bash" in capsys.readouterr().out


def test_an_output_on_a_trail_databases_side_file_is_refused(world, tmp_path):
    side = Path(str(world["governance"]) + "-wal")
    rc = main(["show", S1, "--governance", str(world["governance"]), "--jsonl", str(side)])
    assert rc == EXIT_USAGE and not side.exists()


@pytest.mark.parametrize("how", ["case", "hardlink", "symlink"])
def test_a_trail_databases_wal_cannot_be_overwritten_under_another_name(world, tmp_path, how):
    wal = Path(str(world["governance"]) + "-wal")
    wal.write_bytes(b"wal")
    if how == "case":
        out = wal.with_name(wal.name.upper())
    else:
        out = tmp_path / "alias.jsonl"
        os.link(wal, out) if how == "hardlink" else out.symlink_to(wal)
    rc = main(["show", S1, "--governance", str(world["governance"]), "--jsonl", str(out)])
    assert rc == EXIT_USAGE and wal.read_bytes() == b"wal"


@pytest.mark.parametrize("how", ["dangling-symlink", "symlink-to-verdict", "hardlink-to-verdict",
                                 "symlinked-directory", "dangling-journal"])
def test_no_link_lets_an_output_land_in_a_trail(world, tmp_path, how):
    gate, gov = world["validation_gate"], world["governance"]
    verdict = sorted(gate.iterdir())[0]
    before = {p.name: p.read_bytes() for p in gate.iterdir()}
    out = tmp_path / "o" / "report.md"
    out.parent.mkdir()
    if how == "dangling-symlink":
        out.symlink_to(gate / "injected.json")
    elif how == "symlink-to-verdict":
        out.symlink_to(verdict)
    elif how == "hardlink-to-verdict":
        os.link(verdict, out)
    elif how == "symlinked-directory":
        out = tmp_path / "gate-link" / "z.json"
        out.parent.symlink_to(gate)
    else:
        out.symlink_to(Path(str(gov) + "-journal"))
    rc = main(["show", S1, "--validation-gate", str(gate), "--governance", str(gov), "--markdown", str(out)])
    assert rc == EXIT_USAGE
    assert {p.name: p.read_bytes() for p in gate.iterdir()} == before
    assert not Path(str(gov) + "-journal").exists()


@pytest.mark.parametrize("name", ["audit.db-wal", "AUDIT.DB-WAL", "café.db-journal", "anything.md"])
def test_nothing_is_written_beside_a_trail_named_through_a_link(world, tmp_path, name):
    """The trail is named through a symlink in another directory; the side files live next to the
    real database. No name in that real directory is accepted, whatever its case or Unicode form."""
    linkdir = tmp_path / "a"
    linkdir.mkdir()
    (linkdir / "link.db").symlink_to(world["governance"])
    out = world["governance"].parent / name
    rc = main(["show", S1, "--governance", str(linkdir / "link.db"), "--jsonl", str(out)])
    assert rc == EXIT_USAGE and not out.exists()


@pytest.mark.parametrize("option, value, source", [
    ("--memory-head", "a" * 64, "memory"),
    ("--broker-head", "sha256:" + "a" * 64, "authz-broker"),
])
def test_a_head_for_a_trail_that_was_not_read_fails(world, tmp_path, option, value, source, capsys):
    """A deleted trail is not merely absent when the operator asked for its end to be checked."""
    rc = main(["show", S1, "--transcript", str(world["transcript"]), option, value])
    assert rc == EXIT_FAILED
    assert f"| {source} | error |" in capsys.readouterr().out


def test_an_empty_key_is_a_usage_error(world):
    export(world)
    assert main(["verify", str(world["out"] / "audit.jsonl"), "--key", ""]) == EXIT_USAGE


def test_a_path_that_is_not_utf8_is_reported_not_a_traceback(tmp_path, capsys):
    missing = os.fsdecode(bytes(tmp_path) + b"/\xff.jsonl")
    assert main(["verify", missing]) == EXIT_FAILED
    assert "\ufffd" in capsys.readouterr().out


def test_discover_without_a_home_directory_is_a_usage_error(monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "~nosuchuser-bp-audit/x")
    assert main(["show", S1, "--discover"]) == EXIT_USAGE


def test_a_field_added_to_the_trailer_fails_even_with_a_valid_signature(world, tmp_path, capsys):
    """The checkpoint does not cover the trailer, so a re-sealed trailer with extra claims must fail."""
    from bpc.audit.timeline import line_hash
    from bpc.core.canonical import canonical_bytes

    pem, pub = _key_files(tmp_path)
    _, lines = export(world, "--sign-key", str(pem))
    lines[-1]["approved_by"] = "auditor"
    lines[-1]["hash"] = line_hash({k: v for k, v in lines[-1].items() if k != "hash"})
    path = world["out"] / "audit.jsonl"
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    assert main(["verify", str(path), f"--key={pub}"]) == EXIT_FAILED
    assert "fields the format does not define: approved_by" in capsys.readouterr().out


def test_invisible_characters_are_made_visible():
    from bpc.audit.model import inert

    assert inert("a\u200bb\u2060c\ufeffd") == "a\ufffdb\ufffdc\ufffdd"


def test_a_signature_line_added_to_the_checkpoint_fails(world, tmp_path, capsys):
    """A signed note skips signature lines it cannot check: an export's carries only its signer's."""
    from bpc.audit.timeline import line_hash
    from bpc.core.canonical import canonical_bytes

    pem, pub = _key_files(tmp_path)
    _, lines = export(world, "--sign-key", str(pem))
    lines[-1]["checkpoint"] += "— approved-by-auditor " + "A" * 92 + "\n"
    lines[-1]["hash"] = line_hash({k: v for k, v in lines[-1].items() if k != "hash"})
    path = world["out"] / "audit.jsonl"
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    assert main(["verify", str(path), f"--key={pub}"]) == EXIT_FAILED
    assert "signature lines besides the export signer's" in capsys.readouterr().out


def test_a_boolean_count_is_not_a_count(tmp_path):
    """In Python false == 0: an empty export whose trailer says false must not verify."""
    from bpc.audit.timeline import line_hash
    from bpc.core.canonical import canonical_bytes

    lines = [json.loads(x) for x in Timeline(ids=[BUILD], sources=[], events=[]).jsonl().splitlines()]
    path = tmp_path / "empty.jsonl"
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    assert verify_export(path).ok
    lines[-1]["count"] = False
    lines[-1]["hash"] = line_hash({k: v for k, v in lines[-1].items() if k != "hash"})
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    assert not verify_export(path).ok


def test_a_second_spelling_of_the_signature_fails(world, tmp_path, capsys):
    """Base64 ignores a final character's unused bits: only the signer's own spelling verifies."""
    import base64

    from bpc.audit.timeline import line_hash
    from bpc.core.canonical import canonical_bytes

    pem, pub = _key_files(tmp_path)
    _, lines = export(world, "--sign-key", str(pem))
    note = lines[-1]["checkpoint"]
    head, sig = note.rstrip("\n").rsplit(" ", 1)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    stem, last = sig.rstrip("="), sig.rstrip("=")[-1]
    padding = sig[len(stem):]
    twin = next(stem[:-1] + c + padding for c in alphabet
                if c != last and base64.b64decode(stem[:-1] + c + padding) == base64.b64decode(sig))
    lines[-1]["checkpoint"] = f"{head} {twin}\n"
    lines[-1]["hash"] = line_hash({k: v for k, v in lines[-1].items() if k != "hash"})
    path = world["out"] / "audit.jsonl"
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    assert main(["verify", str(path), f"--key={pub}"]) == EXIT_FAILED
    assert "not in canonical base64" in capsys.readouterr().out


@pytest.mark.parametrize("hidden", [
    "\u200b", "\u2060", "\ufeff", "\u00ad", "\u2061", "\u180e", "\ufff9", "\u034f", "\u3164",
    "\u2028", "\u2029", "\ue000", "\U000e0049\U000e0047\U000e004e",  # tag characters spelling "IGN"
])
def test_characters_that_show_nothing_are_made_visible(hidden):
    from bpc.audit.model import inert

    out = inert("a" + hidden + "b")
    assert out == "a" + "\ufffd" * len(hidden) + "b"


def test_text_and_emoji_joiners_are_kept():
    from bpc.audit.model import inert

    for text in ("café 日本", "\U0001f469\u200d\U0001f4bb", "tab\tand\nnewline"):
        assert inert(text) == text
