"""bp-chain v1 (design §2): the published test vectors, and the reader's verification."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from bpc.audit.chain import GENESIS, read_chain, row_hash
from bpc.audit.cli import EXIT_FAILED, EXIT_OK, main
from bpc.audit.keys import public_key
from bpc.core.canonical import canonical_bytes
from bpc.core.merkle import leaf_hash, root_hash
from bpc.core.note import Checkpoint, sign_checkpoint
from bpc.core.signing import b64url, generate_signer

from .conftest import BUILD, OTHER, S1

ORIGIN = "bp.test/acme"

# Design §2.4, exactly.
VECTOR_ROWS = [
    {"v": 1, "chain": "governance", "seq": 1, "ts": "2026-12-11T06:34:00.500000Z", "build_id": BUILD,
     "session_id": S1, "tool_use_id": None, "type": "policy_check", "outcome": "allow",
     "attrs": {"tool_name": "Bash"}},
    {"v": 1, "chain": "governance", "seq": 2, "ts": "2026-12-11T06:34:01.750000Z", "build_id": BUILD,
     "session_id": S1, "tool_use_id": "toolu_02", "type": "policy_deny", "outcome": "deny",
     "attrs": {"tool_name": "Write", "rule": "no writes to .env"}},
]
VECTOR_HASHES = ["84d7ed95a6e932eb945a489992a7ad9792c9f7af9774e5b8a79a70aa0ab1d4fd",
                 "462dc107a8d5435f8fb708177057ff59389e9dcf4598d04a36c4d62aa0ce9804"]
VECTOR_ROOT = "34cecccf43b3f3da7aec8657402808ed9c6eb32c4b407b6693c8b7b1dfbd6642"
VECTOR_ROW1 = ('{"attrs":{"tool_name":"Bash"},"build_id":"c0ffee00-0000-4000-8000-00000000b11d","chain":"governance",'
               '"outcome":"allow","prev_hash":"' + "0" * 64 + '","seq":1,"session_id":'
               '"4f1c2a9e-1111-4aaa-8bbb-000000000001","tool_use_id":null,"ts":"2026-12-11T06:34:00.500000Z",'
               '"type":"policy_check","v":1}')


def chained(rows: list[dict]) -> list[dict]:
    out, prev = [], GENESIS
    for row in rows:
        row = dict(row, prev_hash=prev)
        row["hash"] = row_hash(row)
        out.append(row)
        prev = row["hash"]
    return out


def checkpoint_line(rows: list[dict], signer, size: int | None = None, chain: str = "governance") -> dict:
    size = len(rows) if size is None else size
    root = root_hash([leaf_hash(bytes.fromhex(r["hash"])) for r in rows[:size]])
    cp = Checkpoint(origin=f"{ORIGIN}/chain/{chain}", size=size, root=root,
                    extensions=["time 2026-12-11T06:35:00.000000Z"])
    return {"kind": "chain", "chain": chain, "size": size, "note": sign_checkpoint(cp, signer, name=ORIGIN)}


def write(path: Path, lines: list[dict]) -> Path:
    path.write_bytes(b"".join(canonical_bytes(x) + b"\n" for x in lines))
    return path


def test_published_vectors():
    rows = chained(VECTOR_ROWS)
    assert canonical_bytes({k: v for k, v in rows[0].items() if k != "hash"}).decode() == VECTOR_ROW1
    assert [r["hash"] for r in rows] == VECTOR_HASHES
    assert root_hash([leaf_hash(bytes.fromhex(h)) for h in VECTOR_HASHES]).hex() == VECTOR_ROOT


@pytest.fixture
def export(tmp_path):
    signer = generate_signer()
    other = {"v": 1, "chain": "governance", "seq": 2, "ts": "2026-12-11T06:34:01.000000Z", "build_id": "another",
             "session_id": OTHER, "tool_use_id": None, "type": "tool_invoked"}
    rows = chained([VECTOR_ROWS[0], other, dict(VECTOR_ROWS[1], seq=3)])
    rows[1] = {"seq": 2, "prev_hash": rows[1]["prev_hash"], "hash": rows[1]["hash"], "elided": True}
    path = write(tmp_path / "governance-chain.jsonl", [*rows, checkpoint_line(rows, signer)])
    return path, rows, signer


def test_a_signed_scoped_export_verifies(export):
    path, rows, signer = export
    result = read_chain(path, frozenset({BUILD}), public=public_key(b64url(signer.public_key)),
                        heads={"governance": rows[-1]["hash"]})
    assert (result.name, result.status, result.integrity) == ("governance", "ok", "verified")
    assert [(e.kind, e.integrity, e.tool_use_id) for e in result.events] == [
        ("decision", "verified", None), ("refusal", "verified", "toolu_02")]
    assert len(result.warnings) == 1 and result.warnings[0].startswith("1 row(s) are elided:")


def test_without_the_key_it_is_only_chained(export):
    result = read_chain(export[0], frozenset({S1}))
    assert result.integrity == "chained" and len(result.events) == 2


def test_rows_after_the_checkpoint_are_chained_and_flagged(export, tmp_path):
    path, rows, signer = export
    more = chained([VECTOR_ROWS[0], {"v": 1}, dict(VECTOR_ROWS[1], seq=3), dict(VECTOR_ROWS[1], seq=4)])
    more[:3] = rows
    more[3] = dict(VECTOR_ROWS[1], seq=4, prev_hash=rows[2]["hash"])
    more[3]["hash"] = row_hash(more[3])
    write(path, [*more, checkpoint_line(rows, signer)])
    result = read_chain(path, frozenset({BUILD}), public=public_key(b64url(signer.public_key)))
    assert [e.integrity for e in result.events] == ["verified", "verified", "chained"]
    assert "1 row(s) after the last signed checkpoint are not anchored" in result.warnings


@pytest.mark.parametrize("attack, expect", [
    ("edit", "row 3: content does not match its hash"),
    ("delete", "row 2: seq 3"),
    ("swap", "row 1: seq 2"),
    ("float", "row 1: not canonical JSON"),
])
def test_tampered_rows_fail(export, attack, expect):
    path, rows, signer = export
    rows = [dict(r) for r in rows]
    if attack == "edit":
        rows[2]["outcome"] = "allow"
    elif attack == "delete":
        del rows[1]
    elif attack == "swap":
        rows[0], rows[1] = rows[1], rows[0]
    else:
        rows[0]["attrs"] = {"score": 0.5}
    path.write_text("".join(json.dumps(r) + "\n" for r in rows))
    result = read_chain(path, frozenset({BUILD}))
    assert result.integrity == "failed" and expect in result.detail


def test_a_rewritten_history_fails_the_old_checkpoint(export):
    """Resealing every hash after an edit is caught by the signed root."""
    path, rows, signer = export
    edited = chained([VECTOR_ROWS[0], {"v": 1, "chain": "governance", "seq": 2, "type": "x"},
                      dict(VECTOR_ROWS[1], seq=3, outcome="allow")])
    write(path, [*edited, checkpoint_line(rows, signer)])
    result = read_chain(path, frozenset({BUILD}), public=public_key(b64url(signer.public_key)))
    assert result.integrity == "failed" and "do not match its root" in result.detail


def test_a_checkpoint_by_another_key_fails(export):
    path, rows, _ = export
    write(path, [*rows, checkpoint_line(rows, generate_signer())])
    other = generate_signer()
    result = read_chain(path, frozenset({BUILD}), public=public_key(b64url(other.public_key)))
    assert result.integrity == "failed" and "checkpoint 1" in result.detail


def test_a_checkpoint_beyond_the_rows_fails(export):
    path, rows, signer = export
    cp = checkpoint_line(rows, signer)
    write(path, [*rows[:2], cp])
    result = read_chain(path, frozenset({BUILD}), public=public_key(b64url(signer.public_key)))
    assert result.integrity == "failed" and "only 2 exist" in result.detail


def test_two_chains_in_one_export_are_refused(export, tmp_path):
    rows = chained([VECTOR_ROWS[0], dict(VECTOR_ROWS[1], chain="validation-gate")])
    result = read_chain(write(tmp_path / "x.jsonl", rows), frozenset({BUILD}))
    assert result.status == "error"


def test_the_cli_merges_a_chain_into_the_timeline(export, capsys):
    path, _, signer = export
    key = base64.urlsafe_b64encode(signer.public_key).rstrip(b"=").decode()
    assert main(["show", BUILD, "--chain", str(path), f"--chain-key={key}"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "| governance | ok | verified | 2 / 3 |" in out and "| 2 | 2026-12-11T06:34:01.750000Z | governance | refusal" in out
    path.write_text(path.read_text().replace('"outcome":"deny"', '"outcome":"allow"'))
    assert main(["show", BUILD, "--chain", str(path)]) == EXIT_FAILED


def test_a_key_with_every_checkpoint_stripped_fails(export):
    path, rows, signer = export
    write(path, rows)
    key = public_key(b64url(signer.public_key))
    result = read_chain(path, frozenset({BUILD}), public=key)
    assert result.integrity == "failed" and "no checkpoint it signed covers any row" in result.detail
    assert read_chain(path, frozenset({BUILD})).integrity == "chained"  # without a key: honest, not failed


def test_rows_cut_from_the_end_with_their_checkpoint_are_caught_with_the_head(tmp_path):
    signer = generate_signer()
    rows = chained([VECTOR_ROWS[0], VECTOR_ROWS[1], dict(VECTOR_ROWS[1], seq=3), dict(VECTOR_ROWS[1], seq=4)])
    full = write(tmp_path / "full.jsonl", [*rows, checkpoint_line(rows[:2], signer), checkpoint_line(rows, signer)])
    cut = write(tmp_path / "cut.jsonl", [*rows[:2], checkpoint_line(rows[:2], signer)])
    key = public_key(b64url(signer.public_key))
    heads = {"governance": rows[-1]["hash"]}
    assert read_chain(full, frozenset({BUILD}), public=key, heads=heads).integrity == "verified"
    unknown = read_chain(cut, frozenset({BUILD}), public=key)
    assert unknown.integrity == "verified"  # nothing in the file shows the cut...
    assert any("cannot be detected without the chain head" in w for w in unknown.warnings)  # ...and it says so
    result = read_chain(cut, frozenset({BUILD}), public=key, heads=heads)
    assert result.integrity == "failed" and "rows cut from the end" in result.detail
    key_text = b64url(signer.public_key)
    assert main(["show", BUILD, "--chain", str(cut), f"--chain-key={key_text}",
                 f"--chain-head=governance={rows[-1]['hash']}"]) == EXIT_FAILED
    assert main(["show", BUILD, "--chain", str(cut), "--chain-head=nohash"]) == 2


@pytest.mark.parametrize("content", ["empty", "all-elided"])
def test_a_head_for_a_chain_that_is_not_there_fails(tmp_path, content, capsys):
    """An export emptied, or with every named row elided, cannot dodge --chain-head."""
    rows = chained(VECTOR_ROWS)
    lines = [] if content == "empty" else [
        {"seq": r["seq"], "prev_hash": r["prev_hash"], "hash": r["hash"], "elided": True} for r in rows]
    path = write(tmp_path / "x.jsonl", lines)
    assert main(["show", BUILD, "--chain", str(path), f"--chain-head=governance={rows[-1]['hash']}",
                 "--session", S1]) == EXIT_FAILED
    assert "--chain-head was given for chain 'governance'" in capsys.readouterr().out


def _forged_around_an_elided_row():
    """Row 1 edited and re-hashed; row 2 elided with its prev_hash pointed at the forgery and its
    original hash kept, so row 3's link and the head still match."""
    rows = chained([VECTOR_ROWS[0], dict(VECTOR_ROWS[1], tool_use_id="toolu_x"), dict(VECTOR_ROWS[1], seq=3)])
    rows[1] = dict(rows[1], seq=2)
    forged0 = dict(rows[0], outcome="deny")
    forged0["hash"] = row_hash({k: v for k, v in forged0.items() if k != "hash"})
    elided = {"seq": 2, "prev_hash": forged0["hash"], "hash": rows[1]["hash"], "elided": True}
    return rows, [forged0, elided, rows[2]]


def test_an_edit_hidden_behind_an_elided_row_is_never_vouched_for(tmp_path):
    rows, forged = _forged_around_an_elided_row()
    path = write(tmp_path / "forged.jsonl", forged)
    result = read_chain(path, frozenset({BUILD}))
    first = next(e for e in result.events if e.source_seq == 1)
    assert first.integrity == "unverified"  # nothing binds row 1 to row 3 through the elided row
    pinned = read_chain(path, frozenset({BUILD}), heads={"governance": rows[-1]["hash"]})
    assert pinned.integrity == "failed" and "the head proves nothing" in pinned.detail


def test_a_signed_checkpoint_catches_an_edit_behind_an_elided_row(tmp_path):
    signer = generate_signer()
    rows, forged = _forged_around_an_elided_row()
    path = write(tmp_path / "forged.jsonl", [*forged, checkpoint_line(rows, signer)])
    result = read_chain(path, frozenset({BUILD}), public=public_key(b64url(signer.public_key)),
                        heads={"governance": rows[-1]["hash"]})
    assert result.integrity == "failed" and "root" in result.detail


def test_an_elided_row_cannot_stand_in_for_a_cut_tail(tmp_path):
    """Rows 4-6 cut and replaced by one elided row carrying the real head: key and head given, it fails."""
    signer = generate_signer()
    rows = chained([dict(VECTOR_ROWS[0], seq=n) if n < 4 else dict(VECTOR_ROWS[1], seq=n) for n in range(1, 7)])
    forged = [*rows[:3], {"seq": 4, "prev_hash": rows[2]["hash"], "hash": rows[5]["hash"], "elided": True}]
    path = write(tmp_path / "forged.jsonl", [*forged, checkpoint_line(rows[:3], signer)])
    result = read_chain(path, frozenset({BUILD}), public=public_key(b64url(signer.public_key)),
                        heads={"governance": rows[5]["hash"]})
    assert result.integrity == "failed" and "the head proves nothing" in result.detail
