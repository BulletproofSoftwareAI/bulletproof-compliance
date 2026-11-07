"""`bpc verify` exit codes and output."""

import json
import subprocess
import sys

import pytest

from bpc.cli import main
from bpc.core.bundle import export_bundle
from bpc.core.ledger import Ledger
from bpc.core.signing import b64url, generate_signer

from ..conftest import ORIGIN
from .conftest import append


def _bundle(ledger, tmp_path):
    receipts = [r.receipt for r in append(ledger, "proj-a", 3)]
    cps = ledger.checkpoint()
    (tmp_path / "witness.note").write_text(next(c.note for c in cps if c.kind == "global"))
    (tmp_path / "receipts.jsonl").write_text("\n".join(json.dumps(r) for r in receipts) + "\n")
    return export_bundle(ledger, tmp_path / "bundle")


def test_verify_ok_exits_zero(ledger, signer, tmp_path, capsys):
    b = _bundle(ledger, tmp_path)
    rc = main(["verify", str(b), "--anchor", b64url(signer.public_key),
               "--witness", str(tmp_path / "witness.note"), "--receipts", str(tmp_path / "receipts.jsonl")])
    out = capsys.readouterr().out
    assert rc == 0
    assert "VERIFIED: 3 records in 1 projects" in out and "3 receipts checked" in out


def test_verify_failure_exits_one_with_json(ledger, signer, tmp_path, capsys):
    b = _bundle(ledger, tmp_path)
    f = b / "records/proj-a.jsonl"
    f.write_bytes(f.read_bytes().replace(b'"seq":2', b'"seq":7'))
    (tmp_path / "anchor.txt").write_text(b64url(signer.public_key) + "\n")
    rc = main(["verify", str(b), "--anchor", str(tmp_path / "anchor.txt"), "--json"])
    report = json.loads(capsys.readouterr().out)
    assert rc == 1 and report["ok"] is False
    assert {"sequence", "hash_mismatch"} <= {e["code"] for e in report["errors"]}


def test_verify_without_anchor_fails(ledger, tmp_path):
    b = _bundle(ledger, tmp_path)
    assert main(["verify", str(b)]) == 1


def test_bad_anchor_value_is_a_usage_error(ledger, tmp_path):
    b = _bundle(ledger, tmp_path)
    assert main(["verify", str(b), "--anchor", "!!not-base64!!"]) == 2


def _dash_signer():
    """A signer whose base64url public key starts with '-' (1 key in 64), which argparse mistakes for an option."""
    while True:
        s = generate_signer()
        if b64url(s.public_key).startswith("-"):
            return s


def test_an_anchor_starting_with_a_dash_is_read_as_the_key(tmp_path, capsys):
    signer = _dash_signer()
    ledger = Ledger(tmp_path / "ledger.sqlite", tmp_path / "blobs", signer=signer, origin=ORIGIN)
    b = _bundle(ledger, tmp_path)
    rc = main(["verify", str(b), "--anchor", b64url(signer.public_key), "--witness", str(tmp_path / "witness.note")])
    assert rc == 0, capsys.readouterr()
    assert "VERIFIED: 3 records" in capsys.readouterr().out


def test_an_option_after_anchor_is_still_a_missing_value(ledger, tmp_path):
    b = _bundle(ledger, tmp_path)
    with pytest.raises(SystemExit) as exc:
        main(["verify", str(b), "--anchor", "--json"])
    assert exc.value.code == 2


def test_console_entry_point_runs(ledger, tmp_path):
    b = _bundle(ledger, tmp_path)
    proc = subprocess.run([sys.executable, "-m", "bpc.cli", "verify", str(b), "--trust-bundle-anchor"],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "WARNING [anchor_from_bundle]" in proc.stdout
