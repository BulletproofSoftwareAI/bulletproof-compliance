"""Populations and reproducible samples."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest

from bpc.controls.engine import ORG_PROJECT, default_controls
from bpc.controls.sampling import SamplingError, draw, population, population_sha256, record_sample
from bpc.core.timefmt import TS_FORMAT

from ..docs.test_provenance import P, REPO


def ts(days):
    return (datetime.now(UTC) + timedelta(days=days)).strftime(TS_FORMAT)


def merge(ledger, pr):
    return ledger.append(P, type="merge", actor_kind="system", assurance="platform_verified",
                         idempotency_key=uuid.uuid4().hex, attrs={"repo": REPO, "pr": pr}).record["seq"]


def test_the_population_is_every_merge_in_the_period(ledger):
    for pr in (3, 1, 2):
        merge(ledger, pr)
    merge(ledger, 2)  # a second merge record for the same PR counts once
    chg = default_controls().get("BPC-CHG-01")
    items = population(ledger, P, chg, start=ts(-1), end=ts(1))
    assert [i["key"] for i in items] == [f"{REPO}#1", f"{REPO}#2", f"{REPO}#3"]
    assert population(ledger, P, chg, start=ts(1), end=ts(2)) == []
    with pytest.raises(SamplingError, match="end after"):
        population(ledger, P, chg, start=ts(1), end=ts(-1))


def test_samples_are_reproducible_from_the_seed_and_recorded(ledger):
    for pr in range(1, 21):
        merge(ledger, pr)
    chg = default_controls().get("BPC-CHG-01")
    items = population(ledger, P, chg, start=ts(-1), end=ts(1))
    a, b = draw(items, seed=b"seed-1", size=5), draw(items, seed=b"seed-1", size=5)
    assert a == b and len(a) == 5 and draw(items, seed=b"seed-2", size=5) != a
    assert len(draw(items, seed=b"s", size=50)) == 20
    with pytest.raises(SamplingError):
        draw(items, seed=b"s", size=0)
    rec, chosen = record_sample(ledger, P, chg, start=ts(-1), end=ts(1), size=5, seed=b"seed-1")
    assert rec["type"] == "sample.drawn" and rec["assurance"] == "system"
    assert rec["attrs"]["selected"] == [i["key"] for i in a] == [i["key"] for i in chosen]
    assert rec["attrs"]["seed"] == b"seed-1".hex() and rec["attrs"]["population_size"] == 20
    assert rec["attrs"]["population_sha256"] == population_sha256(items)
    rec2, _ = record_sample(ledger, P, chg, start=ts(-1), end=ts(1), size=5)
    assert rec2["attrs"]["seed"] != rec["attrs"]["seed"] and len(rec2["attrs"]["seed"]) == 32


def test_evidence_populations_include_org_records_and_drop_expired_evidence(ledger):
    def put(project, rtype, assurance, **attrs):
        return ledger.append(project, type=rtype, actor_kind="human", assurance=assurance,
                             idempotency_key=uuid.uuid4().hex, attrs=attrs).record["seq"]

    ok = put(ORG_PROJECT, "policy_approval", "human_mfa", policy="secure-development", version="1")
    put(ORG_PROJECT, "policy_approval", "human_mfa", policy="ai-use", version="1")
    put(P, "policy_approval", "declared", policy="secure-development", version="2")  # wrong assurance
    pol = default_controls().get("BPC-POL-01")
    assert [i["key"] for i in population(ledger, P, pol, start=ts(-1), end=ts(1))] == [f"{ORG_PROJECT}/{ok}"]
    trn = default_controls().get("BPC-TRN-01")
    live = put(P, "evidence", "declared", name="security-training", expires="2999-01-01")
    put(P, "evidence", "declared", name="security-training", expires="2001-01-01")
    put(P, "evidence", "declared", name="security-training", expires="soon")  # malformed counts as expired
    assert [i["seq"] for i in population(ledger, P, trn, start=ts(-1), end=ts(1))] == [live]


def test_bpcd_population_and_sample_commands(tmp_path, capsys):
    import json

    from bpc.server.app import open_services
    from bpc.server.auth import new_totp_secret
    from bpc.server.cli import init_server, main
    from bpc.server.config import ServerConfig

    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="")
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    d = str(cfg.data_dir)
    assert main(["--data-dir", d, "project", "add", P, "--name", "API"]) == 0
    svc = open_services(cfg)
    for pr in range(1, 9):
        merge(svc.ledger, pr)
    svc.ledger.close()
    period = ["--from", ts(-1), "--to", ts(1)]
    out = tmp_path / "pop.json"
    assert main(["--data-dir", d, "population", P, "BPC-CHG-01", *period, "--out", str(out)]) == 0
    assert len(json.loads(out.read_text())["items"]) == 8
    capsys.readouterr()
    assert main(["--data-dir", d, "sample", P, "BPC-CHG-01", *period, "--size", "3", "--seed", "abcd"]) == 0
    first = capsys.readouterr().out
    assert "Sample of 3 from 8" in first and "seed abcd" in first
    assert main(["--data-dir", d, "sample", P, "BPC-CHG-01", *period, "--size", "3", "--seed", "abcd"]) == 0
    assert capsys.readouterr().out.split("\n")[1:] == first.split("\n")[1:]  # same seed, same items
    assert main(["--data-dir", d, "sample", P, "BPC-NOPE", *period, "--size", "3"]) == 1
    assert main(["--data-dir", d, "sample", P, "BPC-CHG-01", *period, "--size", "3", "--seed", "zz"]) == 1
    assert "hex" in capsys.readouterr().err
