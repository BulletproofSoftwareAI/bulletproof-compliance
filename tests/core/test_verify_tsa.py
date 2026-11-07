"""TSA tokens in a bundle: each must cover a signed global checkpoint and be signed by the TSA (and a given root)."""

import tarfile

import pytest

from bpc.core import tsa
from bpc.core.bundle import export_bundle, load_bundle
from bpc.core.ledger import Ledger
from bpc.core.signing import generate_signer
from bpc.core.verify import verify_bundle
from bpc.server.tsa import timestamp

from ..fake_tsa import FakeTsa
from .conftest import ORIGIN, append


@pytest.fixture
def stamped(ledger, tmp_path):
    """A ledger with two global checkpoints, each stamped by a local TSA."""
    authority = FakeTsa()
    append(ledger, "proj-a", 2)
    ledger.checkpoint()
    append(ledger, "proj-a", 1, tag="second")
    ledger.checkpoint()
    globals_ = {c["size"]: c["note"] for c in ledger.checkpoints() if c["kind"] == "global"}
    assert len(globals_) == 2
    tokens = {size: timestamp(note.encode(), stamper=authority) for size, note in globals_.items()}
    return {"ledger": ledger, "tsa": authority, "tokens": tokens, "root": authority.write_cert(tmp_path / "tsa.pem"),
            "tmp": tmp_path}


def export(w, name="b", tokens=None):
    return export_bundle(w["ledger"], w["tmp"] / name, checkpoint_first=False,
                         timestamps=w["tokens"] if tokens is None else tokens)


def every(rep):
    """Error and warning codes (Report.codes() has the errors only)."""
    return {f.code for f in rep.errors + rep.warnings}


def check(w, bundle, **kw):
    return verify_bundle(bundle, anchor_public_key=w["ledger"]._signer.public_key, **kw)


def test_tokens_travel_in_the_bundle_and_verify_against_a_given_root(stamped):
    b = export(stamped)
    assert sorted(p.name for p in (b / "timestamps").iterdir()) == [f"global-{s}.tsr" for s in sorted(stamped["tokens"])]
    assert load_bundle(b).timestamps == stamped["tokens"]
    rep = check(stamped, b, tsa_roots=[stamped["root"]])
    assert rep.ok and rep.stats["timestamps_checked"] == 2
    assert not {c for c in every(rep) if c.startswith("tsa")}
    tar = export_bundle(stamped["ledger"], stamped["tmp"] / "b.tar", checkpoint_first=False,
                        timestamps=stamped["tokens"])
    assert check(stamped, tar, tsa_roots=[stamped["root"]]).stats["timestamps_checked"] == 2


def test_without_a_root_intact_tokens_count_but_the_signer_is_not_vouched_for(stamped):
    rep = check(stamped, export(stamped))
    assert rep.ok and rep.stats["timestamps_checked"] == 2 and "tsa_trust_not_checked" in every(rep)


def test_a_flipped_byte_in_a_token_is_an_error(stamped):
    size = max(stamped["tokens"])
    token = bytearray(stamped["tokens"][size])
    token[-5] ^= 0x01  # inside the TSA's signature value
    rep = check(stamped, export(stamped, tokens={**stamped["tokens"], size: bytes(token)}), tsa_roots=[stamped["root"]])
    assert not rep.ok and "tsa_invalid" in rep.codes() and rep.stats["timestamps_checked"] == 1


def test_a_token_moved_to_another_checkpoint_does_not_cover_it(stamped):
    small, big = sorted(stamped["tokens"])
    rep = check(stamped, export(stamped, tokens={small: stamped["tokens"][big], big: stamped["tokens"][big]}))
    assert not rep.ok and "tsa_invalid" in rep.codes()
    assert any("does not cover" in f.message for f in rep.errors)


def test_a_token_for_a_checkpoint_not_in_the_bundle_is_an_error(stamped):
    rep = check(stamped, export(stamped, tokens={**stamped["tokens"], 999: stamped["tokens"][max(stamped["tokens"])]}))
    assert not rep.ok and "tsa_no_checkpoint" in rep.codes()


def test_a_token_from_a_tsa_outside_the_given_roots_is_untrusted(stamped):
    other = FakeTsa().write_cert(stamped["tmp"] / "other.pem")
    rep = check(stamped, export(stamped), tsa_roots=[other])
    assert not rep.ok and "tsa_untrusted" in rep.codes() and rep.stats["timestamps_checked"] == 0


def test_a_token_over_a_note_the_ledger_did_not_sign_is_an_error(stamped, tmp_path):
    stranger = Ledger(tmp_path / "s.sqlite", tmp_path / "sb", signer=generate_signer(), origin=ORIGIN)
    append(stranger, "proj-a", 3)
    stranger.checkpoint()
    forged = next(c for c in stranger.checkpoints() if c["kind"] == "global")
    b = export(stamped)
    lines = (b / "checkpoints.jsonl").read_bytes().split(b"\n")
    import json

    rows = [json.loads(ln) for ln in lines if ln]
    for row in rows:
        if row["kind"] == "global" and row["size"] == max(stamped["tokens"]):
            row["note"] = forged["note"]
    (b / "checkpoints.jsonl").write_bytes(b"".join(json.dumps(r, sort_keys=True, separators=(",", ":")).encode()
                                                   + b"\n" for r in rows))
    tokens = {**stamped["tokens"], max(stamped["tokens"]): timestamp(forged["note"].encode(), stamper=stamped["tsa"])}
    for size, token in tokens.items():
        (b / "timestamps" / f"global-{size}.tsr").write_bytes(token)
    rep = check(stamped, b, tsa_roots=[stamped["root"]])
    assert "tsa_unsigned_checkpoint" in rep.codes() and rep.stats["timestamps_checked"] == 1
    stranger.close()


def test_without_pyhanko_tokens_are_reported_as_not_checked(stamped, monkeypatch):
    monkeypatch.setattr(tsa, "available", lambda: False)
    rep = check(stamped, export(stamped), tsa_roots=[stamped["root"]])
    assert rep.ok and rep.stats["timestamps_checked"] == 0 and "tsa_not_checked" in every(rep)
    assert any("2 TSA token(s) not checked" in f.message for f in rep.warnings)


def test_a_bundle_without_tokens_says_nothing_about_them(stamped):
    rep = check(stamped, export(stamped, tokens={}))
    assert rep.ok and rep.stats["timestamps_checked"] == 0 and not {c for c in every(rep) if c.startswith("tsa")}


def test_hostile_timestamp_names_are_ignored(stamped):
    b = export(stamped)
    (b / "timestamps" / "global-0.tsr").write_bytes(b"x")
    (b / "timestamps" / "global-..%2f.tsr").write_bytes(b"x")
    (b / "timestamps" / "notes.txt").write_bytes(b"x")
    assert sorted(load_bundle(b).timestamps) == sorted(stamped["tokens"])


def test_bpc_verify_takes_tsa_roots_and_reports_the_count(stamped, capsys):
    from bpc.cli import main
    from bpc.core.signing import b64url

    b = export(stamped)
    anchor = b64url(stamped["ledger"]._signer.public_key)
    assert main(["verify", str(b), "--anchor", anchor, "--tsa-root", str(stamped["root"])]) == 0
    assert "2 TSA tokens checked" in capsys.readouterr().out


def test_bpcd_export_includes_the_stored_tokens(tmp_path):
    from bpc.server.app import open_services
    from bpc.server.auth import new_totp_secret
    from bpc.server.cli import init_server, main
    from bpc.server.config import ServerConfig

    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="")
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    svc = open_services(cfg)
    append(svc.ledger, "api", 2)
    svc.ledger.checkpoint()
    g = next(c for c in svc.ledger.checkpoints() if c["kind"] == "global")
    svc.store.add_timestamp(g["size"], g["root"], timestamp(g["note"].encode(), stamper=FakeTsa()),
                            gen_time=g["ts"], tsa="Test TSA")
    svc.ledger.close()
    assert main(["--data-dir", str(cfg.data_dir), "export", str(tmp_path / "out.tar")]) == 0
    with tarfile.open(tmp_path / "out.tar") as tar:
        assert f"timestamps/global-{g['size']}.tsr" in tar.getnames()


def test_only_global_checkpoints_can_carry_a_token(stamped):
    project_only = {c["size"] for c in stamped["ledger"].checkpoints() if c["kind"] == "project"} - set(stamped["tokens"])
    size = max(project_only)  # a size only a project checkpoint has
    rep = check(stamped, export(stamped, tokens={size: stamped["tokens"][max(stamped["tokens"])]}))
    assert "tsa_no_checkpoint" in rep.codes() and "tsa_unsigned_checkpoint" not in rep.codes()


def test_a_token_whose_signed_content_was_altered_is_not_intact(stamped):
    from asn1crypto import cms

    size = max(stamped["tokens"])
    info = cms.ContentInfo.load(stamped["tokens"][size])
    tst = info["content"]["encap_content_info"]["content"].parsed
    tst["serial_number"] = tst["serial_number"].native + 1  # imprint and signature untouched
    info["content"]["encap_content_info"]["content"] = cms.ParsableOctetString(tst.dump(force=True))
    altered = info.dump(force=True)
    assert altered != stamped["tokens"][size]
    rep = check(stamped, export(stamped, tokens={size: altered}), tsa_roots=[stamped["root"]])
    assert "tsa_invalid" in rep.codes() and rep.stats["timestamps_checked"] == 0
