"""Checking RFC 3161 timestamp tokens on global checkpoints.

A checkpoint signature proves who signed, not when: bpcd could back-date one.
A TSA token proves the checkpoint existed by an independent clock. bpcd gets
the tokens (bpc.server.tsa) and checks them as they arrive; this module is the
check, shared by the server and the offline verifier.

Parsing and validating a token needs pyHanko, which the base install leaves
out to stay small. It comes with the `[tsa]` and `[server]` extras; without it
`available()` is False and the verifier reports the tokens as not checked.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from pathlib import Path


class TsaError(RuntimeError):
    pass


def available() -> bool:
    """Whether tokens can be checked here (pyHanko is installed)."""
    try:
        import pyhanko.sign.validation.generic_cms  # noqa: F401
    except ImportError:
        return False
    return True


@dataclass(frozen=True)
class TsaStatus:
    intact: bool
    valid: bool
    trusted: bool
    gen_time: str
    tsa: str

    @property
    def ok(self) -> bool:
        return self.intact and self.valid and self.trusted


def verify(token_der: bytes, data: bytes, *, trust_roots: list[Path] | None = None) -> TsaStatus:
    """Check that a token covers sha256(data) and is signed; `trusted` needs trust_roots."""
    from asn1crypto import cms
    from pyhanko.keys import load_cert_from_pemder
    from pyhanko.sign.validation.generic_cms import validate_tst_signed_data
    from pyhanko_certvalidator import ValidationContext

    try:
        info = cms.ContentInfo.load(token_der)
        signed = info["content"]
        tst = signed["encap_content_info"]["content"].parsed
    except Exception as exc:
        raise TsaError(f"not a timestamp token: {type(exc).__name__}") from exc
    digest = hashlib.sha256(data).digest()
    imprint = tst["message_imprint"]
    if imprint["hash_algorithm"]["algorithm"].native != "sha256" or imprint["hashed_message"].native != digest:
        raise TsaError("timestamp token does not cover this data")
    roots = [load_cert_from_pemder(str(p)) for p in trust_roots or []]
    ctx = ValidationContext(trust_roots=roots) if roots else None
    result = asyncio.run(validate_tst_signed_data(signed, ctx, digest))
    cert = result.get("signing_cert")
    return TsaStatus(
        intact=bool(result.get("intact")), valid=bool(result.get("valid")),
        trusted=bool(roots) and result.get("trust_problem_indic") is None,
        gen_time=tst["gen_time"].native.strftime("%Y-%m-%dT%H:%M:%SZ"),
        tsa=cert.subject.human_friendly if cert is not None else "unknown",
    )
