"""Public keys as the tools print them: did:key (authz broker), PEM (memory), base64url raw (this ledger)."""

from __future__ import annotations

import base64
import binascii
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .model import AuditError

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ED25519_MULTICODEC = b"\xed\x01"
MAX_KEY_TEXT = 16384


def _b58_decode(text: str) -> bytes:
    if not text or len(text) > 256:
        raise AuditError("invalid base58")
    n = 0
    for ch in text:
        idx = _B58.find(ch)
        if idx < 0:
            raise AuditError("invalid base58")
        n = n * 58 + idx
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def raw_public_key(value: str) -> bytes:
    """The 32 raw bytes of an Ed25519 public key given as text, or as a file holding the text.

    Accepted: did:key:z… (the broker's node id), a PEM SubjectPublicKeyInfo (memory's
    ed25519-public.pem), or unpadded base64url / standard base64 of the raw key (this
    ledger's anchor)."""
    if not isinstance(value, str) or not value.strip():
        raise AuditError("empty public key")
    text = value.strip()
    path = Path(text)
    if len(text) < 1024 and "\n" not in text and path.is_file():
        if path.stat().st_size > MAX_KEY_TEXT:
            raise AuditError(f"{text} is too large to be a public key")
        try:
            text = path.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError) as exc:
            raise AuditError(f"cannot read the key file {text}: {exc}") from None
    if text.startswith("did:key:z"):
        raw = _b58_decode(text[len("did:key:z"):])
        if len(raw) != 34 or raw[:2] != _ED25519_MULTICODEC:
            raise AuditError("did:key is not an Ed25519 key")
        return raw[2:]
    if text.startswith("-----BEGIN"):
        try:
            key = serialization.load_pem_public_key(text.encode("ascii"))
        except (ValueError, UnicodeEncodeError, UnsupportedAlgorithm) as exc:  # e.g. a curve this build lacks
            raise AuditError(f"not a usable PEM public key: {exc}") from None
        if not isinstance(key, Ed25519PublicKey):
            raise AuditError("the PEM key is not an Ed25519 key")
        return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    for decode in (lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4)),
                   lambda t: base64.b64decode(t, validate=True)):
        try:
            raw = decode(text)
        except (binascii.Error, ValueError):
            continue
        if len(raw) == 32:
            return raw
    raise AuditError("not an Ed25519 public key (expected did:key, PEM, or base64 of 32 bytes)")


def public_key(value: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw_public_key(value))
