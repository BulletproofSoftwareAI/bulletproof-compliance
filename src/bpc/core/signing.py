"""Ed25519 signing, RFC 7638 key ids, DSSE envelopes and the trusted keyring.

Every signature the system produces is either a DSSE envelope (receipts,
manifests, key rotations, revocations) or a C2SP signed note (checkpoints, see
note.py). Both are verified against a Keyring: the set of keys the verifier
trusts, each with a validity window. A key enters the ring only as a pinned
anchor or through a rotation statement signed by the outgoing key *and* the
incoming key, so a stolen-but-unknown key cannot rotate itself in.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_bytes
from .timefmt import check_ts, utc_now

ROTATION_TYPE = "application/vnd.bpc.key-rotation.v1+json"
REVOCATION_TYPE = "application/vnd.bpc.key-revocation.v1+json"


class KeyringError(ValueError):
    """A key could not be loaded, trusted, rotated or revoked."""


class DsseError(ValueError):
    """A DSSE envelope is malformed or carries no valid signature."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*")


def b64url_decode(text: str) -> bytes:
    """Strict base64url (no padding) decode. The stdlib decoder silently drops invalid characters."""
    if not isinstance(text, str) or not _B64URL_RE.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("not valid unpadded base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_jwk(public_key: bytes) -> dict[str, str]:
    jwk = {"crv": "Ed25519", "kty": "OKP", "x": b64url(public_key)}
    return {**jwk, "kid": kid_for(public_key)}


def kid_for(public_key: bytes) -> str:
    """RFC 7638 JWK thumbprint (SHA-256) of the OKP public key."""
    members = {"crv": "Ed25519", "kty": "OKP", "x": b64url(public_key)}
    return b64url(hashlib.sha256(canonical_bytes(members)).digest())


def verify_signature(public_key: bytes, data: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, data)
    except (InvalidSignature, ValueError):
        return False
    return True


class Signer(Protocol):
    kid: str
    public_key: bytes

    def sign(self, data: bytes) -> bytes: ...


class _KeySigner:
    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._key = private_key
        self.public_key = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.kid = kid_for(self.public_key)

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


def generate_signer() -> _KeySigner:
    """An in-memory signer. For tests and ephemeral keys only."""
    return _KeySigner(Ed25519PrivateKey.generate())


class FileSigner(_KeySigner):
    """A PKCS#8 PEM private key on disk, created 0600 and refused if readable by others."""

    @classmethod
    def load(cls, path: Path | str) -> FileSigner:
        """Load an existing key and never create one: one descriptor, no symlink, private, bounded read."""
        path = Path(path)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        except FileNotFoundError:
            raise KeyringError(f"{path} is missing") from None
        except OSError as exc:
            raise KeyringError(f"cannot open {path}: {exc.strerror or type(exc).__name__}") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise KeyringError(f"{path} is not a regular file")
            if stat.S_IMODE(st.st_mode) & 0o077:
                raise KeyringError(f"refusing to use {path}: permissions {oct(stat.S_IMODE(st.st_mode))} allow "
                                   "group/other access; chmod 600 it")
            data = os.read(fd, 65536)
        finally:
            os.close(fd)
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except ValueError:
            raise KeyringError(f"{path} does not hold a PEM private key") from None
        if not isinstance(key, Ed25519PrivateKey):
            raise KeyringError(f"{path} does not hold an Ed25519 private key")
        return cls(key)

    @classmethod
    def load_or_create(cls, path: Path | str) -> FileSigner:
        path = Path(path)
        if path.exists():
            mode = stat.S_IMODE(os.stat(path).st_mode)
            if mode & 0o077:
                raise KeyringError(
                    f"refusing to use {path}: permissions {oct(mode)} allow group/other access; chmod 600 it"
                )
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise KeyringError(f"{path} does not hold an Ed25519 private key")
            return cls(key)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        # Never overwrite a key that appeared between the check and the write, and never leave half a key.
        write_new_file(path, pem, mode=0o600)
        return cls(key)


def temporary_glob(path: Path) -> str:
    """The glob that matches the temporary files written for `path` (for removing a crash's leftovers)."""
    return f".{path.name}.*.partial"


def _write_temporary(path: Path, data: bytes, mode: int) -> Path:
    """Write and sync `data` to a new temporary file next to `path` and return its name.

    mkstemp gives it an unpredictable name and creates it with O_EXCL (so it never follows or reuses
    anything already there) and mode 0600; `mode` is applied with fchmod before any byte is written.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".partial")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name)
        raise
    return Path(name)


def write_new_file(path: Path | str, data: bytes, *, mode: int = 0o600) -> None:
    """Create `path` holding `data`, or raise FileExistsError if it exists. Never overwrites.

    The data is written and synced under a new temporary name (see _write_temporary), then hard-linked
    to `path`: a crash leaves either no file at `path` or the whole file, never half of one.
    """
    path = Path(path)
    tmp = _write_temporary(path, data, mode)
    try:
        os.link(tmp, path)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
    sync_directory(path.parent)


def replace_file(path: Path | str, data: bytes, *, mode: int = 0o644) -> None:
    """Write `path` atomically, replacing what is there: a crash leaves the old file or the new one."""
    path = Path(path)
    tmp = _write_temporary(path, data, mode)
    try:
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    sync_directory(path.parent)


def sync_directory(directory: Path) -> None:
    """fsync a directory, so a file just linked or renamed into it survives a power loss."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# ── DSSE ─────────────────────────────────────────────────────────────────────


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def dsse_sign(signers: list[Signer], payload_type: str, payload: bytes) -> dict[str, Any]:
    message = pae(payload_type, payload)
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [
            {"keyid": s.kid, "sig": base64.b64encode(s.sign(message)).decode("ascii")} for s in signers
        ],
    }


def _parse_envelope(envelope: Any) -> tuple[str, bytes, list[tuple[str, bytes]]]:
    try:
        payload_type = envelope["payloadType"]
        payload = base64.b64decode(envelope["payload"], validate=True)
        sigs = [(s["keyid"], base64.b64decode(s["sig"], validate=True)) for s in envelope["signatures"]]
    except (KeyError, TypeError, binascii.Error, ValueError) as exc:
        raise DsseError(f"malformed DSSE envelope: {exc}") from exc
    if not isinstance(payload_type, str) or not sigs:
        raise DsseError("malformed DSSE envelope: missing payloadType or signatures")
    return payload_type, payload, sigs


def _signed_by(envelope: Any, kid: str, public_key: bytes) -> bool:
    payload_type, payload, sigs = _parse_envelope(envelope)
    message = pae(payload_type, payload)
    return any(k == kid and verify_signature(public_key, message, sig) for k, sig in sigs)


# ── Keyring ──────────────────────────────────────────────────────────────────


@dataclass
class KeyRecord:
    kid: str
    public_key: bytes
    not_before: str
    not_after: str | None = None
    revoked_at: str | None = None

    def valid_at(self, ts: str) -> bool:
        if ts < self.not_before:
            return False
        if self.not_after is not None and ts >= self.not_after:
            return False
        return self.revoked_at is None or ts < self.revoked_at


class Keyring:
    def __init__(self) -> None:
        self._keys: dict[str, KeyRecord] = {}

    def add_anchor(self, public_key: bytes, *, not_before: str) -> KeyRecord:
        """Pin a key the verifier trusts out of band (the ledger's genesis key)."""
        if len(public_key) != 32:
            raise KeyringError("Ed25519 public keys are 32 bytes")
        rec = KeyRecord(kid_for(public_key), public_key, check_ts(not_before, "not_before"))
        self._keys[rec.kid] = rec
        return rec

    def get(self, kid: str) -> KeyRecord | None:
        return self._keys.get(kid)

    def records(self) -> list[KeyRecord]:
        return list(self._keys.values())

    def valid_at(self, kid: str, ts: str) -> bool:
        rec = self._keys.get(kid)
        return rec is not None and rec.valid_at(ts)

    def apply_rotation(self, envelope: dict[str, Any]) -> KeyRecord:
        stmt = _statement(envelope, ROTATION_TYPE)
        try:
            old_kid, new_kid = stmt["old_kid"], stmt["new_kid"]
            new_pub = b64url_decode(stmt["new_public_key"])
            effective_at = check_ts(stmt["effective_at"], "effective_at")
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise KeyringError(f"malformed rotation statement: {exc}") from exc
        old = self._keys.get(old_kid)
        if old is None or not old.valid_at(effective_at):
            raise KeyringError(f"rotation from {old_kid} is not authorised: key unknown or not valid then")
        # A key hands over exactly once. Without this, a retired (or stolen) key
        # could sign a second, backdated rotation to a key of the attacker's choosing.
        if old.not_after is not None or old.revoked_at is not None:
            raise KeyringError(f"key {old_kid} has already been rotated or revoked; it cannot rotate again")
        if new_kid in self._keys:
            raise KeyringError(f"key {new_kid} is already in the keyring")
        if len(new_pub) != 32 or kid_for(new_pub) != new_kid:
            raise KeyringError("rotation statement's new key does not match its kid")
        if not _signed_by(envelope, old.kid, old.public_key):
            raise KeyringError("rotation statement is not signed by the outgoing key")
        if not _signed_by(envelope, new_kid, new_pub):
            raise KeyringError("rotation statement is not signed by the incoming key")
        old.not_after = effective_at
        rec = KeyRecord(new_kid, new_pub, effective_at)
        self._keys[new_kid] = rec
        return rec

    def apply_revocation(self, envelope: dict[str, Any]) -> KeyRecord:
        stmt = _statement(envelope, REVOCATION_TYPE)
        try:
            kid = stmt["kid"]
            revoked_at = check_ts(stmt["revoked_at"], "revoked_at")
            issued_at = check_ts(stmt["issued_at"], "issued_at")
        except (KeyError, TypeError, ValueError) as exc:
            raise KeyringError(f"malformed revocation statement: {exc}") from exc
        target = self._keys.get(kid)
        if target is None:
            raise KeyringError(f"cannot revoke unknown key {kid}")
        _, _, sigs = _parse_envelope(envelope)
        for signer_kid, _sig in sigs:
            signer = self._keys.get(signer_kid)
            if (
                signer is not None
                and signer_kid != kid
                and signer.valid_at(issued_at)
                and _signed_by(envelope, signer_kid, signer.public_key)
            ):
                target.revoked_at = min(revoked_at, target.revoked_at or revoked_at)
                return target
        raise KeyringError("revocation must be signed by a different key that is valid when it is issued")


def _statement(envelope: dict[str, Any], expected_type: str) -> dict[str, Any]:
    try:
        payload_type, payload, _ = _parse_envelope(envelope)
    except DsseError as exc:
        raise KeyringError(str(exc)) from exc
    if payload_type != expected_type:
        raise KeyringError(f"expected a {expected_type} statement, got {payload_type}")
    try:
        stmt = json.loads(payload)
    except ValueError as exc:
        raise KeyringError("statement payload is not JSON") from exc
    if not isinstance(stmt, dict):
        raise KeyringError("statement payload must be a JSON object")
    return stmt


def dsse_verify(envelope: dict[str, Any], ring: Keyring, *, at: str) -> tuple[str, bytes]:
    """Return (payloadType, payload) if a key valid at `at` signed the envelope."""
    payload_type, payload, sigs = _parse_envelope(envelope)
    message = pae(payload_type, payload)
    for kid, sig in sigs:
        rec = ring.get(kid)
        if rec is not None and rec.valid_at(at) and verify_signature(rec.public_key, message, sig):
            return payload_type, payload
    raise DsseError("no valid signature from a key trusted at that time")


def rotation_statement(old: Signer, new: Signer, *, effective_at: str) -> dict[str, Any]:
    stmt = {
        "old_kid": old.kid,
        "new_kid": new.kid,
        "new_public_key": b64url(new.public_key),
        "effective_at": check_ts(effective_at, "effective_at"),
    }
    return dsse_sign([old, new], ROTATION_TYPE, canonical_bytes(stmt))


def revocation_statement(
    signer: Signer, kid: str, *, revoked_at: str, reason: str, issued_at: str | None = None
) -> dict[str, Any]:
    stmt = {
        "kid": kid,
        "revoked_at": check_ts(revoked_at, "revoked_at"),
        "issued_at": check_ts(issued_at or utc_now(), "issued_at"),
        "reason": reason,
    }
    return dsse_sign([signer], REVOCATION_TYPE, canonical_bytes(stmt))
