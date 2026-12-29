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
import errno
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
        """Load an existing key and never create one, through read_private_file: one descriptor, no symlink,
        bounded, owner only (OWNER_ONLY_MODE: bpcd creates the key 0600 as its own uid). init, `init --check`
        and serve (load_or_create) all load an existing key here, so they accept and refuse the same keys."""
        path = Path(path)
        try:
            data = read_private_file(path, what="ledger key", max_size=MAX_KEY_FILE, forbidden_mode=OWNER_ONLY_MODE)
        except PrivateFileError as exc:
            raise KeyringError(f"{path} is missing" if exc.missing else str(exc)) from None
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
        if os.path.lexists(path):  # anything there, a symlink included, is loaded (and judged) by load
            return cls.load(path)
        path.parent.parent.mkdir(parents=True, exist_ok=True)
        try:  # never create a key through a linked or shared directory
            ensure_directory(path.parent, mode=0o700)
        except UnsafeDirectoryError as exc:
            raise KeyringError(f"refusing to create the ledger key: {exc}") from None
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        # Never overwrite a key that appeared between the check and the write, and never leave half a key.
        write_new_file(path, pem, mode=0o600)
        return cls(key)


# ── private files ────────────────────────────────────────────────────────────

# The mode bits a private file may not have. Two rules, because the files come from two places:
# - Files bpcd writes itself, in its own data directory, as its own uid (the ledger key, the seal key, the
#   init record: all created 0600). Nobody else ever needs them: owner only, in init, `init --check` and
#   serve alike, so a check never passes a file the server refuses.
OWNER_ONLY_MODE = 0o077
# - Secret files handed in from outside (password, TOTP secret, token files). A container platform owns them
#   as another uid and shares them with bpcd through a group (0440 in a 0750 directory): group read is
#   allowed, any access for others and any group write is not.
SHARED_SECRET_MODE = 0o027
_MODE_RULES = {
    OWNER_ONLY_MODE: "only its owner may have any access (0600 or 0400; chmod 600 it)",
    SHARED_SECRET_MODE: "others may not have any access and the group may not write (0600, 0640 or 0440 are fine)",
}
MAX_KEY_FILE = 65536


class PrivateFileError(ValueError):
    """A private file that cannot be used. The message names the file and the problem, never any content.
    `missing` is True when nothing at all is at the path."""

    def __init__(self, message: str, *, missing: bool = False) -> None:
        super().__init__(message)
        self.missing = missing


def read_private_file(path: Path | str, *, what: str, max_size: int, forbidden_mode: int) -> bytes:
    """The bytes of a small private file, read so that what is checked is what is read.

    The path is opened once, without following a symbolic link at its last component and without blocking
    (a FIFO); that descriptor is checked with fstat (a regular file, at most `max_size` bytes, no mode bit in
    `forbidden_mode`: OWNER_ONLY_MODE or SHARED_SECRET_MODE) and read. Ownership is not checked.
    """
    if forbidden_mode not in _MODE_RULES:
        raise ValueError(f"forbidden_mode must be OWNER_ONLY_MODE or SHARED_SECRET_MODE, not {oct(forbidden_mode)}")
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PrivateFileError(f"the {what} file {path} is a symbolic link; give the file itself") from None
        if exc.errno == errno.ENOENT:
            raise PrivateFileError(f"the {what} file {path} is missing", missing=True) from None
        raise PrivateFileError(f"cannot read the {what} file {path}: {exc.strerror or type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PrivateFileError(f"the {what} file {path} is not a regular file")
        mode = stat.S_IMODE(st.st_mode)
        if mode & forbidden_mode:
            raise PrivateFileError(f"the {what} file {path} has permissions {oct(mode)}: {_MODE_RULES[forbidden_mode]}")
        if st.st_size > max_size:
            raise PrivateFileError(f"the {what} file {path} is over {max_size} bytes")
        chunks, size = [], 0
        while size <= max_size:
            chunk = os.read(fd, max_size + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError as exc:
        raise PrivateFileError(f"cannot read the {what} file {path}: {exc.strerror or type(exc).__name__}") from None
    finally:
        os.close(fd)
    if size > max_size:  # it grew after fstat
        raise PrivateFileError(f"the {what} file {path} is over {max_size} bytes")
    return b"".join(chunks)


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


def database_link_problem(path: Path | str) -> str | None:
    """Why the database name or its -wal/-shm/-journal is not a plain file (a link or another entry), or
    None. SQLite follows a link and puts its sidecars next to the target, so no connection may open such a
    name. `Store` and `Ledger` call this themselves before they connect: no command can skip it."""
    path = Path(path)
    for entry in (path, *(path.with_name(path.name + suffix) for suffix in ("-wal", "-shm", "-journal"))):
        try:
            st = os.lstat(entry)
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(st.st_mode):
            return f"{entry} is not a regular file (a symbolic link or another entry); remove or restore it"
    return None


def create_private_database(path: Path | str) -> bool:
    """Create an empty database file at `path`, mode 0600 whatever the umask, unless something is at its
    name (O_EXCL: a link, even a dangling one, is never followed). True if it was created.

    SQLite creates a database file 0644 (less the umask) and gives each -wal, -shm and -journal it creates
    beside it, at any time and from any connection, the mode of the database file. So a database created
    here keeps every sidecar 0600 too. An empty file is an empty SQLite database."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    except FileExistsError:
        return False
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return True


def open_private_output(path: Path | str) -> int:
    """A descriptor for writing `path`, a file bpcd writes where the operator tells it (an auditor bundle, a
    population), mode 0600 whatever the umask. An existing file is made 0600 before it is truncated, so a
    file whose mode cannot be changed is refused untouched. The operator's path is followed as given."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.ftruncate(fd, 0)
    except BaseException:
        os.close(fd)
        raise
    return fd


def sync_directory(directory: Path) -> None:
    """fsync a directory, so a file just linked or renamed into it survives a power loss."""
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# ── bpcd's directories ───────────────────────────────────────────────────────

# A directory bpcd creates files beneath must be a real directory (never a symbolic link: a link would send
# everything created beneath it elsewhere), owned by bpcd's user, that the group and others cannot write
# (so nobody else can put a link, or anything, into it). Checked with lstat, never following the last
# component; checking each directory from the data directory down means no other user can swap one later.
DIRECTORY_FORBIDDEN_MODE = 0o022
# The data directory itself is stricter: no group or other bit at all, read and traverse included. It holds
# the credential store (password hashes, raw TOTP seeds) and the keys, and an install from before bpcd created
# its databases 0600 has them at SQLite's 0644: only an owner-only directory keeps another user from them.
DATA_DIRECTORY_FORBIDDEN_MODE = 0o077


class UnsafeDirectoryError(ValueError):
    """A directory bpcd would use is a link, not a directory, another user's, or writable by others."""


def data_directory_problem(path: Path | str) -> str | None:
    """Why `path` cannot be bpcd's data directory (the resolved target, when the operator's setting is a
    link), or None (also when nothing is there): directory_problem, and no group or other bit at all."""
    return directory_problem(path, data_directory=True)


def directory_problem(path: Path | str, *, data_directory: bool = False) -> str | None:
    """Why `path` cannot be one of bpcd's directories, or None (also when nothing is there).
    With `data_directory`, the rule for the data directory itself (data_directory_problem)."""
    path = Path(path)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return (f"{path} is a symbolic link; bpcd's directories must be real directories (put the directory "
                "itself there; only the data directory may be a link, and it is resolved at start)")
    if not stat.S_ISDIR(st.st_mode):
        return f"{path} is not a directory; remove or restore it"
    if st.st_uid != os.geteuid():
        return f"{path} belongs to uid {st.st_uid}, not to bpcd's user (uid {os.geteuid()}); chown it"
    mode = stat.S_IMODE(st.st_mode)
    if data_directory and mode & DATA_DIRECTORY_FORBIDDEN_MODE:
        return (f"{path} has permissions {oct(mode)}: the data directory holds the credential store and the keys, "
                f"so only its owner may have any access (chmod 700 {path})")
    if mode & DIRECTORY_FORBIDDEN_MODE:
        return f"{path} has permissions {oct(mode)}: only its owner may write to it (chmod go-w it)"
    return None


def _set_new_directory_mode(path: Path, mode: int) -> None:
    """Give a directory bpcd has just created exactly `mode`, through a descriptor opened without following a
    link (os.mkdir applied the umask). Whatever is there otherwise is left for directory_problem to judge."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return
    try:
        if os.fstat(fd).st_uid == os.geteuid():
            os.fchmod(fd, mode)
    finally:
        os.close(fd)


def ensure_directory(path: Path | str, *, mode: int = 0o700) -> Path:
    """Create the directory `path` (its parent must exist) unless something is at its name, then require
    it to pass directory_problem. os.mkdir never follows a link at `path`; a directory it creates gets exactly
    `mode`, whatever the umask. One that was there keeps its mode."""
    path = Path(path)
    with contextlib.suppress(FileExistsError):
        os.mkdir(path, mode)
        _set_new_directory_mode(path, mode)
    problem = directory_problem(path)
    if problem is None and not os.path.isdir(path):  # removed in between
        problem = f"{path} disappeared while bpcd created it"
    if problem:
        raise UnsafeDirectoryError(problem)
    return path


def ensure_directories(base: Path | str, *parts: str, mode: int = 0o700) -> Path:
    """`base`/parts[0]/parts[1]/..., each level created with ensure_directory. `base` itself must pass."""
    path = Path(base)
    problem = directory_problem(path) or (None if path.is_dir() else f"{path} is missing")
    if problem:
        raise UnsafeDirectoryError(problem)
    for part in parts:
        path = ensure_directory(path / part, mode=mode)
    return path


class UnsafeNameError(ValueError):
    """A name that would place a file outside the directory it belongs in."""


def child_path(base: Path | str, *names: str) -> Path:
    """`base`/names[0]/names[1]/... as an absolute path, refused (UnsafeNameError) unless every name is one
    plain path component (no separator, not empty, `.` or `..`) and the result lies strictly beneath `base`.
    Names come from requests and stored records (projects, document ids, file names), so none of them may
    reach a sibling or a parent. Purely lexical: links are judged where the file is opened, never followed
    here."""
    for name in names:
        if (not isinstance(name, str) or name in ("", ".", "..") or os.sep in name
                or (os.altsep is not None and os.altsep in name) or "\0" in name):
            raise UnsafeNameError(f"{name!r} is not a plain file or directory name")
    root = os.path.abspath(base)
    candidate = os.path.normpath(os.path.join(root, *names))
    if not candidate.startswith(os.path.join(root, "")):
        raise UnsafeNameError(f"{os.path.join(*names) if names else ''!r} would leave {root}")
    return Path(candidate)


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
        rec = KeyRecord(kid_for(public_key), public_key, check_ts(not_before, "not_before", stored=True))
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
            effective_at = check_ts(stmt["effective_at"], "effective_at", stored=True)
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
            revoked_at = check_ts(stmt["revoked_at"], "revoked_at", stored=True)
            issued_at = check_ts(stmt["issued_at"], "issued_at", stored=True)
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
