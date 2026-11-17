"""The organisation seal: an ECDSA P-256 key and X.509 certificate that sign PDFs.

PDF readers verify PAdES signatures with X.509, not with the ledger's Ed25519
key, so documents get their own seal. `bpcd init` creates a self-signed seal
certificate; an organisation that has one from a CA (or an internal PKI)
replaces keys/seal.crt and keys/seal-p256.pem with it.
"""

from __future__ import annotations

import datetime as dt
import os
import stat
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..core.signing import (MAX_KEY_FILE, OWNER_ONLY_MODE, PrivateFileError, UnsafeDirectoryError, ensure_directory,
                            read_private_file, write_new_file)

SEAL_YEARS = 5


class SealError(ValueError):
    pass


def create_seal(key_path: Path, cert_path: Path, *, org_name: str) -> None:
    """Create a seal key (0600, never overwritten) and a self-signed certificate."""
    if key_path.exists() or cert_path.exists():
        raise SealError(f"refusing to overwrite an existing seal in {key_path.parent}")
    ensure_seal(key_path, cert_path, org_name=org_name)


def ensure_seal(key_path: Path, cert_path: Path, *, org_name: str) -> None:
    """Create the seal, or finish one that an interrupted `bpcd init` started. Never replaces a key.

    A key without its certificate (the run stopped between the two files) gets its self-signed
    certificate. A key and certificate that exist are kept if they belong together. A certificate
    without its key is refused: that is not a state init leaves behind. A key that is there is read
    with load_seal_key (one descriptor, never through a symlink).
    """
    key_there = os.path.lexists(key_path)  # a symlink counts as there, and is then refused by load_seal_key
    cert_there = os.path.lexists(cert_path)  # anything there (a dangling link, a FIFO) is judged, never replaced
    if cert_there and not key_there:
        raise SealError(f"refusing to use {cert_path}: its key {key_path.name} is missing")
    key_path.parent.parent.mkdir(parents=True, exist_ok=True)
    try:  # never write the seal through a linked or shared directory
        ensure_directory(key_path.parent, mode=0o700)
    except UnsafeDirectoryError as exc:
        raise SealError(f"refusing to write the seal: {exc}") from None
    if key_there:
        key = load_seal_key(key_path)
        if cert_there:
            if not seal_matches(key, load_certificate(cert_path)):
                raise SealError(f"{cert_path} does not certify the key in {key_path.name}")
            return
    else:
        key = ec.generate_private_key(ec.SECP256R1())
        write_new_file(key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()), mode=0o600)
    write_new_file(cert_path, _self_signed(key, org_name).public_bytes(serialization.Encoding.PEM), mode=0o644)


def seal_matches(key: ec.EllipticCurvePrivateKey, cert: x509.Certificate) -> bool:
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    return (cert.public_key().public_bytes(serialization.Encoding.DER, spki)
            == key.public_key().public_bytes(serialization.Encoding.DER, spki))


def _self_signed(key: ec.EllipticCurvePrivateKey, org_name: str) -> x509.Certificate:
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_name[:64]),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{org_name[:40]} compliance document seal"),
    ])
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    return (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365 * SEAL_YEARS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION,
                                              x509.ObjectIdentifier("1.2.840.113583.1.1.5")]),  # Adobe PDF signing
                       critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )


def read_seal_key(key_path: Path) -> bytes:
    """The seal key's bytes, read with read_private_file: opened once without following a symlink, checked
    with fstat (a regular file, bounded, owner only: bpcd creates it 0600 as its own uid) and read from that
    descriptor. `bpcd init`, `init --check` and serve's seal_pdf all read the key here, so they accept and
    refuse the same keys with the same message."""
    try:
        return read_private_file(key_path, what="seal key", max_size=MAX_KEY_FILE, forbidden_mode=OWNER_ONLY_MODE)
    except PrivateFileError as exc:
        raise SealError(str(exc)) from None


def load_seal_key(key_path: Path) -> ec.EllipticCurvePrivateKey:
    """The seal key that `bpcd init` resumes with and `init --check` checks (see read_seal_key)."""
    data = read_seal_key(key_path)
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        raise SealError(f"{key_path} does not hold an unencrypted PEM private key") from None
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise SealError(f"{key_path} does not hold an EC private key")
    return key


def check_key_permissions(key_path: Path) -> None:
    """Refuse a seal key that read_seal_key would refuse (same rule, same message)."""
    read_seal_key(key_path)


def load_certificate(cert_path: Path) -> x509.Certificate:
    """The seal certificate. It is public, so a symbolic link to it is followed (an organisation may link in
    a CA-issued one); but it is opened without blocking and must be a regular file on that descriptor, so a
    FIFO or a directory there is refused, naming it, in init, `init --check` and serve alike."""
    try:
        fd = os.open(cert_path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        why = exc.strerror or type(exc).__name__
        raise SealError(f"cannot read the seal certificate {cert_path}: {why}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SealError(f"the seal certificate {cert_path} is not a regular file (a directory, FIFO or another "
                            "entry); restore it")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_KEY_FILE + 1)
    except OSError as exc:
        why = exc.strerror or type(exc).__name__
        raise SealError(f"cannot read the seal certificate {cert_path}: {why}") from None
    finally:
        os.close(fd)
    if len(data) > MAX_KEY_FILE:
        raise SealError(f"the seal certificate {cert_path} is over {MAX_KEY_FILE} bytes")
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError:
        raise SealError(f"{cert_path} does not hold a PEM certificate") from None
