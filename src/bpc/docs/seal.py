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

SEAL_YEARS = 5


class SealError(ValueError):
    pass


def create_seal(key_path: Path, cert_path: Path, *, org_name: str) -> None:
    """Create a seal key (0600, never overwritten) and a self-signed certificate."""
    if key_path.exists() or cert_path.exists():
        raise SealError(f"refusing to overwrite an existing seal in {key_path.parent}")
    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org_name[:64]),
        x509.NameAttribute(NameOID.COMMON_NAME, f"{org_name[:40]} compliance document seal"),
    ])
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    cert = (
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
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pem)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def check_key_permissions(key_path: Path) -> None:
    mode = stat.S_IMODE(os.stat(key_path).st_mode)
    if mode & 0o077:
        raise SealError(f"refusing to use {key_path}: permissions {oct(mode)} allow group/other access")


def load_certificate(cert_path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(cert_path.read_bytes())
