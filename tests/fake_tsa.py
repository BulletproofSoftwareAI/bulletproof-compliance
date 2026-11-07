"""A local RFC 3161 TSA for tests: pyHanko's DummyTimeStamper with a throwaway RSA certificate."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from asn1crypto import keys as akeys
from asn1crypto import x509 as ax509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class FakeTsa:
    def __init__(self) -> None:
        from pyhanko.sign.timestamps import DummyTimeStamper

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test TSA")])
        now = dt.datetime.now(dt.UTC)
        self.cert = (
            x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .add_extension(x509.KeyUsage(True, True, False, False, False, False, False, False, False), critical=True)
            .sign(key, hashes.SHA256())
        )
        der_key = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())
        self.stamper = DummyTimeStamper(ax509.Certificate.load(self.cert.public_bytes(serialization.Encoding.DER)),
                                        akeys.PrivateKeyInfo.load(der_key))
        self.calls = 0
        self.fail = False

    async def async_timestamp(self, digest: bytes, md_algorithm: str):  # type: ignore[no-untyped-def]
        self.calls += 1
        if self.fail:
            raise ConnectionError("TSA down")
        return await self.stamper.async_timestamp(digest, md_algorithm)

    def write_cert(self, path: Path) -> Path:
        path.write_bytes(self.cert.public_bytes(serialization.Encoding.PEM))
        return path
