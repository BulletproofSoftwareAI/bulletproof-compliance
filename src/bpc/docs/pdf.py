"""HTML → PDF with WeasyPrint, then a PAdES seal with pyHanko.

The renderer fetches nothing: documents are built from our own templates with
inline CSS, so any URL WeasyPrint tries to load (an <img> smuggled in through a
PR title, say) is an attack and stops the render.
"""

from __future__ import annotations

import io
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from .seal import read_seal_key

# Where Homebrew puts Pango. macOS finds it only through DYLD_FALLBACK_LIBRARY_PATH,
# and System Integrity Protection strips DYLD_* from anything started via /bin/sh
# (which is how venv entry-point scripts with long paths launch Python).
HOMEBREW_LIB_DIRS = ("/opt/homebrew/lib", "/usr/local/lib")
_DYLD = "DYLD_FALLBACK_LIBRARY_PATH"


class PdfError(RuntimeError):
    pass


def renderer_problem() -> str | None:
    """None if WeasyPrint can load its system libraries, otherwise what to fix."""
    try:
        import weasyprint  # noqa: F401
    except OSError as exc:
        return (f"the PDF renderer cannot load Pango ({str(exc).splitlines()[0][:160]}). Install it with "
                "`brew install pango` (macOS) or `apt install libpango-1.0-0 libpangoft2-1.0-0` (Debian/Ubuntu).")
    return None


def macos_library_env(environ: dict[str, str] | None = None, *, platform: str = sys.platform,
                      lib_dirs: tuple[str, ...] = HOMEBREW_LIB_DIRS) -> dict[str, str] | None:
    """An environment that lets Python find Homebrew's Pango on macOS, or None if it would not help."""
    env = dict(os.environ if environ is None else environ)
    if platform != "darwin" or env.get(_DYLD):
        return None
    found = [d for d in lib_dirs if Path(d, "libpango-1.0.dylib").exists() or Path(d, "libpango-1.0.0.dylib").exists()]
    if not found:
        return None
    env[_DYLD] = ":".join(found)
    return env


def _deny_all_fetcher():  # type: ignore[no-untyped-def]
    from weasyprint.urls import URLFetcher

    class DenyAll(URLFetcher):
        def __init__(self) -> None:
            super().__init__(fail_on_errors=True, allowed_protocols=())

        def fetch(self, url, headers=None):  # type: ignore[no-untyped-def]
            raise PdfError(f"document tried to load an external resource: {url[:120]!r}")

    return DenyAll()


def render_pdf(html: str) -> bytes:
    import weasyprint

    try:
        doc = weasyprint.HTML(string=html, base_url=None, url_fetcher=_deny_all_fetcher())
        return doc.write_pdf()
    except weasyprint.urls.FatalURLFetchingError as exc:
        raise PdfError(str(exc.__cause__ or exc)) from exc


def seal_pdf(pdf: bytes, *, key_path: Path, cert_path: Path, reason: str, signer_name: str,
             location: str = "") -> bytes:
    """Apply a PAdES baseline (B-B) signature with the org seal."""
    from pyhanko.keys import load_cert_from_pemder, load_private_key_from_pemder_data
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    # The key is checked and read through one descriptor (read_seal_key: no symlink, owner only), the same
    # reader `bpcd init --check` uses, and pyhanko signs with those bytes: it never opens the key path itself.
    key_bytes = read_seal_key(key_path)
    try:
        signer = signers.SimpleSigner(signing_cert=load_cert_from_pemder(str(cert_path)),
                                      signing_key=load_private_key_from_pemder_data(key_bytes, passphrase=None),
                                      cert_registry=SimpleCertificateStore())  # as SimpleSigner.load builds it
    except (OSError, ValueError, TypeError):
        raise PdfError("could not load the seal key and certificate") from None
    meta = signers.PdfSignatureMetadata(
        field_name="BPCSeal", md_algorithm="sha256", reason=reason[:200], name=signer_name[:100],
        location=location[:100] or None, subfilter=fields.SigSeedSubFilter.PADES,
    )
    out = io.BytesIO()
    signers.sign_pdf(IncrementalPdfFileWriter(io.BytesIO(pdf)), meta, signer=signer, output=out)
    return out.getvalue()


@dataclass(frozen=True)
class SealStatus:
    intact: bool
    valid: bool
    trusted: bool
    coverage: str
    signer_subject: str
    reason: str | None

    @property
    def ok(self) -> bool:
        return self.intact and self.valid and self.trusted and self.coverage == "ENTIRE_FILE"


def validate_seal(pdf: bytes, *, cert_path: Path) -> SealStatus:
    """Check the seal against a trusted seal certificate (pyHanko's validator)."""
    from pyhanko.keys import load_cert_from_pemder
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko_certvalidator import ValidationContext

    root = load_cert_from_pemder(str(cert_path))
    reader = PdfFileReader(io.BytesIO(pdf))
    sigs = reader.embedded_signatures
    if len(sigs) != 1:
        raise PdfError(f"expected exactly one signature, found {len(sigs)}")
    status = validate_pdf_signature(sigs[0], ValidationContext(trust_roots=[root]))
    return SealStatus(
        intact=status.intact, valid=status.valid, trusted=status.trusted,
        coverage=status.coverage.name, signer_subject=status.signing_cert.subject.human_friendly,
        reason=sigs[0].sig_object.get("/Reason"),
    )
