import pytest

from bpc.core.ledger import Ledger
from bpc.core.signing import generate_signer

ORIGIN = "bpc.test/acme"


@pytest.fixture(autouse=True)
def _private_client_dirs(tmp_path, monkeypatch):
    """No test may read or write the real ~/.config/bpc or ~/.local/state/bpc."""
    monkeypatch.setenv("BPC_CONFIG_DIR", str(tmp_path / "client-config"))
    monkeypatch.setenv("BPC_STATE_DIR", str(tmp_path / "client-state"))


@pytest.fixture
def signer():
    return generate_signer()


@pytest.fixture
def ledger(tmp_path, signer):
    return Ledger(tmp_path / "ledger.sqlite", tmp_path / "blobs", signer=signer, origin=ORIGIN)
