"""bpcd configuration: one JSON file in the data directory, no secrets in it.

Secrets live in files under keys/ (0600) or arrive through the environment
(the GitHub token is read from the variable named by github_token_env, which
the deployment fills from your secret manager).
"""

from __future__ import annotations

import errno
import json
import os
import stat
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from ..core.signing import replace_file
from ..core.urls import is_secure_server_url

CONFIG_NAME = "bpcd.json"


class ConfigError(ValueError):
    pass


class SingleProcessError(RuntimeError):
    """Another bpcd process already owns this data directory."""


@dataclass
class ServerConfig:
    data_dir: Path
    origin: str
    org_name: str
    public_url: str
    oidc_audience: str = ""
    github_api: str = "https://api.github.com"
    github_token_env: str = "BPC_GITHUB_TOKEN"
    checkpoint_interval_s: int = 60
    sync_interval_s: int = 300
    cookie_secure: bool = True
    session_hours: int = 12
    max_body_bytes: int = 10 * 1024 * 1024
    # Ingest token bucket per credential: sustained records per minute and the burst on top. 0 turns it off.
    ingest_rate_per_min: int = 600
    ingest_burst: int = 200
    # RFC 3161 Time Stamping Authority for global checkpoints; "" turns timestamping off. It must be https,
    # which rules out DigiCert (its RFC 3161 service is http only).
    tsa_url: str = "https://timestamp.sectigo.com"
    # Evidence payloads older than this are erased (records and hashes stay; held payloads are kept).
    # 0 keeps every payload: the retention period is the organisation's policy, so there is no default.
    retention_days: int = 0
    retention_interval_s: int = 86400
    # Internal controls (JSON, see src/bpc/controls/controls.json); "" uses the packaged default set.
    controls_file: str = ""
    # A file holding the bpcr_ token that may read GET /v1/summary and nothing else; "" turns it off.
    # Read when the server starts; only its SHA-256 is kept in memory.
    summary_token_file: str = ""
    # GET /v1/summary is computed at most once per this many seconds and by one request at a time;
    # 0 computes it on every request (still one at a time).
    summary_cache_seconds: int = 30

    def __post_init__(self) -> None:
        # Resolved once, here: the data directory may be a link the operator set up (to a volume, say), and
        # from now on its target is the root. Nothing beneath it may be a link (app.directory_problems).
        self.data_dir = Path(os.path.realpath(self.data_dir))
        if not self.oidc_audience:
            self.oidc_audience = self.public_url
        if not is_secure_server_url(self.public_url):
            raise ConfigError("public_url must be https:// (plain http only for localhost)")

    # ── paths ────────────────────────────────────────────────────────────────

    @property
    def ledger_db(self) -> Path:
        return self.data_dir / "ledger.sqlite"

    @property
    def blob_dir(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def store_db(self) -> Path:
        return self.data_dir / "server.sqlite"

    @property
    def keys_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def ledger_key(self) -> Path:
        return self.keys_dir / "ledger-ed25519.pem"

    @property
    def seal_key(self) -> Path:
        return self.keys_dir / "seal-p256.pem"

    @property
    def seal_cert(self) -> Path:
        return self.keys_dir / "seal.crt"

    @property
    def docs_dir(self) -> Path:
        return self.data_dir / "documents"

    @property
    def lock_file(self) -> Path:
        return self.data_dir / "bpcd.lock"

    def github_token(self) -> str | None:
        return os.environ.get(self.github_token_env) or None

    # ── persistence ──────────────────────────────────────────────────────────

    def settings(self) -> dict[str, object]:
        """Every setting as bpcd.json holds it."""
        return {k: v for k, v in asdict(self).items() if k != "data_dir"}

    def save(self) -> Path:
        """Write bpcd.json atomically: a crash leaves the old file or the new one, never half of one."""
        self.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.data_dir / CONFIG_NAME
        replace_file(path, (json.dumps(self.settings(), indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o644)
        return path

    @classmethod
    def load(cls, data_dir: Path | str) -> ServerConfig:
        path = Path(data_dir) / CONFIG_NAME
        body = json.loads(_read_settings(path, data_dir))
        known = {f.name for f in fields(cls)} - {"data_dir"}
        unknown = set(body) - known
        if unknown:
            raise ConfigError(f"unknown settings in {path}: {sorted(unknown)}")
        return cls(data_dir=Path(data_dir), **body)


MAX_CONFIG = 1024 * 1024  # bpcd.json is about 1 KiB


def _read_settings(path: Path, data_dir: Path | str) -> str:
    """bpcd.json's text, read through one descriptor opened without following a link (save() replaces the
    name: a link would make the settings live in someone else's file) and without blocking (a FIFO), and
    only if that descriptor is a regular file: a directory, FIFO or socket there is refused, naming it."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise ConfigError(f"no {CONFIG_NAME} in {data_dir}; run `bpcd init` first") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigError(f"{path} is a symbolic link; give the file itself") from None
        raise ConfigError(f"cannot read {path}: {exc.strerror or type(exc).__name__}") from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ConfigError(f"{path} is not a regular file (a directory, FIFO or another entry); "
                              f"restore {CONFIG_NAME} from a backup")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(MAX_CONFIG + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror or type(exc).__name__}") from None
    finally:
        os.close(fd)
    if len(raw) > MAX_CONFIG:
        raise ConfigError(f"{path} is over {MAX_CONFIG} bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError(f"{path} is not UTF-8 text") from None
