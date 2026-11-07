"""Where a project's evidence goes: server URL, project id, ingest token, pinned server key.

Connections live in ~/.config/bpc/connections.json (0600), keyed by server and
project. A repository can carry a `.bpc.json` naming its server and project
(no secrets), so hooks and the MCP server pick the right connection from the
working directory. BPC_SERVER, BPC_PROJECT and BPC_TOKEN override both, with one
rule: a BPC_TOKEN from the environment is sent only to a server the user chose,
BPC_SERVER or a server in the user's own connections file. A cloned repository
writes `.bpc.json`, so a server named only there is refused for an environment
token, and the error names both hosts. To trust a repository's server, set
BPC_SERVER to it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from ..core.urls import is_secure_server_url

REPO_FILE = ".bpc.json"


class ClientConfigError(ValueError):
    pass


def config_dir() -> Path:
    return Path(os.environ.get("BPC_CONFIG_DIR") or Path.home() / ".config" / "bpc")


def state_dir() -> Path:
    return Path(os.environ.get("BPC_STATE_DIR") or Path.home() / ".local" / "state" / "bpc")


def check_server_url(url: str) -> str:
    url = url.rstrip("/")
    if not is_secure_server_url(url):
        raise ClientConfigError("the server URL must be https:// (plain http only for localhost)")
    return url


class Connection:
    """A plain class, not a dataclass: hooks import this and dataclasses costs ~35 ms of startup."""

    __slots__ = ("server", "project", "token", "anchor_keys")

    def __init__(self, server: str, project: str, token: str, anchor_keys: list[str]) -> None:
        self.server = server
        self.project = project
        self.token = token
        self.anchor_keys = anchor_keys  # base64url Ed25519 keys pinned at connect time (receipts must verify)

    @property
    def key(self) -> str:
        return f"{self.server}|{self.project}"

    def to_dict(self) -> dict:
        return {"server": self.server, "project": self.project, "token": self.token,
                "anchor_keys": list(self.anchor_keys)}

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Connection) and self.to_dict() == other.to_dict()

    def __repr__(self) -> str:  # never the token
        return f"Connection(server={self.server!r}, project={self.project!r})"


def _connections_file() -> Path:
    return config_dir() / "connections.json"


def _load_all() -> dict[str, dict]:
    path = _connections_file()
    if not path.exists():
        return {}
    if path.stat().st_mode & 0o077:
        raise ClientConfigError(f"{path} is readable by other users; chmod 600 it")
    return json.loads(path.read_text())


def save_connection(conn: Connection, *, default: bool = True) -> Path:
    data = _load_all()
    data[conn.key] = conn.to_dict()
    if default:
        data["default"] = conn.key
    d = config_dir()
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = _connections_file()
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)
    return path


def find_repo_file(start: Path | None = None) -> Path | None:
    here = (start or Path.cwd()).resolve()
    for d in (here, *here.parents):
        candidate = d / REPO_FILE
        if candidate.is_file():
            return candidate
    return None


def write_repo_file(root: Path, server: str, project: str) -> Path:
    path = root / REPO_FILE
    path.write_text(json.dumps({"server": server, "project": project}, indent=2) + "\n")
    return path


def _same_server(a: str, b: str) -> bool:
    """Same scheme, host, port and path; the case of the host and a trailing slash do not matter."""
    def key(url: str) -> tuple:
        parts = urlsplit(url.rstrip("/"))
        scheme = parts.scheme.lower()
        return (scheme, parts.hostname, parts.port or {"https": 443, "http": 80}.get(scheme), parts.path)
    try:
        return key(a) == key(b)
    except ValueError:
        return False


def _host(url: str) -> str:
    try:
        return urlsplit(url).netloc or url
    except ValueError:
        return url


def _check_env_token_server(server: str, repo_file: Path, data: dict[str, dict]) -> None:
    """Refuse to pair an environment token with a server that only the repository named."""
    stored = [v for k, v in data.items()
              if k != "default" and isinstance(v, dict) and isinstance(v.get("server"), str)]
    if any(_same_server(server, v["server"]) for v in stored):
        return
    default = data.get(data["default"]) if isinstance(data.get("default"), str) else None
    mine = sorted({_host(v["server"]) for v in ([default] if isinstance(default, dict) else stored)})
    raise ClientConfigError(
        f"{repo_file} names the server {_host(server)}, but BPC_TOKEN comes from the environment and "
        f"your own configuration names {', '.join(mine) if mine else 'no server'} (BPC_SERVER is not set). "
        "bpc sends an environment token only to a server you chose, never to one named only by "
        f"repository content. If you trust {_host(server)}, set BPC_SERVER={server}; otherwise unset BPC_TOKEN."
    )


def resolve(cwd: Path | None = None) -> Connection | None:
    """The connection for this working directory, or None if bpc is not set up here."""
    env_server, env_project, env_token = (os.environ.get(k) for k in ("BPC_SERVER", "BPC_PROJECT", "BPC_TOKEN"))
    data = _load_all()
    server = project = None
    repo_file = find_repo_file(cwd)
    if repo_file:
        try:
            repo = json.loads(repo_file.read_text())
            server, project = repo.get("server"), repo.get("project")
        except (ValueError, AttributeError) as exc:
            raise ClientConfigError(f"{repo_file} is not valid JSON") from exc
    elif data.get("default") in data:
        stored = data[data["default"]]
        server, project = stored["server"], stored["project"]
    server = env_server or server
    project = env_project or project
    if not server or not project:
        return None
    if not isinstance(server, str) or not isinstance(project, str):
        raise ClientConfigError(f"{repo_file or _connections_file()}: server and project must be strings")
    server = check_server_url(server)  # also a .bpc.json server: a cloned repository chooses that one
    if env_token and not env_server and repo_file:
        # The server came from .bpc.json, which a cloned repository writes: an env token must not follow it.
        _check_env_token_server(server, repo_file, data)
    stored = data.get(f"{server.rstrip('/')}|{project}")
    token = env_token or (stored or {}).get("token")
    if not token:
        return None
    return Connection(server.rstrip("/"), project, token, (stored or {}).get("anchor_keys", []))
