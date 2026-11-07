"""Send one CI evidence record to bpcd using this GitHub Actions run's OIDC token (standard library only)."""

import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

MAX_FILE = 5 * 1024 * 1024


def fail(msg: str) -> None:
    print(f"::error::{msg}")
    sys.exit(1)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect, as the client does (src/bpc/client/transport.py).

    The stdlib default handler copies the Authorization header to the new request, for any http or
    https target (https to http included), so a redirect would send the token to another host.
    """

    def redirect_request(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def open_no_redirect(req: urllib.request.Request, timeout: float, what: str):  # type: ignore[no-untyped-def]
    """Open `req`; a 3xx answer is a failure, and the token it carries is never sent again."""
    try:
        return _opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            fail(f"{what} answered HTTP {exc.code}, a redirect; redirects are refused so the token is not sent "
                 "to another URL. Set the URL the redirect points to, if you trust it.")
        raise


def server_url_ok(url: str) -> bool:
    """https to any host, plain http only to this machine; the same check as src/bpc/core/urls.py.

    Compared after parsing, not as a prefix: http://localhost.evil.example and http://localhost@evil.example
    reach another host. Kept standalone because the Action runs without bpc installed.
    """
    try:
        parts = urllib.parse.urlsplit(url)
        parts.port  # noqa: B018 - raises ValueError on a malformed port
    except ValueError:
        return False
    if not parts.hostname or parts.username is not None or parts.password is not None:
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and parts.hostname in {"127.0.0.1", "localhost", "::1"}


def main() -> None:
    server = os.environ["BPC_SERVER"].rstrip("/")
    if not server_url_ok(server):
        fail("server must be https:// (plain http only for localhost)")
    req_url, req_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not req_url or not req_token:
        fail("no OIDC token available: add `permissions: id-token: write` to this job")
    sep = "&" if "?" in req_url else "?"
    oidc_req = urllib.request.Request(f"{req_url}{sep}audience={urllib.parse.quote(server, safe='')}",
                                      headers={"Authorization": f"Bearer {req_token}"})
    with open_no_redirect(oidc_req, 20, "the GitHub OIDC token endpoint") as resp:
        jwt = json.loads(resp.read())["value"]
    print(f"::add-mask::{jwt}")

    body = {
        "type": os.environ["BPC_TYPE"],
        "idempotency_key": f"gha:{os.environ.get('GITHUB_RUN_ID')}:{os.environ.get('GITHUB_RUN_ATTEMPT')}:"
                           f"{os.environ.get('GITHUB_JOB')}:{os.environ['BPC_NAME']}:{os.environ['BPC_TYPE']}",
        "attrs": {"name": os.environ["BPC_NAME"][:120], "status": os.environ.get("BPC_STATUS", "recorded")[:40]},
    }
    path = os.environ.get("BPC_FILE", "")
    if path:
        data = Path(path).read_bytes()
        if len(data) > MAX_FILE:
            fail(f"{path} is over 5 MiB")
        body["payload_b64"] = base64.b64encode(data).decode("ascii")
        body["attrs"]["file"] = Path(path).name
    req = urllib.request.Request(f"{server}/v1/projects/{os.environ['BPC_PROJECT']}/records",
                                 data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {jwt}", "Content-Type": "application/json"})
    try:
        with open_no_redirect(req, 30, "bpcd") as resp:
            out = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        fail(f"bpcd refused the evidence: HTTP {exc.code} {exc.read()[:300].decode('utf-8', 'replace')}")
    rec = out["record"]
    print(f"recorded {rec['type']} as {rec['project']}#{rec['seq']} ({rec['assurance']}), hash {rec['hash']}")
    receipt_file = os.environ.get("RUNNER_TEMP", ".") + "/bpc-receipt.json"
    Path(receipt_file).write_text(json.dumps(out["receipt"]))
    print(f"receipt saved to {receipt_file}")


if __name__ == "__main__":
    main()
