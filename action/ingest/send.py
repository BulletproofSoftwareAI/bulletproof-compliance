"""Send one CI evidence record to bpcd using this GitHub Actions run's OIDC token (standard library only).

    send.py              send the record the BPC_* variables describe (action/ingest)
    send.py --kept DIR   send the records an earlier job of this run kept in DIR (action/resend)

A server that cannot be reached is tried three times. A repeat is safe: the server answers a record it
already has, sent by the same run attempt, with the stored one and adds nothing. After the last try the
step fails or, with BPC_ON_UNREACHABLE=warn, keeps the record in a file and says that it is missing. An
answer that refuses the record, and a certificate that does not check out, always fail.
"""

import base64
import errno
import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

MAX_FILE = 5 * 1024 * 1024
TRY_TIMEOUT = 15  # seconds, for connecting and for each read
WAITS = (3.0, 7.0)  # seconds between the three tries
DOWN = {502, 503, 504}  # what a proxy answers when the server behind it does not
# The Azure address that tells a GitHub-hosted runner its own region; nothing else answers there.
REGION_URL = "http://169.254.169.254/metadata/instance/compute/location?api-version=2021-02-01&format=text"


class Unreachable(Exception):
    """bpcd gave no answer. The text names the kind of error, never a host or an address."""


class Refused(Exception):
    """bpcd answered, and did not take the record."""

    def __init__(self, code: int, detail: str) -> None:
        super().__init__(f"HTTP {code} {detail}")
        self.code = code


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


def mode() -> str:
    value = os.environ.get("BPC_ON_UNREACHABLE") or "fail"
    if value not in ("fail", "warn"):
        fail("on-unreachable must be fail or warn")
    return value


def server_url() -> str:
    server = os.environ["BPC_SERVER"].rstrip("/")
    if not server_url_ok(server):
        fail("server must be https:// (plain http only for localhost)")
    return server


def oidc_token(server: str) -> str:
    req_url, req_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not req_url or not req_token:
        fail("no OIDC token available: add `permissions: id-token: write` to this job")
    sep = "&" if "?" in req_url else "?"
    oidc_req = urllib.request.Request(f"{req_url}{sep}audience={urllib.parse.quote(server, safe='')}",
                                      headers={"Authorization": f"Bearer {req_token}"})
    with open_no_redirect(oidc_req, 20, "the GitHub OIDC token endpoint") as resp:
        jwt = json.loads(resp.read())["value"]
    print(f"::add-mask::{jwt}")
    return jwt


def _cause(exc: BaseException) -> str:
    """The kind of a connection error. Its message can hold the host or address, so it is left out."""
    reason = getattr(exc, "reason", None)
    exc = reason if isinstance(reason, BaseException) else exc
    if isinstance(exc, ssl.SSLCertVerificationError):
        fail("bpcd's certificate does not check out, so nothing was sent")
    number = getattr(exc, "errno", None)
    name = errno.errorcode.get(number) if isinstance(number, int) and not isinstance(exc, ssl.SSLError) else None
    return type(exc).__name__ + (f" ({name})" if name else "")


def post(server: str, jwt: str, body: dict) -> dict:
    """bpcd's answer to `body`; raises Unreachable after the last try, or Refused at once."""
    req = urllib.request.Request(f"{server}/v1/projects/{os.environ['BPC_PROJECT']}/records",
                                 data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {jwt}", "Content-Type": "application/json"})
    waits = [float(w) for w in os.environ["BPC_RETRY_WAITS"].split(",")] if os.environ.get("BPC_RETRY_WAITS") \
        else list(WAITS)
    while True:
        try:
            with open_no_redirect(req, TRY_TIMEOUT, "bpcd") as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            if exc.code not in DOWN:
                raise Refused(exc.code, exc.read()[:300].decode("utf-8", "replace")) from exc
            cause = f"HTTP {exc.code}"
        except (OSError, http.client.HTTPException) as exc:  # URLError and timeouts are OSErrors
            cause = _cause(exc)
        except ValueError:
            fail("bpcd's answer is not JSON, so the record may be missing: check the server URL")
        if not waits:
            raise Unreachable(cause)
        print(f"bpcd not reached: {cause}; trying again")
        time.sleep(waits.pop(0))


def region() -> str:
    """The runner's cloud region, or "unknown"."""
    url = os.environ.get("BPC_REGION_URL", REGION_URL)
    if not url:
        return "unknown"
    try:
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(url, headers={"Metadata": "true"}), timeout=2) as resp:
            name = resp.read(100).decode("ascii").strip().strip('"')
    except (OSError, http.client.HTTPException, ValueError):
        return "unknown"
    return name if re.fullmatch(r"[a-z0-9]{2,40}", name) else "unknown"


def output(name: str, value: str) -> None:
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def keep(body: dict, utc: str, cause: str) -> None:
    """Write everything a later send needs, and the outputs that let a later job trust the file."""
    raw = json.dumps({"bpc_unsent": 1,
                      "failure": {"utc": utc, "error": cause, "tries": len(WAITS) + 1, "runner_region": region()},
                      "record": {**body, "client_ts": utc}}, indent=1).encode()
    digest = hashlib.sha256(raw).hexdigest()
    folder = Path(os.environ.get("RUNNER_TEMP", ".")) / "bpc-unsent"
    folder.mkdir(exist_ok=True)
    path = folder / f"{digest[:16]}.json"
    path.write_bytes(raw)
    output("kept", digest)
    output("kept-file", str(path))
    output("artifact", f"bpc-unsent-{digest[:16]}")


def print_recorded(out: dict) -> None:
    rec = out["record"]
    print(f"recorded {rec['type']} as {rec['project']}#{rec['seq']} ({rec['assurance']}), hash {rec['hash']}")


def missing(count: int) -> str:
    return "1 evidence record is not on the server" if count == 1 else f"{count} evidence records are not on the server"


def send_kept(folder: str) -> None:
    """Send the kept records whose SHA-256 a job of this run passed on; any other file is ignored."""
    warn_only = mode() == "warn"
    server = server_url()
    hashes = list(dict.fromkeys(os.environ.get("BPC_KEPT", "").split()))
    if not hashes or not all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes):
        fail("kept must list the SHA-256 of each kept record, from the `kept` output of action/ingest")
    files = {}
    for path in Path(folder).rglob("*.json"):
        raw = path.read_bytes()
        files[hashlib.sha256(raw).hexdigest()] = raw
    jwt = oidc_token(server)
    done, problems, down = 0, [], ""
    for h in hashes:
        if h not in files:
            problems.append(f"kept record {h[:16]} is not among the downloaded files, or was changed")
        elif not down:
            try:
                print_recorded(post(server, jwt, json.loads(files[h])["record"]))
                done += 1
            except Refused as exc:
                if exc.code == 409:  # the key names this run, attempt, job, name and type
                    print(f"kept record {h[:16]}: the server already has a record under this key")
                    done += 1
                else:
                    problems.append(f"bpcd refused kept record {h[:16]}: {exc}")
            except Unreachable as exc:
                down = str(exc)
    print(f"{done} of {len(hashes)} kept records are on the server")
    for problem in problems:
        print(f"::error::{problem}")
    if down:
        run, job = os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_JOB")
        repo = os.environ.get("GITHUB_REPOSITORY")
        print(f"::{'warning' if warn_only else 'error'}::{missing(len(hashes) - done)}: bpcd could not be reached "
              f"({down}). Send them later, within 30 days of this run, with: "
              f"gh run rerun -R {repo} --job \"$(gh run view {run} -R {repo} --json jobs "
              f"--jq '.jobs[] | select(.name == \"{job}\") | .databaseId')\"")
    if problems or (down and not warn_only):
        sys.exit(1)


def main() -> None:
    warn_only = mode() == "warn"
    server = server_url()
    jwt = oidc_token(server)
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
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    try:
        out = post(server, jwt, body)
    except Refused as exc:
        fail(f"bpcd refused the evidence: {exc}")
    except Unreachable as exc:
        what = f"{missing(1)} ({body['type']}, {body['attrs']['name']}): bpcd could not be reached in 3 tries ({exc})"
        if not warn_only:
            fail(what)
        keep(body, started, str(exc))
        print(f"::warning::{what}. It is kept as a build artifact; action/resend sends it from this run.")
        return
    print_recorded(out)
    receipt_file = os.environ.get("RUNNER_TEMP", ".") + "/bpc-receipt.json"
    Path(receipt_file).write_text(json.dumps(out["receipt"]))
    print(f"receipt saved to {receipt_file}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--kept":
        send_kept(sys.argv[2])
    else:
        main()
