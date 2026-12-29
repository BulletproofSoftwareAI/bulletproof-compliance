"""Send one CI evidence record to bpcd using this GitHub Actions run's OIDC token (standard library only).

    send.py              send the record the BPC_* variables describe (action/ingest)
    send.py --kept DIR   send the records that action/ingest kept in this run (action/resend)

A server that gives no answer is tried three times. A repeat is safe: the record's key names the run, the
attempt, the job and the content, and the server stores one record per key. After the last try the step
fails or, with BPC_ON_UNREACHABLE=warn, keeps the record in a file and says that it is missing. An answer
that refuses the record, a certificate that does not check out and a setting that is refused always fail.
A mistyped host name cannot be told from an outage and counts as one.
"""

import base64
import errno
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

MAX_FILE = 5 * 1024 * 1024
TRY_TIMEOUT = 30  # seconds, for connecting and for each read
WAITS = (3.0, 7.0)  # seconds between the three tries
DOWN = {502, 503, 504, *range(520, 528), 530}  # what a proxy answers when the server behind it does not
# The Azure address that tells a GitHub-hosted runner its own region; nothing else answers there.
REGION_URL = "http://169.254.169.254/metadata/instance/compute/location?api-version=2021-02-01&format=text"


class Unreachable(Exception):
    """No answer after the last try. The text names the kind of error, never a host or an address."""


class Refused(Exception):
    """The record was not taken, and another try would not change that."""

    code = 0


def note(level: str, msg: str) -> None:
    """One annotation on one line: what a server answered must not start a workflow command of its own."""
    print(f"::{level}::{' '.join(msg.split())}")


def fail(msg: str) -> None:
    note("error", msg)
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


def _cause(exc: BaseException) -> str:
    """The kind of a connection error. Its message can hold the host or address, so it is left out."""
    reason = getattr(exc, "reason", None)
    exc = reason if isinstance(reason, BaseException) else exc
    number = getattr(exc, "errno", None)
    names = errno.errorcode
    if isinstance(exc, socket.gaierror):  # name lookups have numbers of their own
        names = {getattr(socket, n): n for n in dir(socket) if n.startswith("EAI_")}
    name = names.get(number) if isinstance(number, int) and not isinstance(exc, ssl.SSLError) else None
    return type(exc).__name__ + (f" ({name})" if name else "")


def _refusal(exc: urllib.error.HTTPError) -> Refused:
    """The text of a JSON `error`, as bpcd answers. Any other body, such as a proxy's page, can name hosts."""
    reason, stored = "", None
    try:
        out = json.loads(exc.read(100_000))
        stored, text = out.get("already_stored"), out["error"]
        reason = json.dumps({"error": text[:300]}, separators=(",", ":")) if isinstance(text, str) else ""
    except (OSError, http.client.HTTPException, ValueError, LookupError, TypeError, AttributeError):
        pass
    refused = Refused(f"HTTP {exc.code} {reason}".strip())
    refused.code, refused.already_stored = exc.code, stored
    return refused


def request(req: urllib.request.Request, what: str, tries: int = 0) -> dict:
    """The JSON object `what` answers; raises Unreachable after the last try, or Refused at once."""
    waits = [float(w) for w in os.environ["BPC_RETRY_WAITS"].split(",")] if os.environ.get("BPC_RETRY_WAITS") \
        else list(WAITS)
    if tries:
        waits = waits[:tries - 1]
    while True:
        try:
            with open_no_redirect(req, TRY_TIMEOUT, what) as resp:
                out = json.loads(resp.read())
            if not isinstance(out, dict):
                raise ValueError
            return out
        except urllib.error.HTTPError as exc:
            if exc.code not in DOWN:
                raise _refusal(exc) from None
            cause = f"HTTP {exc.code}"
        except http.client.InvalidURL:
            raise Refused("the server or project setting makes no valid URL") from None
        except (OSError, http.client.HTTPException) as exc:  # URLError and timeouts are OSErrors
            if isinstance(getattr(exc, "reason", exc), ssl.SSLCertVerificationError):
                raise Refused("its certificate does not check out, so nothing was sent") from None
            cause = _cause(exc)
        except ValueError:
            raise Refused("its answer is not the expected JSON, so check the server setting") from None
        if not waits:
            raise Unreachable(f"{what}: {cause}")
        print(f"no answer from {what}: {cause}; trying again")
        time.sleep(waits.pop(0))


def oidc_token(server: str) -> str:
    req_url, req_token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not req_url or not req_token:
        fail("no OIDC token available: add `permissions: id-token: write` to this job")
    sep = "&" if "?" in req_url else "?"
    out = request(urllib.request.Request(f"{req_url}{sep}audience={urllib.parse.quote(server, safe='')}",
                                         headers={"Authorization": f"Bearer {req_token}"}),
                  "the GitHub OIDC token endpoint")
    if not isinstance(out.get("value"), str):
        raise Refused("the GitHub OIDC token endpoint gave no token")
    print(f"::add-mask::{out['value']}")
    return out["value"]


def post(server: str, jwt: str, body: dict, tries: int = 0) -> dict:
    """bpcd's answer to `body`, once it says that it stored the record."""
    project = urllib.parse.quote(os.environ["BPC_PROJECT"], safe="")
    out = request(urllib.request.Request(f"{server}/v1/projects/{project}/records", data=json.dumps(body).encode(),
                                         method="POST", headers={"Authorization": f"Bearer {jwt}",
                                                                 "Content-Type": "application/json"}), "bpcd", tries)
    try:
        rec = out["record"]
        print(f"recorded {rec['type']} as {rec['project']}#{rec['seq']} ({rec['assurance']}), hash {rec['hash']}")
        out["receipt"]
    except (LookupError, TypeError):
        raise Refused("its answer names no stored record, so check the server setting") from None
    return out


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


def origin() -> dict:
    """What a kept record belongs to. A later send for anything else would file it in the wrong place."""
    return {"project": os.environ["BPC_PROJECT"], "repository": os.environ.get("GITHUB_REPOSITORY"),
            "run_id": os.environ.get("GITHUB_RUN_ID"), "sha": os.environ.get("GITHUB_SHA")}


def keep(body: dict, utc: str, cause: str) -> None:
    """Write everything a later send needs, and the step outputs that name the file."""
    raw = json.dumps({"bpc_unsent": 1, "origin": origin(),
                      "failure": {"utc": utc, "error": cause, "tries": len(WAITS) + 1, "runner_region": region()},
                      "record": {**body, "client_ts": utc}}, indent=1).encode()
    digest = hashlib.sha256(raw).hexdigest()
    folder = Path(os.environ.get("RUNNER_TEMP", ".")) / "bpc-unsent"
    folder.mkdir(exist_ok=True)
    path = folder / f"{digest[:16]}.json"
    path.write_bytes(raw)
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"kept={digest}\nkept-file={path}\nartifact=bpc-unsent-{digest[:16]}\n")


def missing(count: int) -> str:
    return "1 evidence record is missing" if count == 1 else f"{count} evidence records are missing"


def downloaded(folder: str) -> list:
    """(SHA-256, content) of every .json below `folder`. Both are None for what cannot be read, a folder that
    cannot be opened or is a link included; the content is None for what is no JSON. Any job can upload such a file."""
    paths, out = [], []
    if os.path.lexists(folder):
        for root, dirs, files in os.walk(folder, onerror=lambda exc: out.append((None, None))):
            paths += [Path(root, name) for name in dirs + files if name.endswith(".json")]
            out += [(None, None) for name in dirs if not name.endswith(".json") and Path(root, name).is_symlink()]
    for path in sorted(paths):
        digest = doc = None
        try:
            if path.is_file():  # reading a pipe or a device could never end
                raw = path.read_bytes()
                digest = hashlib.sha256(raw).hexdigest()
                doc = json.loads(raw)
                json.dumps(doc)  # what is nested too deeply to be sent is no record either
        except (OSError, ValueError, RecursionError):
            doc = None
        out.append((digest, doc))
    return out


def nothing_listed(folder: str) -> None:
    """`kept` is empty: right when nothing was kept, but a mistyped output name is empty too. Sends nothing.

    A record counts for its run alone, so that a wrong project setting cannot hide it."""
    run, found, other = origin(), set(), 0
    for digest, doc in downloaded(folder):
        try:
            of = doc["origin"]
            ours = (of["repository"], of["run_id"]) == (run["repository"], run["run_id"])
        except (LookupError, TypeError):
            ours = False
        if ours:
            found.add(digest)
        else:
            other += 1
    if other:
        note("warning", f"{other} downloaded file{'s are' if other > 1 else ' is'} not a kept record of this run, "
                        "or cannot be read")
    if found:
        were = "1 kept record of this run was" if len(found) == 1 else f"{len(found)} kept records of this run were"
        fail(f"{were} found that `kept` does not list: it is empty. Nothing was sent. Check the names of the outputs "
             "passed to `kept`; a record that an earlier attempt of this run kept is counted too")
    print("nothing to send: `kept` is empty and no kept record of this run was found")


def kept_records(folder: str) -> tuple:
    """({sha256: record}, [problem]) of the kept records to send: those BPC_KEPT lists, or `all` of them. Each problem is
    one record that cannot be sent."""
    wanted = os.environ.get("BPC_KEPT", "").split()
    if wanted != ["all"] and not all(re.fullmatch(r"[0-9a-f]{64}", h) for h in wanted):
        fail("kept must be `all`, or the SHA-256 of each kept record from the `kept` output of action/ingest")
    records, problems, named, here = {}, [], set(), origin()
    for digest, doc in downloaded(folder):
        if wanted != ["all"] and digest not in wanted:
            continue
        if digest is None:
            problems.append("a downloaded file cannot be read, so it is not a record to send")
            continue
        try:
            if doc["origin"] != here:
                raise ValueError
            records[digest] = dict(doc["record"])
        except (ValueError, LookupError, TypeError):
            records.pop(digest, None)
            named.add(digest)
            problems.append(f"kept record {digest[:16]} is not a record of this run, commit and project")
    if wanted != ["all"]:
        problems += [f"kept record {h[:16]} is not among the downloaded files, or was changed"
                     for h in dict.fromkeys(wanted) if h not in records and h not in named]
    return dict(sorted(records.items(), key=lambda kv: str(kv[1].get("client_ts")))), problems  # oldest first


def send_kept(folder: str) -> None:
    warn_only = mode() == "warn"
    server = server_url()
    if not os.environ.get("BPC_KEPT", "").split():
        nothing_listed(folder)
        return
    records, problems = kept_records(folder)
    total = len(records) + len(problems)
    if not records and not problems:
        print("no kept record was found: none was kept in this run, or its artifact has expired or was deleted")
        return
    done, down, jwt = 0, "", ""
    try:
        jwt = oidc_token(server) if records else ""
    except Unreachable as exc:
        down = str(exc)
    except Refused as exc:
        fail(f"no kept record was sent: {exc}")
    for digest, record in records.items() if jwt else ():
        try:
            post(server, jwt, record, tries=1 if down else 0)  # still ask for each one: some may be there already
            done += 1
        except Refused as exc:
            # 409: another request used this key. Only the server can tell whether that was this evidence, sent by
            # this run; a server up to 0.4.1 does not say.
            if exc.code == 409 and exc.already_stored is True:
                print(f"kept record {digest[:16]}: the server already has it")
                done += 1
            elif exc.code == 409:
                key = str(record.get("idempotency_key"))[:128]
                problems.append(f"kept record {digest[:16]} is not on the server as it was kept: the record there with its key, "
                                f"{key}, has other content or another time, or gives no time"
                                if exc.already_stored is False else
                                f"kept record {digest[:16]} may not be on the server: a record there has its key, {key}, but "
                                "the answer does not say whether it is this one, as servers up to 0.4.1 do not. Look for "
                                "the key in an export of the ledger, or update the server and run this job again")
            else:
                problems.append(f"bpcd did not take kept record {digest[:16]}: {exc}")
        except Unreachable as exc:
            down = str(exc)
    print(f"{done} of {total} kept records are on the server")
    for problem in problems:
        note("error", problem)
    if down:
        run, job, repo = (os.environ.get(f"GITHUB_{n}") for n in ("RUN_ID", "JOB", "REPOSITORY"))
        note("warning" if warn_only else "error",
             f"{missing(total - done)} on the server. No answer from {down}. Send later, within 30 days of this run, "
             f"with: gh run rerun -R {repo} --job \"$(gh run view {run} -R {repo} --json jobs "
             f"--jq '.jobs[] | select(.name == \"{job}\") | .databaseId')\"")
    if problems or (down and not warn_only):
        sys.exit(1)


def record() -> dict:
    """The request body the BPC_* variables describe."""
    body = {
        "type": os.environ["BPC_TYPE"],
        "attrs": {"name": os.environ["BPC_NAME"][:120], "status": os.environ.get("BPC_STATUS", "recorded")[:40]},
    }
    path = os.environ.get("BPC_FILE", "")
    if path:
        try:
            data = Path(path).read_bytes()
        except OSError as exc:
            fail(f"cannot read the result file {path}: {type(exc).__name__}")
        if len(data) > MAX_FILE:
            fail(f"{path} is over 5 MiB")
        body["payload_b64"] = base64.b64encode(data).decode("ascii")
        body["attrs"]["file"] = Path(path).name
    # The fingerprint keeps two results apart that share a job id and a name, as the legs of a matrix do.
    print_of = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:24]
    run = f"gha:{os.environ.get('GITHUB_RUN_ID')}:{os.environ.get('GITHUB_RUN_ATTEMPT')}"
    key = f"{run}:{os.environ.get('GITHUB_JOB')}:{os.environ['BPC_NAME']}:{os.environ['BPC_TYPE']}:{print_of}"
    if len(key) > 128:  # the server's limit
        key = f"{run}:{hashlib.sha256(key.encode()).hexdigest()}"
    return {**body, "idempotency_key": key}


def main() -> None:
    warn_only = mode() == "warn"
    server = server_url()
    body = record()
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    try:
        out = post(server, oidc_token(server), body)
    except Refused as exc:
        fail(f"bpcd refused the evidence: {exc}")
    except Unreachable as exc:
        what = f"{missing(1)} on the server ({body['type']}, {body['attrs']['name']}): no answer in 3 tries from {exc}"
        if not warn_only:
            fail(what)
        keep(body, started, str(exc))
        note("warning", f"{what}. It is kept as a build artifact; action/resend sends it from this run.")
        return
    receipt_file = os.environ.get("RUNNER_TEMP", ".") + "/bpc-receipt.json"
    Path(receipt_file).write_text(json.dumps(out["receipt"]))
    print(f"receipt saved to {receipt_file}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--kept":
        send_kept(sys.argv[2])
    else:
        main()
