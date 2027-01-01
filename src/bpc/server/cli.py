"""bpcd: set up and run the central compliance server.

    bpcd init --data-dir DIR --origin ORIGIN --org NAME --public-url URL --admin-email EMAIL
              [--admin-password-file FILE --totp-secret-file FILE [--totp-secret-encoding base32|base64url]]
              [--no-timestamping] [--summary-token-file FILE]
    bpcd init --data-dir DIR --check   exit 0 only if the setup is finished
    bpcd project add ID --name NAME [--repo owner/name ...] [--exist-ok]
    bpcd project ci-policy ID [--ref PATTERN ...] [--workflow PATTERN ...] [--forget-repository-ids]
                                   show or set which refs and workflows may send ci_verified evidence
    bpcd token mint PROJECT --label LABEL
    bpcd token register PROJECT --label LABEL --token-file FILE   register a bpci_ token from a file
    bpcd token generate --out FILE [--kind ingest|summary] [--if-missing]
                                   write a new token to a new 0600 file (no --data-dir)
    bpcd user add EMAIL --role ROLE [--role ROLE ...]
    bpcd sync                      run the GitHub sync once
    bpcd issue PROJECT REPO PR     issue an AI provenance record
    bpcd report conformance PROJECT FRAMEWORK      issue a framework conformance report (e.g. nist-ssdf-1.1)
    bpcd report change-pack PROJECT --from TS --to TS   issue the SOC 2 CC8.1 change-management pack
    bpcd report sbom PROJECT REPO SHA              issue the SBOM/VEX bundle for one commit
    bpcd report poam|overview|agents PROJECT       issue the POA&M, compliance overview or agent inventory
    bpcd report ai-bom PROJECT [--from TS --to TS] issue the AI-BOM (CycloneDX)
    bpcd hold list [PROJECT] | place PROJECT SEQ --holder H --reason R | release PROJECT SEQ --holder H
    bpcd retention run [--dry-run] erase payloads older than retention_days (held ones are kept)
    bpcd controls status PROJECT | export DIR   control results; OSCAL catalog + framework mappings
    bpcd population PROJECT CONTROL --from TS --to TS [--out FILE]   every item a control applied to
    bpcd sample PROJECT CONTROL --from TS --to TS --size N [--seed HEX]   draw and record a sample
    bpcd export DEST.tar [--project P ...] [--with-documents] [--no-payloads]   auditor bundle for `bpc verify`
    bpcd serve [--host H] [--port P]

Passwords are read from the terminal or from a file, never from arguments. Every command
takes --data-dir (default $BPCD_DATA_DIR).
"""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import os
import sqlite3
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from ..controls.laws import LawError

try:  # a broken law file stops this command, by name; a law never silently goes missing
    from ..controls import frameworks  # noqa: F401
except LawError as exc:
    raise SystemExit(f"bpcd: {exc}") from None

from ..core.ledger import LedgerError
from ..docs.base import DocumentError
from ..docs.agents import issue_agent_inventory
from ..docs.aibom import issue_ai_bom
from ..docs.issue import issue_ai_provenance, issue_change_pack, issue_conformance
from ..docs.overview import issue_overview
from ..docs.poam import issue_poam
from ..docs.sbom import issue_sbom_bundle
from ..docs.pdf import macos_library_env, renderer_problem
from .auth import INGEST_TOKEN_PREFIX, SUMMARY_TOKEN_PREFIX, hash_password, new_totp_secret, totp_uri, verify_totp
from .config import CONFIG_NAME, ConfigError, ServerConfig, SingleProcessError
from .frame import FRAME_ANCESTORS, FrameError, FrameSettings, normalise_base_path, read_identity_key_file
from .retention import run_retention
from .secretfile import (TOTP_ENCODINGS, SecretFileError, read_password_file, read_token_file, read_totp_secret_file,
                         write_token_file)
from .setup import (INIT_RECORD_NAME, MIN_PASSWORD, InitRequest, SetupError, binding_problem, credential_differences,
                    finished_setup_differences, interrupted_admin_exists, read_init_record, remove_leftovers,
                    remember_established_ledger, run_init, settle_databases, setup_problems)
from .store import ROLES, Store, StoreError
PDF_COMMANDS = frozenset({"serve", "issue", "report"})
TOKEN_KINDS = {"ingest": INGEST_TOKEN_PREFIX, "summary": SUMMARY_TOKEN_PREFIX}
_REEXEC_GUARD = "BPCD_REEXECED"


class CliError(Exception):
    pass


def init_server(cfg: ServerConfig, *, admin_email: str, password: str, totp_secret: bytes | None,
                renew_credentials: bool = False) -> None:
    """Create the data directory, keys, seal and first admin, or finish a setup that was interrupted
    (see bpc.server.setup). Refuses to touch a finished setup."""
    try:
        run_init(InitRequest(cfg, admin_email, password, totp_secret, renew_credentials))
    except SetupError as exc:
        raise CliError(str(exc)) from None


def _password(prompt: str = "Password") -> str:
    first = getpass.getpass(f"{prompt} (at least {MIN_PASSWORD} characters, typing is hidden): ")
    if getpass.getpass("Repeat it: ") != first:
        raise CliError("the passwords did not match")
    return first


def _enrol_totp(email: str, issuer: str) -> bytes:
    secret = new_totp_secret()
    print("\nAdd this account to your authenticator app (paste the URI or its secret= value):\n")
    print(f"  {totp_uri(secret, account=email, issuer=issuer)}\n")
    for _ in range(3):
        code = input("Enter the 6-digit code your app now shows: ").strip()
        if verify_totp(secret, code, now=time.time(), last_step=None) is not None:
            return secret
        print("That code did not match; check the app's clock and try again.")
    raise CliError("authenticator enrolment failed")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="bpcd", description="Central compliance server")
    ap.add_argument("--data-dir", default=os.environ.get("BPCD_DATA_DIR"), help="data directory")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="create a new server, or finish one whose setup was interrupted")
    p.add_argument("--origin", help="ledger origin, e.g. compliance.acme.com/acme (required unless --check)")
    p.add_argument("--org", help="organisation name shown on documents (required unless --check)")
    p.add_argument("--public-url", help="https URL the server is reached at (required unless --check)")
    p.add_argument("--admin-email", help="the first admin's email (required unless --check)")
    p.add_argument("--admin-password-file", metavar="FILE",
                   help="read the admin password from FILE instead of the terminal (UTF-8, one line); "
                        "needs --totp-secret-file. A rerun on a finished setup then exits 0 without changes")
    p.add_argument("--totp-secret-file", metavar="FILE",
                   help="read the admin's authenticator secret from FILE instead of enrolling one at the terminal")
    p.add_argument("--totp-secret-encoding", choices=TOTP_ENCODINGS, default="base32",
                   help="how --totp-secret-file is encoded (default base32, as in an otpauth:// URI)")
    p.add_argument("--no-timestamping", action="store_true",
                   help="write tsa_url \"\" to bpcd.json: no RFC 3161 timestamps, so no outbound TSA requests "
                        "(for a server without internet access)")
    p.add_argument("--summary-token-file", metavar="FILE",
                   help="write summary_token_file to bpcd.json: the bpcr_ token in FILE may read GET /v1/summary "
                        "and nothing else (see `token generate --kind summary`)")
    p.add_argument("--check", action="store_true",
                   help="change nothing; exit 0 if the setup in --data-dir is finished, 1 if not")

    proj = sub.add_parser("project", help="manage projects").add_subparsers(dest="sub", required=True)
    pa = proj.add_parser("add")
    pa.add_argument("id")
    pa.add_argument("--name", required=True)
    pa.add_argument("--repo", action="append", default=[], help="GitHub owner/name (repeatable)")
    pa.add_argument("--exist-ok", action="store_true",
                    help="exit 0 if the project exists with this name and these repositories (for setups that rerun)")
    pc = proj.add_parser("ci-policy", help="show or set which refs and workflows may send ci_verified evidence")
    pc.add_argument("id")
    pc.add_argument("--ref", action="append", help="trusted ref pattern, e.g. refs/heads/main or refs/tags/v* "
                    "(repeatable; replaces the list; default refs/heads/main and refs/heads/master)")
    pc.add_argument("--workflow", action="append", help="trusted workflow pattern matched against the token's "
                    "workflow_ref and job_workflow_ref, e.g. acme/api/.github/workflows/ci.yml@refs/heads/main "
                    "(repeatable; replaces the list; default: any workflow file of the repository at the trusted ref)")
    pc.add_argument("--default-refs", action="store_true", help="go back to the default trusted refs")
    pc.add_argument("--default-workflows", action="store_true", help="go back to the default workflow rule")
    pc.add_argument("--forget-repository-ids", action="store_true",
                    help="forget the GitHub repository ids recorded for this project (after a deliberate rename, "
                         "transfer or re-creation); the next trusted token records the new id")

    tok = sub.add_parser("token", help="manage ingest tokens").add_subparsers(dest="sub", required=True)
    tm = tok.add_parser("mint")
    tm.add_argument("project")
    tm.add_argument("--label", required=True)
    tr = tok.add_parser("register", help="register an ingest token from a file for a project (only its hash is kept)")
    tr.add_argument("project")
    tr.add_argument("--label", required=True)
    tr.add_argument("--token-file", required=True, metavar="FILE", help="file holding one bpci_ token")
    tg = tok.add_parser("generate", help="write a new token to a new 0600 file, without registering it "
                                         "(needs no --data-dir)")
    tg.add_argument("--out", required=True, metavar="FILE")
    tg.add_argument("--kind", choices=sorted(TOKEN_KINDS), default="ingest",
                    help="ingest (bpci_, for `token register`) or summary (bpcr_, for --summary-token-file)")
    tg.add_argument("--if-missing", action="store_true", help="exit 0 and keep FILE if it already holds a valid token")

    usr = sub.add_parser("user", help="manage portal users").add_subparsers(dest="sub", required=True)
    ua = usr.add_parser("add")
    ua.add_argument("email")
    ua.add_argument("--role", action="append", required=True, choices=sorted(ROLES))

    sub.add_parser("sync", help="run the GitHub sync once")
    iss = sub.add_parser("issue", help="issue an AI provenance record for a pull request")
    iss.add_argument("project")
    iss.add_argument("repo")
    iss.add_argument("pr", type=int)
    rep = sub.add_parser("report", help="issue a project report").add_subparsers(dest="sub", required=True)
    rc = rep.add_parser("conformance", help="every requirement of one framework, judged from the controls")
    rc.add_argument("project")
    rc.add_argument("framework", help="framework id, e.g. nist-ssdf-1.1 (see `bpcd controls export`)")
    rp = rep.add_parser("change-pack", help="SOC 2 CC8.1 change-management pack for a period that has ended")
    rp.add_argument("project")
    rp.add_argument("--from", dest="start", required=True, help="UTC, YYYY-MM-DDTHH:MM:SS.ffffffZ (inclusive)")
    rp.add_argument("--to", dest="end", required=True, help="UTC, same form (exclusive)")
    rs = rep.add_parser("sbom", help="SBOM/VEX bundle for one commit, from CI-verified uploads")
    rs.add_argument("project")
    rs.add_argument("repo")
    rs.add_argument("sha")
    for name, helptext in (("poam", "plan of action and milestones from failing and stale controls"),
                           ("overview", "per-project compliance overview"),
                           ("agents", "AI agent identity and permission inventory")):
        rep.add_parser(name, help=helptext).add_argument("project")
    ra = rep.add_parser("ai-bom", help="AI bill of materials (CycloneDX 1.7)")
    ra.add_argument("project")
    ra.add_argument("--from", dest="start", help="optional period start, UTC (inclusive)")
    ra.add_argument("--to", dest="end", help="optional period end, UTC (exclusive)")

    hold = sub.add_parser("hold", help="legal holds on evidence payloads").add_subparsers(dest="sub", required=True)
    hl = hold.add_parser("list")
    hl.add_argument("project", nargs="?")
    for name in ("place", "release"):
        hp = hold.add_parser(name)
        hp.add_argument("project")
        hp.add_argument("seq", type=int)
        hp.add_argument("--holder", required=True, help="who holds it, e.g. litigation:case-114 or doc:<id>:v<n>")
        if name == "place":
            hp.add_argument("--reason", required=True)

    ret = sub.add_parser("retention", help="payload retention").add_subparsers(dest="sub", required=True)
    rr = ret.add_parser("run", help="erase payloads older than retention_days in bpcd.json")
    rr.add_argument("--dry-run", action="store_true", help="list what would be erased")

    ctl = sub.add_parser("controls", help="internal controls").add_subparsers(dest="sub", required=True)
    cs = ctl.add_parser("status", help="evaluate the controls for a project now")
    cs.add_argument("project")
    ce = ctl.add_parser("export", help="write the controls as an OSCAL catalog plus one mapping per framework")
    ce.add_argument("directory")

    for name, helptext in (("population", "list every item a control applied to in a period (JSON)"),
                           ("sample", "draw a reproducible sample from a control's population and record it")):
        sp = sub.add_parser(name, help=helptext)
        sp.add_argument("project")
        sp.add_argument("control")
        sp.add_argument("--from", dest="start", required=True, help="UTC, YYYY-MM-DDTHH:MM:SS.ffffffZ (inclusive)")
        sp.add_argument("--to", dest="end", required=True, help="UTC, same form (exclusive)")
        if name == "population":
            sp.add_argument("--out", help="write JSON here instead of printing it")
        else:
            sp.add_argument("--size", type=int, required=True)
            sp.add_argument("--seed", help="hex seed to repeat an earlier draw; random when omitted")

    ex = sub.add_parser("export", help="write an auditor bundle that `bpc verify` checks offline")
    ex.add_argument("dest", help="a .tar file or a directory")
    ex.add_argument("--project", action="append", help="limit to these projects (repeatable; default all)")
    ex.add_argument("--with-documents", action="store_true", help="include every issued document's files")
    ex.add_argument("--no-payloads", action="store_true", help="leave evidence payloads out")

    sv = sub.add_parser("serve", help="run the server (one process)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8740)
    sv.add_argument("--trusted-proxy", action="append", default=[], metavar="IP",
                    help="take the client address from X-Forwarded-For only on connections from this proxy "
                         "(repeatable; without it forwarded headers are ignored)")
    # Serving the portal inside another product's frame (frame.py). Never stored in bpcd.json.
    sv.add_argument("--public-url", metavar="URL",
                    help="the address browsers use in this run, overriding bpcd.json's public_url (the Origin "
                         "a portal form must come from); https, or plain http for localhost only")
    sv.add_argument("--base-path", default="", metavar="PATH",
                    help="the path prefix the reverse proxy serves the portal under and strips (e.g. /compliance)")
    sv.add_argument("--frame-ancestors", choices=FRAME_ANCESTORS, default="none",
                    help="'self' lets same-origin pages frame the portal (default: none)")
    sv.add_argument("--identity-key-file", metavar="FILE",
                    help="the identity mode: the 32-byte key (unpadded base64url) the frame signs X-Bp-Identity "
                         "with; the frame's sign-in replaces the portal's own")
    sv.add_argument("--identity-user", metavar="EMAIL",
                    help="the one admin account the identity mode signs in (goes with --identity-key-file)")
    sv.add_argument("--step-up-totp-secret-file", metavar="FILE",
                    help="the identity mode: check step-up codes against this TOTP secret (base32), read at "
                         "every step-up, instead of the account's own")

    args = ap.parse_args(argv)
    if args.cmd == "token" and args.sub == "generate":
        try:
            return _token_generate(args)
        except ValueError as exc:
            print(f"bpcd: {exc}", file=sys.stderr)
            return 1
    if not args.data_dir:
        ap.error("--data-dir is required (or set BPCD_DATA_DIR)")
    data_dir = Path(args.data_dir)
    try:
        if args.cmd == "init":
            return _init(ap, args, data_dir)
        cfg = ServerConfig.load(data_dir)
        if args.cmd in PDF_COMMANDS:
            _ensure_pdf_renderer(reexec=argv is None)
        return _run(cfg, args)
    except (CliError, ConfigError, StoreError, SingleProcessError, LedgerError, ValueError) as exc:
        print(f"bpcd: {exc}", file=sys.stderr)
        return 1
    except sqlite3.DatabaseError as exc:
        if getattr(exc, "sqlite_errorcode", None) not in (sqlite3.SQLITE_NOTADB, sqlite3.SQLITE_CORRUPT):
            raise
        print(f"bpcd: a database in {data_dir} is damaged or not an SQLite file ({exc}); nothing was replaced. "
              "Restore the data directory from a backup", file=sys.stderr)
        return 1


def _token_generate(args: argparse.Namespace) -> int:
    written = write_token_file(args.out, prefix=TOKEN_KINDS[args.kind], if_missing=args.if_missing)
    print(f"Wrote a new {args.kind} token to {args.out}" if written
          else f"{args.out} already holds a valid {args.kind} token; kept")
    return 0


def _init(ap: argparse.ArgumentParser, args: argparse.Namespace, data_dir: Path) -> int:
    if args.check:
        problems = setup_problems(data_dir)
        print(f"{data_dir}: setup complete" if not problems else f"{data_dir}: setup not complete")
        for problem in problems:
            print(f"  {problem}")
        return 1 if problems else 0
    missing = [flag for flag, value in (("--origin", args.origin), ("--org", args.org),
                                        ("--public-url", args.public_url), ("--admin-email", args.admin_email))
               if not value]
    if missing:
        ap.error(f"init needs {', '.join(missing)} (or --check)")
    if bool(args.admin_password_file) != bool(args.totp_secret_file):
        ap.error("--admin-password-file and --totp-secret-file go together")
    options: dict[str, str] = {"tsa_url": ""} if args.no_timestamping else {}
    if args.summary_token_file:
        read_token_file(args.summary_token_file, prefix=SUMMARY_TOKEN_PREFIX)  # refuse a bad file now, not at serve
        options["summary_token_file"] = str(Path(args.summary_token_file).resolve())
    cfg = ServerConfig(data_dir=data_dir, origin=args.origin, org_name=args.org,
                       public_url=args.public_url.rstrip("/"), **options)
    if args.admin_password_file:
        # Unattended: nothing is asked or shown, and a rerun is safe at any point.
        password = read_password_file(args.admin_password_file, min_length=MIN_PASSWORD)
        secret: bytes | None = read_totp_secret_file(args.totp_secret_file, encoding=args.totp_secret_encoding)
        if (data_dir / CONFIG_NAME).exists():
            return _init_finished_already(cfg, args, password, secret)
        renew = False
    else:
        if (data_dir / CONFIG_NAME).exists():
            raise CliError(f"{data_dir} is already initialised")
        if interrupted_admin_exists(cfg, args.admin_email):
            print(f"Finishing an interrupted setup: the admin {args.admin_email} and their authenticator "
                  "exist already.")
            password = getpass.getpass(f"Password of {args.admin_email} (typing is hidden): ")
            secret, renew = None, False
        else:
            # A person chose a password and enrolled an authenticator just now: before an admin exists,
            # these replace the ones an interrupted interactive run recorded (files are never replaced).
            password = _password()
            secret, renew = _enrol_totp(args.admin_email, args.org), True
    init_server(cfg, admin_email=args.admin_email, password=password, totp_secret=secret, renew_credentials=renew)
    print(f"Initialised {data_dir}. Back up {cfg.keys_dir}: it holds the ledger and seal keys.")
    return 0


def _init_finished_already(cfg: ServerConfig, args: argparse.Namespace, password: str, secret: bytes) -> int:
    """An unattended init on a finished setup: a no-op if it asks for what is there, an error naming what differs."""
    # Only what the command sets is compared: a setting edited in bpcd.json since is not a difference.
    settle_databases(cfg)  # a server killed before its checkpoint left committed changes in the WAL
    names = ["origin", "org_name", "public_url"] + (["tsa_url"] if args.no_timestamping else []) \
        + (["summary_token_file"] if args.summary_token_file else [])
    differ = finished_setup_differences(cfg, names, args.admin_email)
    # The credential files are compared with what init recorded, not with the live admin record, so a
    # password changed later does not make the unchanged first-start command fail.
    try:
        record = read_init_record(cfg.data_dir)
    except SetupError as exc:
        raise CliError(str(exc)) from None
    if record is None:
        raise CliError(f"{cfg.data_dir} has no {INIT_RECORD_NAME}, so the credential files cannot be checked "
                       "against the setup; init does not change a finished setup")
    problem = binding_problem(cfg, record)
    if problem:
        raise CliError(f"the init record {cfg.data_dir / INIT_RECORD_NAME} does not belong to this setup: "
                       f"{problem}; init does not change a finished setup")
    if str(record.get("admin_email", "")).lower() != args.admin_email.lower() and "admin_email" not in differ:
        differ.append("admin_email")
    differ += credential_differences(record, password, secret)
    if differ:
        raise CliError(f"{cfg.data_dir} is already initialised with other settings ({', '.join(differ)}); "
                       "init does not change a finished setup")
    problems = setup_problems(cfg.data_dir)
    if problems:
        raise CliError(f"{cfg.data_dir} has a bpcd.json but the setup is damaged: " + "; ".join(problems))
    remember_established_ledger(cfg)  # an install from before the store remembered its ledger
    remove_leftovers(cfg)
    print(f"{cfg.data_dir} is already initialised with these settings; nothing to do.")
    return 0


def _ensure_pdf_renderer(*, reexec: bool) -> None:
    """Fail at startup, not on the first document, if PDFs cannot be rendered.

    On macOS, re-run once through this interpreter with Homebrew's library path set:
    SIP strips DYLD_* from the /bin/sh trampoline that launched us.
    """
    problem = renderer_problem()
    if problem is None:
        return
    env = macos_library_env()
    if reexec and env is not None and not os.environ.get(_REEXEC_GUARD):
        env[_REEXEC_GUARD] = "1"
        os.execve(sys.executable, [sys.executable, "-m", "bpc.server.cli", *sys.argv[1:]], env)
    raise CliError(problem)


def serve_log_config() -> dict:
    """uvicorn's own logging configuration plus bpcd's loggers ("bpcd", e.g. bpcd.portal's sign-in outcomes,
    and "bpc") at INFO on stderr, each line with its time, level and logger. Without it uvicorn configures only
    its own loggers, so bpcd's INFO lines were dropped and its warnings came out bare."""
    import copy

    from uvicorn.config import LOGGING_CONFIG

    config = copy.deepcopy(LOGGING_CONFIG)
    config["formatters"]["bpcd"] = {"format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}
    config["handlers"]["bpcd"] = {"class": "logging.StreamHandler", "formatter": "bpcd", "stream": "ext://sys.stderr"}
    for name in ("bpcd", "bpc"):
        config["loggers"][name] = {"handlers": ["bpcd"], "level": "INFO", "propagate": False}
    return config


def _frame_settings(cfg: ServerConfig, args: argparse.Namespace) -> tuple[ServerConfig, FrameSettings]:
    """serve's frame options (frame.py), checked before anything starts; the key file is read now."""
    try:
        if args.public_url:
            url = args.public_url.rstrip("/")
            if urlsplit(url).path or urlsplit(url).query or urlsplit(url).fragment:
                raise CliError("--public-url is scheme://host[:port] only, without a path")
            cfg = dataclasses.replace(cfg, public_url=url)
        if bool(args.identity_key_file) != bool(args.identity_user):
            raise CliError("--identity-key-file and --identity-user go together")
        if args.step_up_totp_secret_file and not os.path.isabs(args.step_up_totp_secret_file):
            raise CliError("--step-up-totp-secret-file must be an absolute path")
        key = read_identity_key_file(args.identity_key_file) if args.identity_key_file else None
        frame = FrameSettings(base_path=normalise_base_path(args.base_path), frame_ancestors=args.frame_ancestors,
                              identity_key=key, identity_user=(args.identity_user or "").strip().lower(),
                              step_up_totp_file=args.step_up_totp_secret_file or "")
    except (FrameError, SecretFileError) as exc:
        raise CliError(str(exc)) from None
    return cfg, frame


def _run(cfg: ServerConfig, args: argparse.Namespace) -> int:
    if args.cmd == "serve":
        import uvicorn

        from .app import create_app, startup_problems

        cfg, frame = _frame_settings(cfg, args)
        # Refuse to start on anything `bpcd init --check` reports for these files (the same list, the same
        # loaders), before the lock is taken or any file is created.
        problems = startup_problems(cfg)
        if problems:
            raise CliError(f"{cfg.data_dir}: cannot start: " + "; ".join(problems))
        # The sign-in throttle counts failures per client address, so behind a reverse proxy the real
        # address must come from the proxy, and only from it: anyone else could forge the header.
        uvicorn.run(create_app(cfg, frame=frame), host=args.host, port=args.port, workers=1,
                    proxy_headers=bool(args.trusted_proxy), forwarded_allow_ips=args.trusted_proxy or None,
                    server_header=False, log_config=serve_log_config())
        return 0
    from .app import directory_problems

    problems = directory_problems(cfg)  # the check serve and init --check run, before anything is opened
    if problems:
        raise CliError(f"{cfg.data_dir}: " + "; ".join(problems))
    if args.cmd == "controls" and args.sub == "export":
        _export_controls(cfg, Path(args.directory))
        return 0
    if not os.path.lexists(cfg.store_db):
        # init made the store with the first admin, so on an initialised data directory a missing store is a
        # lost one (users, tokens, the ledger it remembers): refused as serve refuses it, never recreated.
        raise CliError(f"{cfg.store_db} is missing (bpcd init creates it with the first admin); restore it "
                       "from a backup")
    store = Store(cfg.store_db)
    if args.cmd == "project" and args.sub == "ci-policy":
        _ci_policy(store, args)
    elif args.cmd == "project":
        existing = store.project(args.id) if args.exist_ok else None
        if existing is not None:
            differ = [k for k, v in (("name", args.name), ("repos", sorted(args.repo))) if existing[k] != v]
            if differ:
                raise CliError(f"project {args.id!r} exists with another {' and '.join(differ)}")
            print(f"Project {args.id} exists already; unchanged")
        else:
            store.add_project(args.id, args.name, args.repo)
            print(f"Added project {args.id}")
    elif args.cmd == "token" and args.sub == "register":
        token = read_token_file(args.token_file, prefix=INGEST_TOKEN_PREFIX)
        added = store.register_ingest_token(args.project, args.label, token)
        print(f"{'Registered' if added else 'Already registered:'} the ingest token in {args.token_file} "
              f"for project {args.project}")
    elif args.cmd == "token":
        token = store.mint_ingest_token(args.project, args.label)
        print("Ingest token (shown once; store it in your secrets manager):")
        print(token)
    elif args.cmd == "user":
        password = _password(f"Password for {args.email}")
        secret = _enrol_totp(args.email, cfg.org_name)
        store.add_user(args.email, hash_password(password), secret, set(args.role))
        print(f"Added {args.email} with roles {', '.join(sorted(args.role))}")
    elif args.cmd in ("sync", "issue", "report", "hold", "retention", "controls", "population", "sample", "export"):
        from .app import open_services, run_sync_once, single_process_lock

        with single_process_lock(cfg.lock_file):
            svc = open_services(cfg)
            if args.cmd == "sync":
                if not cfg.github_token():
                    raise CliError(f"set {cfg.github_token_env} to a read-only GitHub token first")
                for rep in run_sync_once(svc):
                    print(f"{rep.repos} repo, {rep.pulls} PRs: {rep.appended} new, {rep.replayed} unchanged, "
                          f"{rep.conflicts} conflicts, {len(rep.errors)} errors")
                    for err in rep.errors:
                        print(f"  {err}")
            elif args.cmd == "hold":
                _hold(svc, args)
            elif args.cmd == "retention":
                _retention(svc, cfg, args)
            elif args.cmd == "controls":
                _controls_status(svc, args.project)
            elif args.cmd in ("population", "sample"):
                _sampling(svc, args)
            elif args.cmd == "report":
                _report(svc, cfg, args)
            elif args.cmd == "export":
                from ..core.bundle import export_bundle

                dest = export_bundle(svc.ledger, args.dest, projects=args.project,
                                     include_payloads=not args.no_payloads,
                                     docs_dir=cfg.docs_dir if args.with_documents else None,
                                     timestamps=svc.store.timestamps())
                print(f"Wrote {dest}. Verify it offline with: bpc verify {dest} --anchor <pinned anchor key>")
            else:
                doc = issue_ai_provenance(svc.ledger, signer=svc.signer, seal=svc.seal, docs_dir=cfg.docs_dir,
                                          project=args.project, repo=args.repo, pr=args.pr,
                                          org_name=cfg.org_name, issued_by="bpcd-cli")
                print(f"Issued {doc.doc_id} v{doc.version} in {doc.directory}")
                for check, state in doc.manifest["checks"].items():
                    print(f"  {check}: {state}")
            svc.ledger.close()
    return 0


def _export_controls(cfg: ServerConfig, directory: Path) -> None:
    from ..controls.engine import default_controls, load_controls
    from ..controls.frameworks import FRAMEWORKS
    from ..controls.oscal import CATALOG_FILE, controls_catalog, export_bytes, mapping_collection

    cs = load_controls(cfg.controls_file) if cfg.controls_file else default_controls()
    directory.mkdir(parents=True, exist_ok=True)
    (directory / CATALOG_FILE).write_bytes(export_bytes(controls_catalog(cs)))
    for fw in sorted(FRAMEWORKS):
        if any(m["framework"] == fw for c in cs.controls for m in c.mappings):
            (directory / f"bpc-mapping-{fw}.json").write_bytes(export_bytes(mapping_collection(cs, fw)))
    print(f"Wrote {CATALOG_FILE} and the framework mappings to {directory}")


def _ci_policy(store: Store, args: argparse.Namespace) -> None:
    from .oidc import DEFAULT_CI_REFS

    if store.project(args.id) is None:
        raise CliError(f"no project {args.id!r}")
    if (args.ref and args.default_refs) or (args.workflow and args.default_workflows):
        raise CliError("give patterns or ask for the default, not both")
    refs = [] if args.default_refs else args.ref
    workflows = [] if args.default_workflows else args.workflow
    if refs is not None or workflows is not None or args.forget_repository_ids:
        store.set_ci_policy(args.id, refs=refs, workflows=workflows,
                            forget_repository_ids=args.forget_repository_ids)
    policy = store.ci_policy(args.id)
    print(f"CI policy for {args.id}: a GitHub OIDC token is ci_verified only when all of these hold")
    print("  trusted refs:      " + (", ".join(policy["refs"]) if policy["refs"]
                                     else ", ".join(DEFAULT_CI_REFS) + " (default)"))
    print("  trusted workflows: " + (", ".join(policy["workflows"]) if policy["workflows"]
                                     else "any workflow file of the repository itself at the trusted ref (default)"))
    ids = policy["repository_ids"]
    print("  repository ids:    " + (", ".join(f"{k}={v}" for k, v in sorted(ids.items())) if ids
                                     else "none recorded yet (recorded from the first trusted token)"))


def _controls_status(svc, project: str) -> None:  # type: ignore[no-untyped-def]
    from ..controls.engine import evaluate

    if svc.store.project(project) is None:
        raise CliError(f"no project {project!r}")
    for r in evaluate(svc.ledger, project, svc.controls):
        print(f"{r.control:<12} {r.status:<13} {r.detail}")


def _sampling(svc, args: argparse.Namespace) -> None:  # type: ignore[no-untyped-def]
    import json

    from ..controls.sampling import population, record_sample

    control = svc.controls.get(args.control)
    if control is None:
        raise CliError(f"no control {args.control!r}")
    if svc.store.project(args.project) is None:
        raise CliError(f"no project {args.project!r}")
    if args.cmd == "population":
        items = population(svc.ledger, args.project, control, start=args.start, end=args.end)
        body = json.dumps({"project": args.project, "control": control.id, "period_start": args.start,
                           "period_end": args.end, "items": items}, indent=2, sort_keys=True) + "\n"
        if args.out:
            from ..core.signing import open_private_output

            with os.fdopen(open_private_output(args.out), "w", encoding="utf-8") as fh:  # 0600: it lists records
                fh.write(body)
            print(f"{len(items)} items written to {args.out}")
        else:
            print(body, end="")
        return
    try:
        seed = bytes.fromhex(args.seed) if args.seed else None
    except ValueError as exc:
        raise CliError("--seed must be hex") from exc
    rec, chosen = record_sample(svc.ledger, args.project, control, start=args.start, end=args.end, size=args.size,
                                seed=seed, drawn_by=_operator())
    a = rec["attrs"]
    print(f"Sample of {len(chosen)} from {a['population_size']} recorded as {args.project}#{rec['seq']} "
          f"(seed {a['seed']}, population sha256 {a['population_sha256'][:16]}…)")
    for key in a["selected"]:
        print(f"  {key}")


def _report(svc, cfg: ServerConfig, args: argparse.Namespace) -> None:  # type: ignore[no-untyped-def]
    project = svc.store.project(args.project)
    if project is None:
        raise CliError(f"no project {args.project!r}")
    common = {"signer": svc.signer, "seal": svc.seal, "docs_dir": cfg.docs_dir, "project": args.project,
              "org_name": cfg.org_name, "controls": svc.controls, "project_name": project["name"],
              "issued_by": _operator()}
    plain = {k: v for k, v in common.items() if k != "controls"}
    try:
        if args.sub == "conformance":
            doc = issue_conformance(svc.ledger, framework=args.framework, **common)
        elif args.sub == "change-pack":
            doc = issue_change_pack(svc.ledger, start=args.start, end=args.end, **common)
        elif args.sub == "sbom":
            doc = issue_sbom_bundle(svc.ledger, repo=args.repo, sha=args.sha, **plain)
        elif args.sub == "poam":
            doc = issue_poam(svc.ledger, **common)
        elif args.sub == "overview":
            doc = issue_overview(svc.ledger, **common)
        elif args.sub == "agents":
            doc = issue_agent_inventory(svc.ledger, store=svc.store, **plain)
        else:
            if (args.start is None) != (args.end is None):
                raise CliError("give both --from and --to, or neither")
            period = {"start": args.start, "end": args.end} if args.start else None
            doc = issue_ai_bom(svc.ledger, period=period, **plain)
    except DocumentError as exc:
        raise CliError(str(exc)) from exc
    print(f"Issued {doc.manifest['doc_type']} {doc.doc_id} v{doc.version} in {doc.directory}")
    counts: dict[str, int] = {}
    for outcome in doc.manifest["checks"].values():
        counts[outcome] = counts.get(outcome, 0) + 1
    print("  " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))


def _operator() -> str:
    return f"bpcd-cli:{getpass.getuser()}"


def _hold(svc, args: argparse.Namespace) -> None:  # type: ignore[no-untyped-def]
    if args.sub == "list":
        rows = svc.ledger.holds(args.project)
        for h in rows:
            print(f"{h['project']}#{h['seq']}  {h['holder']}  since {h['placed_ts']}  {h['reason']}")
        print(f"{len(rows)} holds")
    elif args.sub == "place":
        res = svc.ledger.place_hold(args.project, args.seq, holder=args.holder, reason=args.reason, by=_operator())
        print(f"{args.project}#{args.seq} " + ("already held by " if res is None else "now held by ") + args.holder)
    else:
        svc.ledger.release_hold(args.project, args.seq, holder=args.holder, by=_operator())
        left = [h["holder"] for h in svc.ledger.holds(args.project) if h["seq"] == args.seq]
        print(f"released {args.holder}; " + (f"still held by {', '.join(left)}" if left else "no holds remain"))


def _retention(svc, cfg: ServerConfig, args: argparse.Namespace) -> None:  # type: ignore[no-untyped-def]
    if cfg.retention_days < 1:
        raise CliError("retention_days is 0 in bpcd.json (keep everything); set it to the policy's period first")
    rep = run_retention(svc.ledger, [p["id"] for p in svc.store.projects()], days=cfg.retention_days,
                        dry_run=args.dry_run)
    verb = "would erase" if args.dry_run else "erased"
    print(f"cut-off {rep.cutoff}: {verb} {len(rep.erased)} payloads, {rep.held} kept under legal hold")
    for project, seq in rep.erased:
        print(f"  {project}#{seq}")
    for err in rep.errors:
        print(f"  error: {err}")


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
