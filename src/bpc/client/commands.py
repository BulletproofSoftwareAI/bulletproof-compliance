"""`bpc` client commands: connect a project, send evidence, gates, flush, audit receipts, hooks, witness, MCP."""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import json
import os
import sys
import urllib.parse
from datetime import date
from pathlib import Path

from .config import ClientConfigError, Connection, check_server_url, resolve, save_connection, write_repo_file
from .spool import enqueue, flush, load_receipts, pending, send_now
from .transport import TransportError, request

MAX_EVIDENCE_BYTES = 5 * 1024 * 1024


def _conn() -> Connection:
    conn = resolve()
    if conn is None:
        raise ClientConfigError("not connected: run `bpc connect <server> --project <id>` first")
    return conn


def _attrs(pairs: list[str]) -> dict[str, str]:
    out = {}
    for pair in pairs or []:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise ClientConfigError(f"--attr takes key=value, got {pair!r}")
        out[key] = value
    return out


def expiry_date(value: str) -> str:
    """An evidence expiry: the last valid day, as a real YYYY-MM-DD date."""
    try:
        if len(value) != 10:
            raise ValueError
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise ClientConfigError(f"expires must be a date as YYYY-MM-DD, got {value!r}") from None


def cmd_connect(args: argparse.Namespace) -> int:
    server = check_server_url(args.server)
    token = os.environ.get(args.token_env) if args.token_env else getpass.getpass("Ingest token (hidden): ")
    if not token or not token.startswith("bpci_"):
        raise ClientConfigError("an ingest token starts with bpci_ (mint one with `bpcd token mint`)")
    status, jwks = request("GET", f"{server}/.well-known/jwks.json")
    if status != 200 or not isinstance(jwks, dict):
        raise ClientConfigError(f"{server} did not return its signing keys (HTTP {status})")
    keys = [k["x"] for k in jwks.get("keys", []) if k.get("kty") == "OKP" and k.get("crv") == "Ed25519"]
    conn = Connection(server, args.project, token, keys)
    status, out = request("GET", f"{server}/v1/projects/{args.project}/status", token=token)
    if status != 200:
        raise ClientConfigError(f"the server refused this token for project {args.project!r} (HTTP {status})")
    path = save_connection(conn)
    print(f"Connected to {server}, project {args.project} ({out['records']} records). Saved in {path}.")
    print(f"Pinned server key {keys[0][:12]}… for checking receipts.")
    if args.repo:
        print(f"Wrote {write_repo_file(Path(args.repo), server, args.project)} (no secrets; commit it).")
    return 0


def cmd_log(args: argparse.Namespace) -> int:
    attrs = {"message": args.message[:2000], **_attrs(args.attr)}
    key = enqueue(_conn(), {"type": args.type, "actor": args.actor, "attrs": attrs})
    return _maybe_flush(args, key)


def cmd_evidence(args: argparse.Namespace) -> int:
    path = Path(args.file)
    data = path.read_bytes()
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ClientConfigError(f"{path} is over {MAX_EVIDENCE_BYTES // 1024 // 1024} MiB")
    attrs = {"name": args.name or path.name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
             **_attrs(args.attr)}
    if args.expires:
        attrs["expires"] = expiry_date(args.expires)
    key = enqueue(_conn(), {"type": "evidence", "actor": args.actor, "attrs": attrs,
                            "payload_b64": base64.b64encode(data).decode("ascii")})
    return _maybe_flush(args, key)


def cmd_collect_conductor(args: argparse.Namespace) -> int:
    from .conductor import ConductorError, collect

    try:
        attrs, payload = collect(Path(args.path))
    except ConductorError as exc:
        raise ClientConfigError(str(exc)) from None
    if len(payload) > MAX_EVIDENCE_BYTES:
        raise ClientConfigError(f"the conductor summary is over {MAX_EVIDENCE_BYTES // 1024 // 1024} MiB")
    key = enqueue(_conn(), {"type": "evidence", "attrs": attrs, "payload_b64": base64.b64encode(payload).decode("ascii")})
    print(f"Conductor: phase {attrs.get('phase', 'unknown')}, {attrs['requirements_total']} requirements "
          f"({attrs['requirements_done']} done, {attrs['requirements_other']} with an unrecognised status)")
    return _maybe_flush(args, key)


def _maybe_flush(args: argparse.Namespace, key: str) -> int:
    if getattr(args, "no_flush", False):
        print(f"Queued {key}")
        return 0
    rep = flush(_conn())
    print(f"Queued {key}; sent {rep.sent}, {rep.pending} waiting" +
          (f" (server unreachable: {rep.unreachable})" if rep.unreachable else ""))
    return 0


def cmd_gate_request(args: argparse.Namespace) -> int:
    conn = _conn()
    attrs = {"title": args.title, **_attrs(args.attr)}
    if args.pr is not None:
        attrs["pr"] = args.pr
    status, out = send_now(conn, {"type": "gate_request", "actor": args.actor, "attrs": attrs,
                                  "idempotency_key": args.idempotency_key or f"gate:{os.urandom(8).hex()}"})
    if status not in (200, 201):
        raise ClientConfigError(f"gate request refused (HTTP {status}): {out.get('error', out)}")
    print(out["gate_id"])
    return 0


def cmd_gate_status(args: argparse.Namespace) -> int:
    conn = _conn()
    status, out = request("GET", f"{conn.server}/v1/projects/{conn.project}/gates/{args.gate_id}", token=conn.token)
    if status != 200:
        raise ClientConfigError(f"HTTP {status}: {out.get('error', out) if isinstance(out, dict) else out}")
    print(json.dumps(out, indent=2) if args.json else f"{out['status']}: {out['title']}")
    return 0 if out["status"] != "rejected" else 3


def cmd_flush(args: argparse.Namespace) -> int:
    conn = resolve()
    if conn is None:
        return 0 if args.quiet else _fail("not connected")
    rep = flush(conn)
    if not args.quiet:
        print(f"sent {rep.sent}, already stored {rep.replayed}, rejected {len(rep.rejected)}, waiting {rep.pending}")
        for r in rep.rejected:
            print(f"  rejected: {r}")
        if rep.unreachable:
            print(f"  server unreachable: {rep.unreachable}")
        if rep.unverified_receipts:
            print(f"  WARNING: {rep.unverified_receipts} receipts did not verify against the pinned server key")
    return 1 if rep.unverified_receipts else 0


def cmd_status(args: argparse.Namespace) -> int:
    conn = _conn()
    print(f"server {conn.server} · project {conn.project} · {pending(conn.project)} waiting in the spool · "
          f"{len(load_receipts(conn.project))} receipts held")
    try:
        status, out = request("GET", f"{conn.server}/v1/projects/{conn.project}/status", token=conn.token)
    except TransportError as exc:
        print(f"server unreachable: {exc}")
        return 0
    if status == 200:
        cp = out["checkpoint"]
        print(f"{out['records']} records · checkpoint {cp['size'] if cp else 'none'} · "
              f"{len(out['open_gates'])} open gates · {len(out['documents'])} documents")
    return 0


CONTROL_MARK = {"satisfied": "✓", "failing": "✗", "stale": "!", "no_population": "·"}


def cmd_controls(args: argparse.Namespace) -> int:
    """Control results, and a framework's requirements; exit 1 if any control is failing."""
    conn = _conn()
    path = f"/v1/projects/{conn.project}/controls"
    if args.framework:
        path += f"?framework={urllib.parse.quote(args.framework, safe='')}"
    status, out = request("GET", conn.server + path, token=conn.token)
    if status != 200:
        return _fail(f"server answered {status}: {out.get('error') if isinstance(out, dict) else out}")
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        for c in out["controls"]:
            print(f"{CONTROL_MARK.get(c['status'], '?')} {c['control']:<12} {c['status']:<13} {c['title']}")
            if c["status"] in ("failing", "stale"):
                print(f"    {c['detail']}")
                for f in c["failing"][:5]:
                    print(f"    {f['repo']}#{f['pr']}: {', '.join(f['failed'])}")
        for fw, info in out["frameworks"].items():
            counts = ", ".join(f"{n} {s.replace('_', ' ')}" for s, n in sorted(info["counts"].items()))
            print(f"\n{info['title']} ({fw}): {counts}")
            if info.get("text_version"):
                print(f"  Text: {info['text_version']}, checked {info['checked']}. {info['notes'][0] if info['notes'] else ''}")
            for r in info.get("requirements", []):
                if r["status"] != "met":
                    print(f"  {r['status']:<12} {r['requirement']:<12} {r['text'] if r.get('duty') else r['text'][:90]}")
                if r.get("duty"):  # an entry of a law: its state never stands alone
                    print(f"      cannot show: {r['limits']}\n      stays a duty: {r['duty']}")
    return 1 if any(c["status"] == "failing" for c in out["controls"]) else 0


def cmd_audit_receipts(args: argparse.Namespace) -> int:
    from ..core.signing import b64url_decode
    from ..core.verify import verify_bundle

    conn = _conn()
    receipts = load_receipts(conn.project)
    if not receipts:
        return _fail("no receipts held for this project")
    report = verify_bundle(args.bundle, anchor_public_key=b64url_decode(conn.anchor_keys[0]), receipts=receipts,
                           allow_partial=True)
    for f in report.errors:
        print(f"ERROR   {f}")
    print(f"{'VERIFIED' if report.ok else 'FAILED'}: {len(receipts)} receipts checked against {args.bundle}")
    return 0 if report.ok else 1


def cmd_hook(args: argparse.Namespace) -> int:
    from .hooks import run

    return run(args.event, sys.stdin.read())


def cmd_witness(args: argparse.Namespace) -> int:
    from .witness import WitnessError, witness

    anchor = Path(args.anchor).read_text().strip() if Path(args.anchor).is_file() else args.anchor
    try:
        res = witness(check_server_url(args.server), origin=args.origin, anchor_keys=[anchor], state=Path(args.state))
    except WitnessError as exc:
        print(f"WITNESS FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"{res.status}: global checkpoint {res.old_size} → {res.new_size}"
          + (" (timestamp saved)" if res.timestamp_saved else ""))
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    from ..mcp_server import main as mcp_main

    mcp_main()
    return 0


def _fail(msg: str) -> int:
    print(f"bpc: {msg}", file=sys.stderr)
    return 1


def add_commands(sub: argparse._SubParsersAction) -> None:
    c = sub.add_parser("connect", help="connect this machine (and optionally a repo) to a compliance server")
    c.add_argument("server")
    c.add_argument("--project", required=True)
    c.add_argument("--token-env", help="read the ingest token from this environment variable instead of a prompt")
    c.add_argument("--repo", help="also write .bpc.json (server + project, no secrets) into this repo root")
    c.set_defaults(func=cmd_connect)

    lg = sub.add_parser("log", help="record a log entry (declared)")
    lg.add_argument("message")
    lg.add_argument("--type", default="log", choices=["log", "incident_report"])
    lg.add_argument("--actor")
    lg.add_argument("--attr", action="append", help="key=value (repeatable)")
    lg.add_argument("--no-flush", action="store_true")
    lg.set_defaults(func=cmd_log)

    ev = sub.add_parser("evidence", help="evidence files").add_subparsers(dest="ev", required=True)
    ea = ev.add_parser("add", help="attach a file as declared evidence (max 5 MiB)")
    ea.add_argument("file")
    ea.add_argument("--name")
    ea.add_argument("--expires", metavar="YYYY-MM-DD", help="last day the evidence counts (e.g. a certificate's expiry)")
    ea.add_argument("--actor")
    ea.add_argument("--attr", action="append")
    ea.add_argument("--no-flush", action="store_true")
    ea.set_defaults(func=cmd_evidence)

    co = sub.add_parser("collect", help="gather declared evidence from local tools").add_subparsers(dest="collect",
                                                                                                   required=True)
    cc = co.add_parser("conductor", help="summarise conductor-state.json and BRD-tracker.json (every requirement)")
    cc.add_argument("--path", default=".", help="project directory holding the conductor files (default: here)")
    cc.add_argument("--no-flush", action="store_true")
    cc.set_defaults(func=cmd_collect_conductor)

    g = sub.add_parser("gate", help="human approval gates").add_subparsers(dest="gate", required=True)
    gr = g.add_parser("request", help="ask for a human decision; prints the gate id")
    gr.add_argument("title")
    gr.add_argument("--pr", type=int)
    gr.add_argument("--actor")
    gr.add_argument("--attr", action="append")
    gr.add_argument("--idempotency-key")
    gr.set_defaults(func=cmd_gate_request)
    gs = g.add_parser("status", help="exit 0 open/approved, 3 rejected")
    gs.add_argument("gate_id")
    gs.add_argument("--json", action="store_true")
    gs.set_defaults(func=cmd_gate_status)

    fl = sub.add_parser("flush", help="send spooled records")
    fl.add_argument("--quiet", action="store_true")
    fl.set_defaults(func=cmd_flush)
    sub.add_parser("status", help="connection, spool and server status").set_defaults(func=cmd_status)

    ct = sub.add_parser("controls", help="internal control results and framework requirements (exit 1 if failing)")
    ct.add_argument("--framework", help="list this framework's requirements, e.g. nist-ssdf-1.1")
    ct.add_argument("--json", action="store_true")
    ct.set_defaults(func=cmd_controls)

    ar = sub.add_parser("audit-receipts", help="prove an exported bundle still holds every record you have a receipt for")
    ar.add_argument("bundle")
    ar.set_defaults(func=cmd_audit_receipts)

    hk = sub.add_parser("hook", help="Claude Code hook entry point (reads hook JSON on stdin)")
    hk.add_argument("event", choices=["session-start", "post-tool-use", "stop"])
    hk.set_defaults(func=cmd_hook)

    w = sub.add_parser("witness", help="advance an independent witness copy of the global checkpoint")
    w.add_argument("server")
    w.add_argument("--origin", required=True, help="the server's ledger origin")
    w.add_argument("--anchor", required=True, help="pinned server key (base64url) or a file holding it")
    w.add_argument("--state", required=True, help="witness state directory (commit it)")
    w.set_defaults(func=cmd_witness)

    sub.add_parser("mcp", help="run the MCP server on stdio (needs the [mcp] extra)").set_defaults(func=cmd_mcp)
