"""Serving the portal inside a frame (frame.py): the path prefix, framing headers, and the identity mode.

The proxy in front strips the prefix. Here StripPrefix plays that proxy, so the test client asks for
"/compliance/gates" as a browser would (and its cookie jar applies the cookies' Path the same way),
while bpcd sees "/gates". Every link, form, redirect and cookie bpcd emits must carry the prefix.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import re
import secrets
import time
import uuid
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from bpc.server.app import create_app
from bpc.server.auth import hash_password, new_totp_secret, totp_at
from bpc.server.cli import init_server
from bpc.server.config import ConfigError, ServerConfig
from bpc.server.frame import (CLOCK_SKEW_S, MAX_LIFETIME_S, FrameError, FrameSettings, identity_mac,
                              normalise_base_path, read_identity_key_file, verify_identity)
from bpc.server.headers import headers
from bpc.server.secretfile import SecretFileError
from bpc.server.store import Store

from .conftest import PASSWORD, PUBLIC_URL, REPO, Clock

BASE = "/compliance"
ADMIN = "admin@acme.test"
SERVER_SRC = Path(__file__).resolve().parents[2] / "src" / "bpc" / "server"
TEMPLATES = Path(__file__).resolve().parents[2] / "src" / "bpc" / "portal" / "templates"


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def contract_mac(key: bytes, exp: int, subject: str, audience: str = "compliance") -> bytes:
    """The MAC exactly as the frame's sign-in computes it (the contract with the installer), written
    out here rather than taken from bpcd, so a change to bpcd's message fails these tests."""
    return hmac.new(key, f"bp-identity/v1\n{audience}\n{exp}\n{subject}".encode("utf-8"), hashlib.sha256).digest()


def assertion(key: bytes, subject: str = ADMIN, *, exp: int) -> str:
    return f"v1.{exp}.{b64u(subject.encode())}.{b64u(contract_mac(key, exp, subject))}"


class StripPrefix:
    """The reverse proxy's `handle_path /compliance/*`: only paths under the prefix pass, without it."""

    def __init__(self, app, prefix: str) -> None:  # type: ignore[no-untyped-def]
        self.app, self.prefix = app, prefix

    async def __call__(self, scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] == "http" and self.prefix:
            path = scope["path"]
            if not path.startswith(self.prefix + "/"):
                await send({"type": "http.response.start", "status": 404, "headers": []})
                await send({"type": "http.response.body", "body": b"outside the prefix"})
                return
            inner = path[len(self.prefix):]
            scope = {**scope, "path": inner, "raw_path": inner.encode("latin-1")}
        await self.app(scope, receive, send)


class Framed:
    def __init__(self, app, client: TestClient, clock: Clock, key: bytes | None, secrets_: dict[str, bytes],  # type: ignore[no-untyped-def]
                 base: str) -> None:
        self.app, self.client, self.clock, self.key, self.secrets, self.base = app, client, clock, key, secrets_, base

    @property
    def svc(self):
        return self.app.state.svc

    def fresh(self) -> TestClient:
        """A second browser: its own cookie jar."""
        return TestClient(StripPrefix(self.app, self.base), base_url=PUBLIC_URL + self.base)

    def hdr(self, subject: str = ADMIN, *, ttl: int = MAX_LIFETIME_S, key: bytes | None = None) -> dict[str, str]:
        return {"X-Bp-Identity": assertion(key or self.key, subject, exp=int(self.clock.t) + ttl)}

    def code(self, secret: bytes) -> str:
        return totp_at(secret, int(self.clock.t))

    def next_step(self) -> None:
        self.clock.t += 30


@contextlib.contextmanager
def framed_server(tmp_path, monkeypatch, *, identity: bool = True, base: str = BASE, ancestors: str = "self",
                  user: str = ADMIN, step_up_file: str = ""):
    clock = Clock()
    monkeypatch.setattr("bpc.server.auth.time", clock)
    monkeypatch.setattr("bpc.server.frame.time", clock)
    cfg = ServerConfig(data_dir=tmp_path / "bpcd", origin="bpcd.test/acme", org_name="Acme Ltd",
                       public_url=PUBLIC_URL, checkpoint_interval_s=0, sync_interval_s=0, tsa_url="")
    admin_secret = new_totp_secret()
    init_server(cfg, admin_email=ADMIN, password=PASSWORD, totp_secret=admin_secret)
    store = Store(cfg.store_db)
    store.add_project("api", "Payments API", [REPO])
    dev_secret = new_totp_secret()
    store.add_user("dev@acme.test", hash_password(PASSWORD), dev_secret, {"developer"})
    token = store.mint_ingest_token("api", "laptop")
    key = secrets.token_bytes(32) if identity else None
    frame = FrameSettings(base_path=base, frame_ancestors=ancestors, identity_key=key,
                          identity_user=user if identity else "", step_up_totp_file=step_up_file)
    app = create_app(cfg, run_jobs=False, frame=frame)
    with TestClient(StripPrefix(app, base), base_url=PUBLIC_URL + base) as client:
        srv = Framed(app, client, clock, key, {ADMIN: admin_secret, "dev@acme.test": dev_secret}, base)
        srv.token = token
        yield srv


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: list[tuple[str, str]] = []

    def handle_starttag(self, tag, attrs):  # type: ignore[no-untyped-def]
        for name, value in attrs:
            if name in ("href", "action", "src") and value is not None:
                self.found.append((name, value))


def links(html: str, *, gets_only: bool = False) -> list[str]:
    """Every href, action and src; with gets_only, the ones a browser follows with a GET (not form actions)."""
    p = _Links()
    p.feed(html)
    return [v for k, v in p.found if not (gets_only and k == "action")]


def csrf_of(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def open_gate(srv: Framed) -> str:
    r = srv.client.post("/v1/projects/api/records", headers={"Authorization": f"Bearer {srv.token}"},
                        json={"type": "gate_request", "idempotency_key": uuid.uuid4().hex, "actor": "dev@acme.test",
                              "attrs": {"title": "Ship payments v2", "repo": REPO, "pr": 7}})
    assert r.status_code == 201, r.text
    return r.json()["gate_id"]


# ── the path prefix ──────────────────────────────────────────────────────────


@pytest.mark.parametrize("value, want", [("", ""), ("/", ""), ("/compliance", "/compliance"),
                                         ("/compliance/", "/compliance"), ("/a/b-c.d~e_f", "/a/b-c.d~e_f")])
def test_base_paths_are_normalised(value, want):
    assert normalise_base_path(value) == want


@pytest.mark.parametrize("value", ["compliance", "/a//b", "/a/../b", "/./a", "/a b", "/a?b", "/a#b", "/é", "//"])
def test_unsafe_base_paths_are_refused(value):
    with pytest.raises(FrameError):
        normalise_base_path(value)


def test_no_template_link_or_redirect_skips_the_prefix():
    """A static guard: every root-relative link in a template goes through {{ base }}, and every redirect
    in the portal goes through go(), so a page added later cannot leave the frame's path."""
    for t in TEMPLATES.glob("*.html"):
        assert not re.search(r'(href|action|src)\s*=\s*["\']/', t.read_text()), t.name
    for src in SERVER_SRC.glob("portal*.py"):
        assert "RedirectResponse(" not in src.read_text(), src.name


def test_password_sign_in_under_a_prefix_emits_prefixed_redirects_links_and_cookies(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch, identity=False) as srv:
        c = srv.client
        r = c.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == f"{BASE}/login"
        page = c.get("/login")
        assert all(u.startswith(f"{BASE}/") for u in links(page.text)), links(page.text)
        assert "Path=/compliance/" in page.headers["set-cookie"]
        srv.next_step()
        r = c.post("/login", data={"email": ADMIN, "password": PASSWORD, "totp": srv.code(srv.secrets[ADMIN]),
                                   "csrf": csrf_of(page.text)}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == f"{BASE}/"
        cookies = r.headers.get_list("set-cookie")
        session = [h for h in cookies if h.startswith("bpc_session=")]
        assert len(session) == 1 and "Path=/compliance/" in session[0] and "HttpOnly" in session[0]
        assert any(h.startswith("bpc_login=") and "Path=/compliance/" in h for h in cookies)  # deleted on its path
        home = c.get("/")
        assert home.status_code == 200 and "Sign out" in home.text
        r = c.post("/logout", data={"csrf": csrf_of(home.text)}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == f"{BASE}/login"
        assert any(h.startswith("bpc_session=") and "Path=/compliance/" in h for h in r.headers.get_list("set-cookie"))


def test_every_page_reachable_from_the_overview_links_only_under_the_prefix(tmp_path, monkeypatch):
    """Walks every same-site GET link from the overview (as the identity mode's admin), requesting each
    with the prefix stripped as the proxy does. Every page answers, and links only under the prefix."""
    with framed_server(tmp_path, monkeypatch) as srv:
        open_gate(srv)
        seen, todo = set(), [f"{BASE}/"]
        while todo and len(seen) < 60:
            url = todo.pop()
            if url in seen:
                continue
            seen.add(url)
            r = srv.client.get(PUBLIC_URL + url, headers=srv.hdr(), follow_redirects=False)
            assert r.status_code == 200, (url, r.status_code)
            if not r.headers["content-type"].startswith("text/html"):
                continue
            for u in links(r.text):
                assert u.startswith(f"{BASE}/") or u.startswith("#"), (url, u)
            for u in links(r.text, gets_only=True):
                if u.startswith(f"{BASE}/") and "/files/" not in u:
                    todo.append(u.split("#")[0])
        assert {f"{BASE}/", f"{BASE}/gates", f"{BASE}/policies", f"{BASE}/projects/api"} <= seen
        assert f"{BASE}/static/portal.css" in seen


def test_a_form_redirect_from_a_portal_module_keeps_the_prefix(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        gid = open_gate(srv)
        page = srv.client.get(f"/gates/{gid}", headers=srv.hdr())
        srv.next_step()
        r = srv.client.post(f"/gates/{gid}/decide", headers=srv.hdr(), follow_redirects=False,
                            data={"decision": "approved", "reason": "Reviewed", "csrf": csrf_of(page.text),
                                  "totp": srv.code(srv.secrets[ADMIN])})
        assert r.status_code == 303 and r.headers["location"] == f"{BASE}/gates/{gid}"


# ── framing ──────────────────────────────────────────────────────────────────


def test_framing_is_refused_by_default(server):
    r = server.client.get("/login")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"


def test_frame_ancestors_self_allows_same_origin_framing_only(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch, identity=False) as srv:
        for path in ("/login", "/static/portal.css", "/readyz"):
            r = srv.client.get(path)
            assert r.status_code == 200, path
            assert "frame-ancestors 'self';" in r.headers["content-security-policy"], path
            assert "'none'" not in r.headers["content-security-policy"].split("frame-ancestors")[1].split(";")[0]
            assert r.headers["x-frame-options"] == "SAMEORIGIN", path
            assert r.headers["cross-origin-opener-policy"] == "same-origin"


def test_only_known_frame_ancestors_values_exist():
    assert headers("self")["X-Frame-Options"] == "SAMEORIGIN"
    with pytest.raises(ValueError):
        headers("https://evil.example")
    with pytest.raises(FrameError):
        FrameSettings(frame_ancestors="*")


# ── the identity mode ────────────────────────────────────────────────────────


def test_a_valid_assertion_signs_the_admin_in_without_a_form(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        r = srv.client.get("/", headers=srv.hdr(), follow_redirects=False)
        assert r.status_code == 200 and ADMIN in r.text
        assert "Sign out" not in r.text and "/logout" not in r.text
        assert "Connect a project" not in r.text and f"{BASE}/connect" not in r.text
        cookie = [h for h in r.headers.get_list("set-cookie") if h.startswith("bpc_session=")]
        assert len(cookie) == 1
        assert "Path=/compliance/" in cookie[0] and "HttpOnly" in cookie[0] and "SameSite=strict" in cookie[0]
        assert "Secure" in cookie[0]
        again = srv.client.get("/gates", headers=srv.hdr())  # the client now sends the cookie back
        assert again.status_code == 200
        assert not [h for h in again.headers.get_list("set-cookie") if h.startswith("bpc_session=")]


def _refused(srv: Framed, headers: dict[str, str] | list[tuple[str, str]]) -> None:
    c = srv.fresh()
    r = c.get("/", headers=headers, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == f"{BASE}/login"
    assert not r.headers.get_list("set-cookie")
    r = c.get("/gates", headers=headers, follow_redirects=False)
    assert r.status_code == 303
    page = c.get("/login", headers=headers)
    assert page.status_code == 401 and "Sign in at the dashboard" in page.text
    assert 'name="password"' not in page.text


def test_a_request_without_an_assertion_has_no_session(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        _refused(srv, {})


def test_a_forged_assertion_is_refused(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        exp = int(srv.clock.t) + 30
        _refused(srv, {"X-Bp-Identity": f"v1.{exp}.{b64u(ADMIN.encode())}.{b64u(secrets.token_bytes(32))}"})


def test_an_assertion_under_another_key_is_refused(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        _refused(srv, srv.hdr(key=secrets.token_bytes(32)))


def test_an_expired_assertion_is_refused_and_a_replay_after_expiry_fails(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        _refused(srv, srv.hdr(ttl=-1))
        replay = srv.hdr(ttl=MAX_LIFETIME_S)
        c = srv.fresh()
        assert c.get("/", headers=replay).status_code == 200
        srv.clock.t += MAX_LIFETIME_S + 1
        r = c.get("/", headers=replay, follow_redirects=False)  # same cookie jar: the session cookie is sent
        assert r.status_code == 303 and r.headers["location"] == f"{BASE}/login"


def test_an_assertion_too_far_ahead_is_refused(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        _refused(srv, srv.hdr(ttl=MAX_LIFETIME_S + CLOCK_SKEW_S + 1))
        assert srv.client.get("/", headers=srv.hdr(ttl=MAX_LIFETIME_S + CLOCK_SKEW_S)).status_code == 200


def test_an_assertion_for_another_user_is_refused(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        _refused(srv, srv.hdr(subject="dev@acme.test"))
        _refused(srv, srv.hdr(subject="ADMIN@acme.test"))


def test_two_assertions_are_refused_even_if_both_are_valid(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        one = srv.hdr()["X-Bp-Identity"]
        _refused(srv, [("X-Bp-Identity", one), ("X-Bp-Identity", one)])


@pytest.mark.parametrize("mangle", [
    lambda a: "v2" + a[2:],
    lambda a: a + ".x",
    lambda a: a.replace(".", ":"),
    lambda a: a + "=",
    lambda a: a[:-1],
    lambda a: " " * 2000 + a,
    lambda a: a.split(".")[0] + ".+" + ".".join(a.split(".")[1:])[0:],
    lambda a: "",
])
def test_malformed_assertions_are_refused(mangle):
    key, now = secrets.token_bytes(32), 1_900_000_000
    good = assertion(key, exp=now + 30)
    assert verify_identity([good], key, ADMIN, now=now)
    assert not verify_identity([mangle(good)], key, ADMIN, now=now)


def test_the_mac_binds_the_audience_and_the_expiry():
    key, now = secrets.token_bytes(32), 1_900_000_000
    exp = now + 30
    parts = assertion(key, exp=exp).split(".")
    assert not verify_identity([".".join([parts[0], str(exp + 1), parts[2], parts[3]])], key, ADMIN, now=now)
    other = contract_mac(key, exp, ADMIN, audience="memory")
    assert not verify_identity([".".join(parts[:3] + [b64u(other)])], key, ADMIN, now=now)


def test_a_known_answer_pins_the_wire_format():
    """A fixed key, time and subject give this exact header (computed independently of bpcd)."""
    key = bytes(range(32))
    exp = 1_900_000_060
    header = ("v1.1900000060.YWRtaW5AbG9jYWxob3N0."
              + b64u(hmac.new(key, b"bp-identity/v1\ncompliance\n1900000060\nadmin@localhost", hashlib.sha256).digest()))
    assert header.split(".")[2] == b64u(b"admin@localhost")
    assert identity_mac(key, exp, "admin@localhost") == contract_mac(key, exp, "admin@localhost")
    assert verify_identity([header], key, "admin@localhost", now=exp - 60)
    assert not verify_identity([header], key, "admin@localhost", now=exp + 1)


def test_a_session_cookie_without_an_assertion_is_not_a_session(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        assert srv.client.get("/", headers=srv.hdr()).status_code == 200  # the client keeps the cookie
        r = srv.client.get("/", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == f"{BASE}/login"


def test_password_sign_in_sign_out_and_connect_are_refused(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        srv.next_step()
        # Every part of a good password sign-in, the form token pair included, and no assertion.
        r = srv.fresh().post("/login", headers={"Cookie": "bpc_login=x"}, follow_redirects=False, data={
            "email": ADMIN, "password": PASSWORD, "totp": srv.code(srv.secrets[ADMIN]), "csrf": "x"})
        assert r.status_code == 403 and "Sign in at the dashboard" in r.text
        assert not r.headers.get_list("set-cookie")
        page = srv.client.get("/policies", headers=srv.hdr())
        r = srv.client.post("/logout", headers=srv.hdr(), data={"csrf": csrf_of(page.text)})
        assert r.status_code == 403
        assert srv.client.get("/", headers=srv.hdr()).status_code == 200  # still signed in
        for method, path in (("get", "/connect"), ("post", "/connect"), ("get", "/connect/api")):
            r = getattr(srv.client, method)(path, headers=srv.hdr())
            assert r.status_code == 404, path
        tokens = srv.svc.store._q("SELECT COUNT(*) FROM ingest_tokens")[0][0]
        r = srv.client.post("/connect", headers=srv.hdr(), data={"mode": "existing", "project": "api",
                                                                  "csrf": csrf_of(page.text),
                                                                  "totp": srv.code(srv.secrets[ADMIN])})
        assert r.status_code == 404 and "bpci_" not in r.text
        assert srv.svc.store._q("SELECT COUNT(*) FROM ingest_tokens")[0][0] == tokens == 1


def test_the_identity_user_must_be_an_active_admin_or_bpcd_does_not_start(tmp_path, monkeypatch):
    for user in ("dev@acme.test", "nobody@acme.test"):
        with pytest.raises(ConfigError, match="not an active admin"):
            with framed_server(tmp_path / user, monkeypatch, user=user):
                pass


def test_frame_settings_refuse_half_an_identity_mode():
    with pytest.raises(FrameError):
        FrameSettings(identity_key=secrets.token_bytes(32))
    with pytest.raises(FrameError):
        FrameSettings(identity_user=ADMIN)
    with pytest.raises(FrameError):
        FrameSettings(identity_key=secrets.token_bytes(16), identity_user=ADMIN)
    with pytest.raises(FrameError):
        FrameSettings(identity_key=secrets.token_bytes(32), identity_user="Admin@acme.test")
    with pytest.raises(FrameError):
        FrameSettings(step_up_totp_file="/x")
    with pytest.raises(FrameError):
        FrameSettings(base_path="/compliance/")


# ── the step-up stays ────────────────────────────────────────────────────────


def _decide(srv: Framed, gid: str, code: str):
    page = srv.client.get(f"/gates/{gid}", headers=srv.hdr())
    return srv.client.post(f"/gates/{gid}/decide", headers=srv.hdr(), follow_redirects=False,
                           data={"decision": "approved", "reason": "Reviewed", "csrf": csrf_of(page.text),
                                 "totp": code})


def test_a_valid_assertion_never_records_a_decision_without_a_code(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        gid = open_gate(srv)
        size = srv.svc.ledger.size("api")
        for code in ("", "000000"):
            r = _decide(srv, gid, code)
            assert r.status_code == 401
        assert srv.svc.store.gate(gid)["status"] == "open" and srv.svc.ledger.size("api") == size


def _write_secret(path: Path, secret: bytes) -> Path:
    path.write_text(base64.b32encode(secret).decode().rstrip("=") + "\n")
    path.chmod(0o640)
    return path


def test_the_step_up_uses_the_dashboards_totp_secret(tmp_path, monkeypatch):
    dash = secrets.token_bytes(20)  # what the dashboard holds: 20 bytes, 32 base32 characters
    f = _write_secret(tmp_path / "dashboard-totp", dash)
    with framed_server(tmp_path, monkeypatch, step_up_file=str(f)) as srv:
        gid = open_gate(srv)
        srv.next_step()
        assert _decide(srv, gid, srv.code(srv.secrets[ADMIN])).status_code == 401  # bpcd's own secret: no
        srv.next_step()
        r = _decide(srv, gid, srv.code(dash))
        assert r.status_code == 303, r.text
        gate = srv.svc.store.gate(gid)
        rec = srv.svc.ledger.get("api", gate["decision_seq"])
        assert (gate["status"], rec["assurance"], rec["actor_kind"]) == ("approved", "human_mfa", "human")
        assert srv.svc.ledger.actor_identity(rec["actor_ref"]) == ADMIN


def test_a_step_up_code_is_used_once_even_from_the_dashboards_secret(tmp_path, monkeypatch):
    dash = secrets.token_bytes(20)
    f = _write_secret(tmp_path / "dashboard-totp", dash)
    with framed_server(tmp_path, monkeypatch, step_up_file=str(f)) as srv:
        one, two = open_gate(srv), open_gate(srv)
        srv.next_step()
        code = srv.code(dash)
        assert _decide(srv, one, code).status_code == 303
        assert _decide(srv, two, code).status_code == 401


def test_the_step_up_waits_for_the_dashboards_setup_and_counts_nothing(tmp_path, monkeypatch):
    f = tmp_path / "dashboard-totp"  # absent: the dashboard's setup is not finished
    with framed_server(tmp_path, monkeypatch, step_up_file=str(f)) as srv:
        gid = open_gate(srv)
        for _ in range(8):  # more than the step-up limit: nothing is counted, the session survives
            r = _decide(srv, gid, "123456")
            assert r.status_code == 503 and "Finish setup at the dashboard" in r.text
        dash = secrets.token_bytes(20)
        _write_secret(f, dash)  # read at the next step-up, without a restart
        srv.next_step()
        assert _decide(srv, gid, srv.code(dash)).status_code == 303
        f.unlink()  # an admin reset removes it again
        gid2 = open_gate(srv)
        assert _decide(srv, gid2, "123456").status_code == 503


@pytest.mark.parametrize("body, mode", [("not base32 !!\n", 0o640), ("A" * 8 + "\n", 0o640), (None, 0o644)])
def test_an_unusable_dashboard_secret_refuses_the_step_up(tmp_path, monkeypatch, body, mode):
    f = tmp_path / "dashboard-totp"
    if body is None:
        _write_secret(f, secrets.token_bytes(20))
    else:
        f.write_text(body)
    f.chmod(mode)
    with framed_server(tmp_path, monkeypatch, step_up_file=str(f)) as srv:
        gid = open_gate(srv)
        r = _decide(srv, gid, "123456")
        assert r.status_code == 503 and "cannot be read" in r.text
        assert body is None or body.strip() not in r.text


# ── the key file and the serve options ───────────────────────────────────────


def test_the_identity_key_file_must_hold_32_bytes_and_be_private(tmp_path):
    good = tmp_path / "key"
    good.write_text(b64u(secrets.token_bytes(32)) + "\n")
    good.chmod(0o640)
    assert len(read_identity_key_file(good)) == 32
    for name, body, mode in (("short", b64u(secrets.token_bytes(16)), 0o600),
                             ("padded", base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(), 0o600),
                             ("open", b64u(secrets.token_bytes(32)), 0o644)):
        f = tmp_path / name
        f.write_text(body)
        f.chmod(mode)
        with pytest.raises(SecretFileError) as exc:
            read_identity_key_file(f)
        assert body not in str(exc.value)
    link = tmp_path / "link"
    link.symlink_to(good)
    with pytest.raises(SecretFileError):
        read_identity_key_file(link)


def _serve_args(*extra: str):
    import argparse

    from bpc.server import cli
    ns = argparse.Namespace(public_url=None, base_path="", frame_ancestors="none", identity_key_file=None,
                            identity_user=None, step_up_totp_secret_file=None)
    it = iter(extra)
    for flag in it:
        setattr(ns, flag.lstrip("-").replace("-", "_"), next(it))
    return cli, ns


def test_serve_options_are_checked_before_anything_starts(tmp_path):
    cfg = ServerConfig(data_dir=tmp_path / "d", origin="o", org_name="Org", public_url=PUBLIC_URL)
    key = tmp_path / "key"
    key.write_text(b64u(secrets.token_bytes(32)))
    key.chmod(0o600)
    for extra in (("--identity-key-file", str(key)),
                  ("--identity-user", ADMIN),
                  ("--public-url", "http://localhost:8080/compliance"),
                  ("--base-path", "compliance"),
                  ("--identity-key-file", str(key), "--identity-user", ADMIN, "--step-up-totp-secret-file", "rel"),
                  ("--step-up-totp-secret-file", "/abs/path")):
        cli, ns = _serve_args(*extra)
        with pytest.raises(cli.CliError):
            cli._frame_settings(cfg, ns)
    cli, ns = _serve_args("--public-url", "http://evil.example:8080")
    with pytest.raises(ConfigError):
        cli._frame_settings(cfg, ns)
    cli, ns = _serve_args("--public-url", "http://localhost:8146/", "--base-path", "/compliance/",
                          "--frame-ancestors", "self", "--identity-key-file", str(key), "--identity-user", " Admin@Acme.Test ",
                          "--step-up-totp-secret-file", "/run/totp")
    new_cfg, frame = cli._frame_settings(cfg, ns)
    assert new_cfg.public_url == "http://localhost:8146" and cfg.public_url == PUBLIC_URL
    assert new_cfg.oidc_audience == cfg.oidc_audience
    assert (frame.base_path, frame.frame_ancestors, frame.identity_user, frame.step_up_totp_file) == \
        ("/compliance", "self", ADMIN, "/run/totp")


def test_the_serve_public_url_is_the_origin_forms_must_come_from(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        gid = open_gate(srv)
        page = srv.client.get(f"/gates/{gid}", headers=srv.hdr())
        srv.next_step()
        data = {"decision": "approved", "reason": "Reviewed", "csrf": csrf_of(page.text),
                "totp": srv.code(srv.secrets[ADMIN])}
        r = srv.client.post(f"/gates/{gid}/decide", data=data, follow_redirects=False,
                            headers={**srv.hdr(), "Origin": "http://localhost:8146"})
        assert r.status_code == 403  # not this run's public_url
        r = srv.client.post(f"/gates/{gid}/decide", data=data, follow_redirects=False,
                            headers={**srv.hdr(), "Origin": PUBLIC_URL})
        assert r.status_code == 303


def test_assertions_follow_the_wall_clock_outside_tests():
    key = secrets.token_bytes(32)
    assert verify_identity([assertion(key, exp=int(time.time()) + 30)], key, ADMIN)
    assert not verify_identity([assertion(key, exp=int(time.time()) - 1)], key, ADMIN)


# ── review c14 round 1 ───────────────────────────────────────────────────────


def test_each_assertion_has_one_spelling():
    key, now = secrets.token_bytes(32), 1_900_000_000
    exp = now + 30
    good = assertion(key, exp=exp)
    v, e, sub_, mac = good.split(".")
    assert verify_identity([good], key, ADMIN, now=now)
    variants = [f" {good}", f"{good} ", f"{v}.0{e}.{sub_}.{mac}", f"{v}.+{e}.{sub_}.{mac}"]
    # A last base64url character with non-zero unused bits decodes to the same bytes: refused.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    for seg, i in ((sub_, 2), (mac, 3)):
        unused = {2: 4, 3: 2, 0: 0}[len(seg) % 4]  # bits after the last byte in the final character
        if unused:
            last = alphabet.index(seg[-1])
            twin = seg[:-1] + alphabet[last | 1]
            assert base64.urlsafe_b64decode(twin + "=" * (-len(twin) % 4)) == \
                base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
            parts = good.split(".")
            parts[i] = twin
            variants.append(".".join(parts))
    for bad in variants:
        assert bad != good
        assert not verify_identity([bad], key, ADMIN, now=now), bad


def test_another_accounts_session_cookie_is_not_reused(tmp_path, monkeypatch):
    with framed_server(tmp_path, monkeypatch) as srv:
        dev = srv.fresh()
        page = dev.get("/login")  # dev's password sign-in is refused in this mode, so make dev's row directly
        assert page.status_code == 401
        dev_row = srv.svc.store.user_auth_row("dev@acme.test")
        srv.svc.store.create_session(dev_row["id"], expires_ts="2999-01-01T00:00:00.000000Z", session_id="devsid",
                                     csrf="devcsrf")
        r = srv.fresh().get("/", headers={**srv.hdr(), "Cookie": "bpc_session=devsid"})
        assert r.status_code == 200 and ADMIN in r.text
        new = [h for h in r.headers.get_list("set-cookie") if h.startswith("bpc_session=")]
        assert len(new) == 1 and not new[0].startswith("bpc_session=devsid;")
        assert "devcsrf" not in srv.fresh().get("/policies", headers={**srv.hdr(), "Cookie": "bpc_session=devsid"}).text


def test_headers_without_a_cookie_cannot_grow_the_session_table(tmp_path, monkeypatch):
    from bpc.server.portal import IDENTITY_SESSIONS_KEPT
    with framed_server(tmp_path, monkeypatch) as srv:
        for _ in range(IDENTITY_SESSIONS_KEPT + 15):
            assert srv.fresh().get("/", headers=srv.hdr()).status_code == 200
        count = srv.svc.store._q("SELECT COUNT(*) FROM sessions")[0][0]
        assert count == IDENTITY_SESSIONS_KEPT
        newest = srv.fresh()
        assert newest.get("/", headers=srv.hdr()).status_code == 200
        assert newest.get("/gates", headers=srv.hdr()).status_code == 200  # the newest row is kept
        assert not [h for h in newest.get("/gates", headers=srv.hdr()).headers.get_list("set-cookie")
                    if h.startswith("bpc_session=")]
