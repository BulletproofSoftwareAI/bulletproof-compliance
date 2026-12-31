"""Browser walk of the portal against a real `bpcd serve` (design doc, Verification item 8).

Seeds a demo team with tests/e2e/portal_seed.py, starts `bpcd serve` on a free port, signs in through the
real login form with computed TOTP codes, and:

- walks the seven portal flows (overview, connect a project, drill-down, documents, gates, AI activity,
  auditor workspace);
- screenshots every page in light and dark, at 1280x800 and 400 px wide, and checks that at 400 px the
  page body never scrolls sideways (content inside overflow-x:auto boxes may);
- sets `data-theme` on <html>, as a page that frames the portal does, and checks that it wins over the
  system setting and that print stays light;
- records each page's first contentful paint and requires the slowest to be under 1 s;
- runs axe-core on every page in light and dark and requires 0 serious or critical violations.

Needs the `e2e` extra (`pip install -e '.[e2e]'` then `python -m playwright install chromium`); without
Playwright the module is skipped. The axe pass needs axe.min.js: point BPC_AXE_JS at it (it is skipped
otherwise). The portal's CSP is `script-src 'self'`, so the axe contexts are opened with bypass_csp=True;
the screenshot and flow contexts keep the real CSP. Screenshots go to BPC_SCREENS_DIR (default: a pytest
temporary directory), with a report.json beside them.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import Browser, BrowserContext, Page, expect, sync_playwright  # noqa: E402

from bpc.docs.pdf import macos_library_env  # noqa: E402
from bpc.server.auth import totp_at  # noqa: E402

pytestmark = pytest.mark.e2e

REPO_ROOT = Path(__file__).resolve().parents[2]
VIEWPORTS = {"desktop": {"width": 1280, "height": 800}, "400": {"width": 400, "height": 800}}
THEMES = ("light", "dark")
FIRST_PAINT_LIMIT_MS = 1000
BLOCKING_IMPACTS = ("serious", "critical")

# Filled as the module runs, reported at the end.
REPORT: dict[str, Any] = {"paint_ms": {}, "overflow": {}, "axe": {}, "axe_rules": {}, "screenshots": 0,
                          "flow_pages": {}}

OVERFLOW_JS = """() => {
  const se = document.scrollingElement, w = window.innerWidth;
  const offenders = [];
  for (const el of document.body.querySelectorAll('*')) {
    const r = el.getBoundingClientRect();
    if (r.right <= w + 1) continue;
    let p = el.parentElement, boxed = false;
    while (p && p !== document.body) {
      const ox = getComputedStyle(p).overflowX;
      if (ox === 'auto' || ox === 'scroll' || ox === 'hidden') { boxed = true; break; }
      p = p.parentElement;
    }
    if (!boxed) offenders.push(el.tagName.toLowerCase() + (el.className ? '.' + el.className : '') + ' right=' + Math.round(r.right));
  }
  return {scrollWidth: se.scrollWidth, innerWidth: w, offenders: offenders.slice(0, 8)};
}"""
# First contentful paint of this navigation. The entry can land just after the load event, so wait for it.
PAINT_JS = """() => new Promise(resolve => {
  const name = 'first-contentful-paint';
  const now = performance.getEntriesByName(name)[0];
  if (now) return resolve(now.startTime);
  new PerformanceObserver(list => {
    const e = list.getEntriesByName(name)[0];
    if (e) resolve(e.startTime);
  }).observe({type: 'paint', buffered: true});
  setTimeout(() => resolve(null), 5000);
})"""


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _env() -> dict[str, str]:
    """The environment for the seed and the server: on macOS, with Homebrew's Pango findable for PDFs."""
    return macos_library_env() or dict(os.environ)


class Portal:
    def __init__(self, url: str, seed: dict[str, Any], data_dir: Path, log: Path) -> None:
        self.url, self.seed, self.data_dir, self.log = url, seed, data_dir, log
        self.contexts: dict[str, BrowserContext] = {}
        self.pages: dict[str, Page] = {}

    def code(self, email: str, ahead: int = 0) -> str:
        """The authenticator code `ahead` steps from now (the server accepts one step of drift)."""
        return totp_at(bytes.fromhex(self.seed["totp_secrets"][email]), int(time.time()) + 30 * ahead)


@pytest.fixture(scope="module")
def portal(tmp_path_factory) -> Portal:  # type: ignore[no-untyped-def]
    root = tmp_path_factory.mktemp("portal")
    port = _free_port()
    url = f"http://127.0.0.1:{port}"
    data_dir, seed_file, log = root / "data", root / "seed.json", root / "bpcd.log"
    seeded = subprocess.run([sys.executable, "-m", "tests.e2e.portal_seed", "--data-dir", str(data_dir),
                             "--public-url", url, "--out", str(seed_file)],
                            cwd=REPO_ROOT, env=_env(), capture_output=True, text=True, timeout=300)
    assert seeded.returncode == 0, seeded.stdout + seeded.stderr
    seed = json.loads(seed_file.read_text())
    with log.open("w") as fh:
        proc = subprocess.Popen([sys.executable, "-m", "bpc.server.cli", "--data-dir", str(data_dir), "serve",
                                 "--port", str(port)], cwd=REPO_ROOT, env=_env(), stdout=fh, stderr=subprocess.STDOUT)
    try:
        import httpx

        deadline = time.monotonic() + 60
        while True:
            if proc.poll() is not None:
                pytest.fail(f"bpcd exited with {proc.returncode}:\n{log.read_text()}")
            try:
                if httpx.get(url + "/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                pytest.fail(f"bpcd did not answer /healthz within 60 s:\n{log.read_text()}")
            time.sleep(0.2)
        yield Portal(url, seed, data_dir, log)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture(scope="module")
def browser() -> Browser:  # type: ignore[no-untyped-def]
    with sync_playwright() as pw:
        b = pw.chromium.launch()
        yield b
        b.close()


@pytest.fixture(scope="module")
def screens(tmp_path_factory) -> Path:  # type: ignore[no-untyped-def]
    d = Path(os.environ["BPC_SCREENS_DIR"]) if os.environ.get("BPC_SCREENS_DIR") else tmp_path_factory.mktemp("screens")
    d.mkdir(parents=True, exist_ok=True)
    return d


def sign_in(browser: Browser, portal: Portal, email: str) -> Page:
    """One signed-in page per person for the whole module: each signs in once, through the real form."""
    if email in portal.pages:
        return portal.pages[email]
    ctx = browser.new_context(base_url=portal.url, accept_downloads=True, viewport=VIEWPORTS["desktop"])
    page = ctx.new_page()
    page.goto("/login")
    page.get_by_label("Email").fill(email)
    page.get_by_label("Password").fill(portal.seed["password"])
    page.get_by_label("Authenticator code").fill(portal.code(email))
    page.get_by_role("button", name="Sign in").click()
    expect(page).to_have_url(portal.url + "/")
    portal.contexts[email], portal.pages[email] = ctx, page
    return page


def check_layout(page: Page, name: str, theme: str, vp: str, screens: Path) -> None:
    """Screenshot the page; at 400 px record any sideways scroll of the page body; record first paint."""
    page.screenshot(path=str(screens / f"{name}-{theme}-{vp}.png"), full_page=True)
    REPORT["screenshots"] += 1
    if vp == "400":
        res = page.evaluate(OVERFLOW_JS)
        if res["scrollWidth"] > res["innerWidth"] + 1:
            REPORT["overflow"][f"{name}-{theme}"] = res


# ── the seven flows ─────────────────────────────────────────────────────────


def test_flow_1_team_overview(browser, portal):
    page = sign_in(browser, portal, "dev@acme.test")
    integrity = page.locator("p.integrity")
    expect(integrity.locator(".badge")).to_have_text("verified")
    expect(integrity).to_contain_text("TSA timestamped")
    rows = page.locator("section.card", has=page.get_by_role("heading", name="Projects")).locator("tbody tr")
    expect(rows).to_have_count(2)
    expect(rows.nth(0)).to_contain_text("Payments API")
    expect(page.locator("section.card", has=page.get_by_role("heading", name="Gaps")).locator("tbody tr").first
           ).to_be_visible()
    rows.nth(0).get_by_role("link", name="Payments API", exact=True).click()  # one click to the project
    expect(page.get_by_role("heading", level=1)).to_have_text("Payments API")


def test_flow_2_connect_a_project(browser, portal, screens):
    import httpx

    page = sign_in(browser, portal, "admin@acme.test")
    page.goto("/")
    page.get_by_role("navigation", name="Main").get_by_role("link", name="Connect a project").click()
    form = page.locator("form", has=page.locator('input[name="mode"][value="new"]'))
    form.get_by_label("Project id").fill("mobile")
    form.get_by_label("Name", exact=True).fill("Mobile app")
    form.get_by_label("GitHub repositories").fill("acme/mobile")
    form.get_by_label("Authenticator code").fill(portal.code("admin@acme.test", ahead=1))
    form.get_by_role("button", name="Create the project and mint a token").click()
    expect(page.get_by_role("heading", level=1)).to_have_text("Connect Mobile app")
    token = page.locator("#ingest-token").inner_text().strip()
    assert token.startswith("bpci_")
    expect(page.locator("pre").nth(1)).to_contain_text("bpc connect")
    expect(page.locator("pre", has_text="id-token: write")).to_be_visible()
    # The token page is only reachable by this POST, so its variants are taken from the same response.
    REPORT["paint_ms"]["connect-token-light-desktop"] = page.evaluate(PAINT_JS)
    for theme in THEMES:
        page.emulate_media(color_scheme=theme)
        for vp, size in VIEWPORTS.items():
            page.set_viewport_size(size)
            check_layout(page, "connect-token", theme, vp, screens)
    page.emulate_media(color_scheme="light")
    page.set_viewport_size(VIEWPORTS["desktop"])

    page.get_by_role("link", name="Check for the first event").click()
    expect(page.get_by_role("heading", name="Waiting for the first event")).to_be_visible()
    r = httpx.post(f"{portal.url}/v1/projects/mobile/records", headers={"Authorization": f"Bearer {token}"},
                   json={"type": "log", "idempotency_key": "first-event", "attrs": {"message": "bpc connect test"}})
    assert r.status_code == 201, r.text
    page.get_by_role("link", name="Check again").click()
    expect(page.get_by_role("heading", name="First event received ✓")).to_be_visible()


def test_flow_3_drill_down_control_to_record_and_proof(browser, portal):
    page = sign_in(browser, portal, "dev@acme.test")
    page.goto("/projects/api")
    page.get_by_role("navigation", name="Project").get_by_role("link", name="Controls").click()
    row = page.locator("tbody tr", has_text="BPC-CHG-01")
    expect(row.locator(".badge")).to_be_visible()
    row.locator("td").nth(3).get_by_role("link").first.click()
    expect(page).to_have_url(re.compile(r"/projects/api/records/\d+$"))
    expect(page.get_by_text("inclusion proof verified ✓")).to_be_visible()
    expect(page.get_by_text("checkpoint is in the global log ✓")).to_be_visible()
    REPORT["flow_pages"]["record"] = page.url.removeprefix(portal.url)


def test_flow_4_documents_issue_download_verify_and_sign(browser, portal, tmp_path):
    co = sign_in(browser, portal, "co@acme.test")
    co.goto("/projects/api")
    co.get_by_role("button", name="Issue AI-BOM").click()
    expect(co).to_have_url(re.compile(r"/projects/api/documents/[0-9a-f-]+$"))
    REPORT["flow_pages"]["document-issued"] = co.url.removeprefix(portal.url)
    downloads = co.locator("ul.downloads")
    with co.expect_download() as dl:
        downloads.get_by_role("link", name="Markdown").click()
    md = Path(dl.value.path()).read_bytes()
    shown = co.locator("dl.meta dt", has_text="md sha256").locator("xpath=following-sibling::dd[1]").inner_text()
    assert hashlib.sha256(md).hexdigest() == shown.strip()  # what was downloaded is what the ledger names
    with co.expect_download() as dl:
        downloads.get_by_role("link", name="PDF (sealed)").click()
    assert Path(dl.value.path()).read_bytes()[:5] == b"%PDF-"
    with co.expect_download() as dl:
        downloads.get_by_role("link", name="Signed manifest").click()
    envelope = json.loads(Path(dl.value.path()).read_bytes())  # DSSE: the signed manifest is its payload
    manifest = json.loads(base64.b64decode(envelope["payload"]))
    assert envelope["signatures"] and manifest["doc_id"] in co.url
    assert hashlib.sha256(md).hexdigest() in json.dumps(manifest["outputs"])

    # The authorised official signs the CISA draft the compliance officer prepared, from the gate inbox.
    ao = sign_in(browser, portal, "ao@acme.test")
    ao.goto("/gates")
    ao.get_by_role("link", name="Sign CISA attestation: Payments API 2.4").click()
    ao.get_by_role("link", name="Open the document to sign or decline it").click()
    form = ao.locator("form", has=ao.locator('input[name="decision"][value="signed"]'))
    for i in "1234":
        form.locator(f'input[name="affirm-{i}"]').check()
    form.get_by_label("Your full name").fill("Jordan Smith")
    form.get_by_label("Your title").fill("Chief Executive Officer")
    form.locator('input[name="designation"]').check()
    form.get_by_label("Authenticator code").fill(portal.code("ao@acme.test", ahead=1))
    form.get_by_role("button", name="Sign the attestation").click()
    expect(ao.get_by_text("Signed by")).to_contain_text("Jordan Smith")
    REPORT["flow_pages"]["document-cisa-signed"] = ao.url.removeprefix(portal.url)


def test_flow_5_gate_decision_with_step_up(browser, portal):
    co = sign_in(browser, portal, "co@acme.test")
    co.goto("/gates")
    co.get_by_role("link", name="Release payments-api 2.4.0 to production").click()
    co.get_by_label("Approve").check()
    co.get_by_label("Reason").fill("Change pack reviewed; CI and independent review cover the final head.")
    co.get_by_label("Authenticator code").fill(portal.code("co@acme.test", ahead=1))
    co.get_by_role("button", name="Record decision").click()
    expect(co.get_by_role("heading", level=1).locator(".badge")).to_have_text("approved")
    expect(co.locator("section.card", has=co.get_by_role("heading", name="Decision"))).to_contain_text(
        "human_mfa")


def test_flow_6_ai_activity(browser, portal):
    page = sign_in(browser, portal, "dev@acme.test")
    page.goto("/projects/api")
    page.get_by_role("navigation", name="Project").get_by_role("link", name="AI activity").click()
    expect(page.locator('[data-tile="sessions"]')).to_have_text("3")
    expect(page.locator('[data-tile="coverage"]')).to_contain_text("%")


def test_flow_7_auditor_workspace(browser, portal, tmp_path):
    page = sign_in(browser, portal, "auditor@acme.test")
    page.goto("/projects/api")
    page.get_by_role("navigation", name="Project").get_by_role("link", name="Auditor workspace").click()
    pop = page.locator("form", has=page.get_by_role("button", name="Download population"))
    pop.get_by_label("Control").select_option("BPC-CHG-01")
    with page.expect_download() as dl:
        pop.get_by_role("button", name="Download population").click()
    population = json.loads(Path(dl.value.path()).read_bytes())
    assert population["control"] == "BPC-CHG-01" and population["items"]

    sample = page.locator("form", has=page.get_by_role("button", name="Draw and record"))
    sample.get_by_label("Control").select_option("BPC-CHG-01")
    sample.get_by_label("Size").fill("2")
    sample.get_by_role("button", name="Draw and record").click()
    expect(page.locator('tr[id^="sample-"]')).to_have_count(1)

    with page.expect_download() as dl:
        page.get_by_role("button", name="Download bundle").click()
    bundle = tmp_path / "bundle.tar"
    dl.value.save_as(bundle)
    assert tarfile.is_tarfile(bundle)
    bpc = Path(sys.executable).with_name("bpc")
    verify = subprocess.run([str(bpc), "verify", str(bundle), "--anchor", portal.seed["anchor"], "--allow-partial"],
                            capture_output=True, text=True, timeout=120)
    assert verify.returncode == 0, verify.stdout + verify.stderr


# ── every page: screenshots, 400 px overflow, first paint, axe ─────────────


def page_list(portal: Portal) -> list[tuple[str, str]]:
    s = portal.seed
    pages = [
        ("overview", "/"), ("gates", "/gates"),
        ("gate-open", f"/gates/{s['gates']['rotate']}"), ("gate-decided", f"/gates/{s['gates']['release']}"),
        ("gate-signature", f"/gates/{s['gates']['cisa']}"),
        ("policies", "/policies"), ("connect", "/connect"), ("connect-status", "/connect/web"),  # a seeded project, so the sweep runs on its own
        ("project", "/projects/api"), ("project-web", "/projects/web"), ("controls", "/projects/api/controls"),
        ("record", REPORT["flow_pages"].get("record", "/projects/api/records/1")),
        ("document-provenance", f"/projects/api/documents/{s['documents']['provenance']}"),
        ("document-conformance", f"/projects/api/documents/{s['documents']['ssdf']}"),
        ("document-poam", f"/projects/api/documents/{s['documents']['poam']}"),
        ("document-cisa-draft", f"/projects/api/documents/{s['documents']['cisa_draft']}"),
        ("ai", "/projects/api/ai"), ("audit", "/projects/api/audit"),
        ("not-found", "/projects/nope/documents/none"),
    ]
    for name in ("document-issued", "document-cisa-signed"):
        if name in REPORT["flow_pages"]:
            pages.append((name, REPORT["flow_pages"][name]))
    return pages


def lead_state(browser: Browser, portal: Portal) -> dict[str, Any]:
    sign_in(browser, portal, "lead@acme.test")
    return portal.contexts["lead@acme.test"].storage_state()


@pytest.mark.parametrize("system", THEMES)
def test_a_chosen_theme_wins_over_the_system_setting(browser, portal, system):
    look = """() => { const s = getComputedStyle(document.body);
                      return [s.backgroundColor, s.color, getComputedStyle(document.documentElement).colorScheme]; }"""
    colours = {"light": ["rgb(246, 247, 249)", "rgb(22, 26, 33)", "light"],
               "dark": ["rgb(17, 20, 26)", "rgb(231, 234, 240)", "dark"]}
    ctx = browser.new_context(base_url=portal.url, color_scheme=system)
    try:
        page = ctx.new_page()
        page.goto("/login")
        assert page.evaluate(look) == colours[system]
        for choice in (*THEMES, None):
            page.evaluate("""c => { const h = document.documentElement;
                                    c ? h.setAttribute('data-theme', c) : h.removeAttribute('data-theme'); }""", choice)
            page.emulate_media(media="screen", color_scheme=system)
            assert page.evaluate(look) == colours[choice or system], (system, choice)
            page.emulate_media(media="print", color_scheme=system)
            assert page.evaluate(look) == colours["light"], (system, choice, "print")
    finally:
        ctx.close()


def test_every_page_light_dark_desktop_and_400px(browser, portal, screens):
    state = lead_state(browser, portal)
    pages = page_list(portal)
    for theme in THEMES:
        for vp, size in VIEWPORTS.items():
            anon = browser.new_context(base_url=portal.url, color_scheme=theme, viewport=size)
            ctx = browser.new_context(base_url=portal.url, color_scheme=theme, viewport=size, storage_state=state)
            try:
                p = anon.new_page()
                p.goto("/login")
                REPORT["paint_ms"][f"login-{theme}-{vp}"] = p.evaluate(PAINT_JS)
                check_layout(p, "login", theme, vp, screens)
                for name, path in pages:
                    p = ctx.new_page()  # a fresh page each time, so first paint is this navigation's own
                    resp = p.goto(path)
                    assert resp is not None and resp.status == (404 if name == "not-found" else 200), (name, path)
                    expect(p.locator("header.top")).to_be_visible()
                    REPORT["paint_ms"][f"{name}-{theme}-{vp}"] = p.evaluate(PAINT_JS)
                    check_layout(p, name, theme, vp, screens)
                    p.close()
            finally:
                anon.close()
                ctx.close()
    _write_report(screens)
    missing = [k for k, v in REPORT["paint_ms"].items() if v is None]
    assert not missing, f"no first-contentful-paint entry for {missing}"
    slowest = max(REPORT["paint_ms"].items(), key=lambda kv: kv[1])
    print(f"\nfirst contentful paint: max {slowest[1]:.0f} ms ({slowest[0]}) over {len(REPORT['paint_ms'])} loads; "
          f"{REPORT['screenshots']} screenshots in {screens}")
    assert slowest[1] < FIRST_PAINT_LIMIT_MS, slowest
    assert not REPORT["overflow"], f"page body scrolls sideways at 400 px: {json.dumps(REPORT['overflow'], indent=1)}"


def test_axe_no_serious_or_critical_violations(browser, portal, screens):
    axe = os.environ.get("BPC_AXE_JS")
    if not axe or not Path(axe).is_file():
        pytest.skip("set BPC_AXE_JS to axe-core's axe.min.js to run the accessibility pass")
    state = lead_state(browser, portal)
    blocking: list[str] = []
    for theme in THEMES:
        # bypass_csp: the portal's CSP (script-src 'self') would refuse the injected axe script.
        anon = browser.new_context(base_url=portal.url, color_scheme=theme, viewport=VIEWPORTS["desktop"],
                                   bypass_csp=True)
        ctx = browser.new_context(base_url=portal.url, color_scheme=theme, viewport=VIEWPORTS["desktop"],
                                  storage_state=state, bypass_csp=True)
        try:
            for name, path in [("login", "/login"), *page_list(portal)]:
                p = (anon if name == "login" else ctx).new_page()
                p.goto(path)
                p.add_script_tag(path=axe)
                result = p.evaluate("async () => await axe.run(document, {resultTypes: ['violations']})")
                counts: dict[str, int] = {}
                for v in result["violations"]:
                    counts[v["impact"]] = counts.get(v["impact"], 0) + len(v["nodes"])
                    REPORT["axe_rules"].setdefault(f"{v['id']} ({v['impact']})", []).append(f"{name}-{theme}")
                    if v["impact"] in BLOCKING_IMPACTS:
                        targets = [" ".join(map(str, n["target"])) for n in v["nodes"][:3]]
                        blocking.append(f"{name}/{theme}: {v['id']} ({v['impact']}) x{len(v['nodes'])} {targets}")
                REPORT["axe"][f"{name}-{theme}"] = counts
                p.close()
        finally:
            anon.close()
            ctx.close()
    _write_report(screens)
    print("\naxe: " + json.dumps({k: v for k, v in REPORT["axe"].items() if v} or "no violations on any page"))
    assert not blocking, "\n".join(blocking)


def _write_report(screens: Path) -> None:
    (screens / "report.json").write_text(json.dumps(REPORT, indent=2, sort_keys=True) + "\n")
