"""Controls through every surface: HTTP API, `bpc controls`, MCP tools, `bpcd controls`, OSCAL export."""

import json
import shutil
import urllib.error
import urllib.request
import uuid

import pytest

from bpc.cli import main
from bpc.controls import frameworks
from bpc.controls.engine import default_controls
from bpc.controls.oscal import CATALOG_FILE, controls_catalog, export_bytes, mapping_collection
from bpc.server.cli import main as bpcd_main

from ..oscal_schema import validator
from .test_agents import call
from .test_client import connect


def get(live, path, token):
    req = urllib.request.Request(f"{live.url}{path}", headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def ci_scan(live):
    live.svc.ledger.append("api", type="scan", actor_kind="ci", assurance="ci_verified",
                           idempotency_key=uuid.uuid4().hex, attrs={"name": "semgrep"})


def test_the_controls_endpoint_needs_the_projects_token_and_rolls_up_frameworks(live):
    ci_scan(live)
    assert get(live, "/v1/projects/api/controls", None)[0] == 401
    assert get(live, "/v1/projects/api/controls", live.other_token)[0] == 403
    status, out = get(live, "/v1/projects/api/controls", live.token)
    assert status == 200 and out["controls_version"] == default_controls().version
    assert {c["control"]: c["status"] for c in out["controls"]}["BPC-SCAN-01"] == "satisfied"
    assert set(out["frameworks"]) == set(frameworks.FRAMEWORKS)
    assert sum(out["frameworks"]["nist-ssdf-1.1"]["counts"].values()) == 42
    assert "requirements" not in out["frameworks"]["nist-ssdf-1.1"]
    status, one = get(live, "/v1/projects/api/controls?framework=slsa-1.2", live.token)
    assert list(one["frameworks"]) == ["slsa-1.2"] and len(one["frameworks"]["slsa-1.2"]["requirements"]) == 7
    status, err = get(live, "/v1/projects/api/controls?framework=pci-dss", live.token)
    assert status == 400 and "nist-ssdf-1.1" in err["error"]


def test_bpc_controls_prints_results_and_fails_when_a_control_fails(live, monkeypatch, capsys):
    connect(live, monkeypatch, capsys)
    ci_scan(live)
    assert main(["controls", "--framework", "nist-ssdf-1.1"]) == 1  # most controls have no evidence yet
    out = capsys.readouterr().out
    assert "✓ BPC-SCAN-01" in out and "✗ BPC-SBOM-01" in out and "not_covered  PO.5.1" in out
    assert main(["controls", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["project"] == "api" and len(data["controls"]) == 14
    assert main(["controls", "--framework", "bogus"]) == 1
    assert "400" in capsys.readouterr().err


def test_bpc_controls_prints_a_law_with_its_text_limits_and_duties(live, monkeypatch, capsys):
    law = frameworks.FRAMEWORKS["gdpr-2016-679"].law
    connect(live, monkeypatch, capsys)
    main(["controls", "--framework", law.id])
    out = capsys.readouterr().out
    assert law.text_version in out and law.checked in out and law.notes[0] in out
    for e in law.entries:
        assert e.text in out and e.limits in out and e.duty in out, e.id


def test_bpc_controls_prints_the_whole_text_of_a_requirement(live, monkeypatch, capsys):
    texts = [r.text for r in frameworks.requirements("eu-ai-act-2024").values()]
    assert any(len(t) > 90 for t in texts)
    connect(live, monkeypatch, capsys)
    main(["controls", "--framework", "eu-ai-act-2024"])
    out = capsys.readouterr().out
    assert [t for t in texts if t not in out] == []


def test_mcp_needs_work_lists_the_entries_of_a_law(connected_repo):
    from bpc.mcp_server import build_server

    live, repo = connected_repo
    ci_scan(live)
    todo = call(build_server(repo), "requirement_status", framework="gdpr-2016-679", needs_work=True)
    assert len(todo) == len(frameworks.FRAMEWORKS["gdpr-2016-679"].law.entries)
    assert {r["status"] for r in todo} == {"evidence_incomplete", "no_evidence"}


def test_mcp_tools_report_controls_and_requirements(connected_repo):
    from bpc.mcp_server import build_server

    live, repo = connected_repo
    ci_scan(live)
    server = build_server(repo)
    controls = call(server, "controls_status")
    assert any(c["control"] == "BPC-SCAN-01" and c["status"] == "satisfied" for c in controls)
    rv = call(server, "requirement_status", framework="nist-ssdf-1.1", requirement="RV.1.2")
    assert len(rv) == 1 and rv[0]["status"] == "met"
    todo = call(server, "requirement_status", framework="nist-ssdf-1.1", needs_work=True)
    assert todo and all(r["status"] in ("gap", "attention", "not_covered") for r in todo)
    assert "no requirement" in call(server, "requirement_status", framework="nist-ssdf-1.1", requirement="ZZ.1")["error"]
    assert "400" in call(server, "requirement_status", framework="pci-dss")["error"]


@pytest.fixture
def connected_repo(live, monkeypatch, capsys, tmp_path):
    repo = tmp_path / "work" / "api"
    repo.mkdir(parents=True)
    monkeypatch.setenv("BPC_TEST_TOKEN", live.token)
    assert main(["connect", live.url, "--project", "api", "--token-env", "BPC_TEST_TOKEN", "--repo", str(repo)]) == 0
    capsys.readouterr()
    return live, repo


# ── OSCAL export and catalogs ────────────────────────────────────────────────


def test_controls_export_as_valid_deterministic_oscal(live, tmp_path, capsys):
    cs = default_controls()
    assert not list(validator("catalog").iter_errors(controls_catalog(cs)))
    for fw in frameworks.FRAMEWORKS:
        doc = mapping_collection(cs, fw)
        assert not list(validator("mapping").iter_errors(doc)), fw
    broken = mapping_collection(cs, "slsa-1.2")
    del broken["mapping-collection"]["provenance"]
    assert list(validator("mapping").iter_errors(broken))  # the validator is not vacuous
    out = tmp_path / "oscal"
    assert bpcd_main(["--data-dir", str(live.cfg.data_dir), "controls", "export", str(out)]) == 0
    files = sorted(p.name for p in out.iterdir())
    assert files == sorted([CATALOG_FILE, *(f"bpc-mapping-{fw}.json" for fw in frameworks.FRAMEWORKS)])
    assert (out / CATALOG_FILE).read_bytes() == export_bytes(controls_catalog(cs))
    ssdf = json.loads((out / "bpc-mapping-nist-ssdf-1.1.json").read_text())["mapping-collection"]
    pairs = {(m["sources"][0]["id-ref"], m["targets"][0]["id-ref"]) for m in ssdf["mappings"][0]["maps"]}
    assert ("BPC-CI-01", "PW.8.2") in pairs and ("BPC-POL-03", "RV.1.3") in pairs


def test_bpcd_controls_status(tmp_path, capsys):
    from bpc.server.app import open_services
    from bpc.server.auth import new_totp_secret
    from bpc.server.cli import init_server
    from bpc.server.config import ServerConfig

    cfg = ServerConfig(data_dir=tmp_path / "d", origin="x.test/acme", org_name="Acme", public_url="https://x.test",
                       tsa_url="")
    init_server(cfg, admin_email="a@acme.test", password="long enough pw", totp_secret=new_totp_secret())
    d = str(cfg.data_dir)
    assert bpcd_main(["--data-dir", d, "project", "add", "api", "--name", "API"]) == 0
    svc = open_services(cfg)
    svc.ledger.append("api", type="scan", actor_kind="ci", assurance="ci_verified", idempotency_key="s1",
                      attrs={"name": "semgrep"})
    svc.ledger.close()
    assert bpcd_main(["--data-dir", d, "controls", "status", "api"]) == 0
    assert "BPC-SCAN-01  satisfied" in capsys.readouterr().out
    assert bpcd_main(["--data-dir", d, "controls", "status", "nope"]) == 1
    assert "no project" in capsys.readouterr().err


@pytest.mark.parametrize("fw", [f.id for f in frameworks.FRAMEWORKS.values() if f.file.startswith("nist")])
def test_a_nist_catalog_that_changed_is_refused(fw, tmp_path, monkeypatch):
    shutil.copytree(frameworks.CATALOG_DIR, tmp_path / "catalogs")
    target = tmp_path / "catalogs" / frameworks.FRAMEWORKS[fw].file
    raw = target.read_bytes()
    target.write_bytes(raw.replace(b"the ", b"some ", 1))
    assert target.read_bytes() != raw
    monkeypatch.setattr(frameworks, "CATALOG_DIR", tmp_path / "catalogs")
    frameworks.catalog.cache_clear()
    frameworks.requirements.cache_clear()
    try:
        with pytest.raises(frameworks.FrameworkError, match="pinned sha256"):
            frameworks.requirements(fw)
        with pytest.raises(frameworks.FrameworkError, match="unknown framework"):
            frameworks.catalog("pci-dss")
    finally:
        frameworks.catalog.cache_clear()
        frameworks.requirements.cache_clear()


def test_mapping_targets_point_at_a_catalog_not_a_description():
    cs = default_controls()
    for fw in frameworks.FRAMEWORKS.values():
        href = mapping_collection(cs, fw.id)["mapping-collection"]["mappings"][0]["target-resource"]["href"]
        assert " " not in href and href.endswith(".json"), (fw.id, href)
        assert href.startswith("https://github.com/usnistgov/") == fw.file.startswith("nist/"), fw.id


def test_our_catalogs_match_their_generator_and_validate():
    import importlib.util

    spec = importlib.util.spec_from_file_location("build_catalogs", frameworks.CATALOG_DIR.parents[3] / "tools" /
                                                  "build_catalogs.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    for key, cat_spec in build.CATALOGS.items():
        path = frameworks.CATALOG_DIR / "bpc" / f"{key}.json"
        expected = json.dumps(build.catalog(key, cat_spec), indent=1, ensure_ascii=False) + "\n"
        assert path.read_text() == expected, f"{path.name} is stale: run python tools/build_catalogs.py"
        assert not list(validator("catalog").iter_errors(json.loads(expected)))


def test_nist_profiles_extracted_from_the_pdfs_validate_and_keep_nist_wording():
    for fw, leaves in (("nist-sp-800-218a", 48), ("nist-ai-600-1", 212)):
        assert not list(validator("catalog").iter_errors({"catalog": frameworks.catalog(fw)})), fw
        assert len(frameworks.requirements(fw)) == leaves, fw
    a = frameworks.requirements("nist-sp-800-218a")
    assert a["PW.3.1"].text.startswith("Analyze data for signs of data poisoning, bias, homogeneity, and tampering")
    assert a["PW.3.1"].group.startswith("PW.3 Confirm the Integrity of Training")
    ssdf = frameworks.requirements("nist-ssdf-1.1")
    assert a["PO.1.1"].text == ssdf["PO.1.1"].text and set(ssdf) < set(a)  # 42 SSDF tasks plus 6 for AI
    g = frameworks.requirements("nist-ai-600-1")
    assert g["GV-1.1-001"].text == ("Align GAI development and use with applicable laws and regulations, including "
                                   "those related to data privacy, copyright and intellectual property law.")
    assert "GV-4.3-001" in g  # printed as GV4.3--001 in the PDF
    act = next(c for grp in frameworks.catalog("nist-ai-600-1")["groups"] for sub in grp["groups"]
               for c in sub["controls"] if c["id"] == "MS-2.11-002")
    assert {p["value"] for p in act["props"]} == {"Harmful Bias and Homogenization",
                                                  "Dangerous, Violent, or Hateful Content"}


@pytest.mark.skipif(not __import__("os").environ.get("BPC_NIST_PDF_DIR"),
                    reason="set BPC_NIST_PDF_DIR to a folder holding NIST.SP.800-218A.pdf and NIST.AI.600-1.pdf")
def test_nist_profiles_regenerate_byte_for_byte_from_the_pdfs(tmp_path, monkeypatch):
    import importlib.util
    import os
    from pathlib import Path

    spec = importlib.util.spec_from_file_location("build_nist_profiles", frameworks.CATALOG_DIR.parents[3] / "tools"
                                                  / "build_nist_profiles.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    monkeypatch.setattr(build, "OUT", tmp_path)
    pdfs = Path(os.environ["BPC_NIST_PDF_DIR"])
    build.main([str(pdfs / "NIST.SP.800-218A.pdf"), str(pdfs / "NIST.AI.600-1.pdf")])
    for name in ("nist-sp-800-218a.json", "nist-ai-600-1.json"):
        assert (tmp_path / name).read_bytes() == (frameworks.CATALOG_DIR / "nist-derived" / name).read_bytes(), name
