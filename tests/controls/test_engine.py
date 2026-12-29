"""Controls engine: assurance floors, freshness, per-PR checks over a population, requirement roll-up."""

import copy
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from bpc.controls import engine
from bpc.controls.laws import installed
from bpc.controls.engine import (ORG_PROJECT, ControlError, default_controls, evaluate, parse_controls,
                                 requirement_status)
from bpc.core.timefmt import TS_FORMAT
from bpc.server.github import GitHubSync

from ..docs.test_provenance import P, REPO, agent, ci, make_pr
from ..fake_github import API, FakeGitHub, FakePR, commit, review


def later(days):
    return (datetime.now(UTC) + timedelta(days=days)).strftime(TS_FORMAT)


def by_id(results):
    return {r.control: r for r in results}


def sync(ledger, *prs):
    gh = FakeGitHub()
    for pr in prs:
        gh.add(REPO, pr)
    GitHubSync(ledger, client=gh.client(), api=API).sync_repo(P, REPO)


def put(ledger, rtype, assurance, project=P, **attrs):
    kind = {"declared": "agent", "ci_verified": "ci", "human_mfa": "human"}.get(assurance, "system")
    return ledger.append(project, type=rtype, actor="someone@acme.test", actor_kind=kind, assurance=assurance,
                         idempotency_key=uuid.uuid4().hex, attrs=attrs).record["seq"]


def human_pr(number, reviews, merged=True):
    """A PR without AI trailers, by carol."""
    sha = f"{number:02d}" * 20
    return FakePR(number, f"Fix {number}", "carol", sha, head_ref=f"fix-{number}",
                  commits=[commit(sha, "fix", date="2026-10-24T09:00:00Z")], reviews=reviews,
                  merged_at="2026-10-24T11:00:00Z" if merged else None, merged_by="dave" if merged else None,
                  merge_commit_sha=f"{number + 50:02d}" * 20 if merged else None)


# ── controls file ────────────────────────────────────────────────────────────


def test_the_default_controls_load_and_every_mapping_resolves():
    cs = default_controls()
    assert len(cs.controls) == 14 and cs.get("BPC-CHG-01").rule["kind"] == "pr_check"
    assert {m["framework"] for c in cs.controls for m in c.mappings} == {
        "nist-ssdf-1.1", "nist-ai-rmf-1.0", "aicpa-tsc-2017", "iso-27001-2022-a8", "slsa-1.2",
        "nist-sp-800-218a", "nist-ai-600-1", "iso-42001-2023", "eu-ai-act-2024", "nydfs-500-2023", "sox-itgc",
        "naic-668", "owasp-asvs-5.0", *installed()}
    # 800-218A keeps SSDF's task ids, so each SSDF mapping holds for the profile too
    for c in cs.controls:
        ssdf = {(m["requirement"], m["relationship"]) for m in c.mappings if m["framework"] == "nist-ssdf-1.1"}
        assert ssdf == {(m["requirement"], m["relationship"]) for m in c.mappings
                        if m["framework"] == "nist-sp-800-218a"}, c.id


def test_ai_specific_ssdf_tasks_are_reported_not_covered_rather_than_claimed(ledger):
    cs = default_controls()
    reqs = {r["requirement"]: r for r in requirement_status(evaluate(ledger, P, cs), cs, "nist-sp-800-218a")}
    assert len(reqs) == 48
    for task in ("PO.5.3", "PS.1.2", "PS.1.3", "PW.3.1", "PW.3.2", "PW.3.3"):  # training-data integrity
        assert reqs[task]["status"] == "not_covered", task
    gai = {r["requirement"]: r for r in requirement_status(evaluate(ledger, P, cs), cs, "nist-ai-600-1")}
    assert len(gai) == 212 and {c["control"] for c in gai["MS-2.6-004"]["controls"]} == {"BPC-AGT-02"}


def test_regulatory_catalogs_roll_up_and_say_what_the_controls_do_not_cover(ledger):
    sync(ledger, make_pr())
    ci(ledger)
    cs = default_controls()
    results = evaluate(ledger, P, cs)

    def status(fw):
        return {r["requirement"]: r["status"] for r in requirement_status(results, cs, fw)}

    sox = status("sox-itgc")
    assert len(sox) == 14 and sox["PC-2"] == "met" and sox["PC-3"] == "gap"  # no release gate yet
    assert sox["CO-2"] == "not_covered"  # backups are outside what bpcd sees
    nydfs = status("nydfs-500-2023")
    assert len(nydfs) == 16 and nydfs["sec-500.8"] == "met" and nydfs["sec-500.15"] == "not_covered"
    eu = status("eu-ai-act-2024")
    assert len(eu) == 24 and [k for k, v in eu.items() if v != "not_covered"] == ["Art.4"]
    assert len(status("iso-42001-2023")) == 38 and status("naic-668")["sec-4.D"] == "gap"


@pytest.mark.parametrize("mutate, message", [
    (lambda c: c.update(rule={"kind": "magic"}), "unknown rule kind"),
    (lambda c: c["rule"].update(checks=["vibes"]), "checks must"),
    (lambda c: c["rule"].update(window_days=0), "window_days"),
    (lambda c: c["mappings"].append({"framework": "made-up", "requirement": "X", "relationship": "subset-of"}),
     "unknown framework"),
    (lambda c: c["mappings"].append({"framework": "nist-ssdf-1.1", "requirement": "PO.9.9",
                                     "relationship": "subset-of"}), "no requirement"),
    (lambda c: c["mappings"][0].update(relationship="sort-of"), "relationship"),
    (lambda c: c.pop("owner"), "owner is required"),
])
def test_a_broken_controls_file_is_refused(mutate, message):
    data = json.loads(engine.DEFAULT_CONTROLS.read_text())
    mutate(data["controls"][0])
    with pytest.raises(ControlError, match=message):
        parse_controls(data)


@pytest.mark.parametrize("rule, message", [
    ({"kind": "evidence", "types": ["scan"], "assurance": ["root"], "freshness_days": 7}, "assurance"),
    ({"kind": "evidence", "types": [], "assurance": ["declared"], "freshness_days": 7}, "types"),
    ({"kind": "evidence", "types": ["scan"], "assurance": ["declared"], "freshness_days": 0}, "freshness_days"),
    ({"kind": "evidence", "types": ["scan"], "assurance": ["declared"], "freshness_days": 7, "attrs": {"x": []}},
     "attrs"),
    ({"kind": "pr_check", "checks": ["independent-approval"], "window_days": 9, "only_ai": "yes"}, "only_ai"),
])
def test_evidence_rules_are_validated(rule, message):
    data = json.loads(engine.DEFAULT_CONTROLS.read_text())
    data["controls"][0]["rule"] = rule
    with pytest.raises(ControlError, match=message):
        parse_controls(data)


def test_duplicate_ids_and_empty_sets_are_refused():
    data = json.loads(engine.DEFAULT_CONTROLS.read_text())
    data["controls"].append(copy.deepcopy(data["controls"][0]))
    with pytest.raises(ControlError, match="duplicate"):
        parse_controls(data)
    with pytest.raises(ControlError, match="no controls"):
        parse_controls({"controls": []})


# ── change controls ──────────────────────────────────────────────────────────


def test_a_well_reviewed_ai_assisted_pr_satisfies_the_change_controls(ledger):
    sync(ledger, make_pr())
    agent(ledger, "agent_session", branch="feat/rl", model="claude-opus-5-5")
    ci(ledger)
    res = by_id(evaluate(ledger, P))
    for cid in ("BPC-CHG-01", "BPC-CHG-02", "BPC-CI-01", "BPC-AGT-02"):
        assert res[cid].status == "satisfied" and res[cid].population == 1, (cid, res[cid].detail)
    merge_seq = next(r["seq"] for r in ledger.records(P) if r["type"] == "merge")
    assert merge_seq in res["BPC-CHG-01"].cite
    approval = next(r["seq"] for r in ledger.records(P) if r["type"] == "approval")
    assert approval in res["BPC-CHG-01"].cite
    assert res["BPC-AGT-01"].status == "satisfied"  # the declared agent session


def test_self_approval_and_missing_ci_fail_with_the_offending_prs_listed(ledger):
    sync(ledger, make_pr(), human_pr(8, [review(3, "carol", "APPROVED", "08" * 20)]))
    ci(ledger)  # CI for PR 7 only
    res = by_id(evaluate(ledger, P))
    chg = res["BPC-CHG-01"]
    assert (chg.status, chg.population, chg.failing_count) == ("failing", 2, 1)
    assert chg.failing == [{"repo": REPO, "pr": 8, "merge_seq": chg.failing[0]["merge_seq"],
                            "failed": ["independent-approval"]}]
    assert [f["pr"] for f in res["BPC-CI-01"].failing] == [8]
    # PR 8 has no AI involvement, so the AI review control only looks at PR 7
    assert res["BPC-AGT-02"].status == "satisfied" and res["BPC-AGT-02"].population == 1


def test_no_merges_means_no_population_not_a_pass(ledger):
    sync(ledger, make_pr(merged=False))
    res = by_id(evaluate(ledger, P))
    assert res["BPC-CHG-01"].status == "no_population" and res["BPC-CHG-01"].cite == []
    sync_only_human = human_pr(9, [review(4, "dave", "APPROVED", "09" * 20)])
    sync(ledger, sync_only_human)
    res = by_id(evaluate(ledger, P))
    assert res["BPC-CHG-01"].status == "satisfied" and res["BPC-AGT-02"].status == "no_population"


def test_merges_outside_the_window_do_not_count(ledger):
    sync(ledger, human_pr(8, [review(3, "carol", "APPROVED", "08" * 20)]))
    assert by_id(evaluate(ledger, P))["BPC-CHG-01"].status == "failing"
    assert by_id(evaluate(ledger, P, as_of=later(91)))["BPC-CHG-01"].status == "no_population"


def test_a_merge_without_its_change_record_fails_rather_than_passes(ledger):
    put(ledger, "merge", "platform_verified", repo=REPO, pr=42, head_sha="ab" * 20, merge_commit_sha="cd" * 20)
    chg = by_id(evaluate(ledger, P))["BPC-CHG-01"]
    assert chg.status == "failing" and chg.failing[0]["failed"] == ["change-record"]


# ── evidence controls ────────────────────────────────────────────────────────


def test_an_agent_declaring_a_scan_does_not_satisfy_a_ci_verified_control(ledger):
    put(ledger, "scan", "declared", name="semgrep", status="passed")
    assert by_id(evaluate(ledger, P))["BPC-SCAN-01"].status == "failing"
    seq = put(ledger, "scan", "ci_verified", name="semgrep", status="passed")
    scan = by_id(evaluate(ledger, P))["BPC-SCAN-01"]
    assert scan.status == "satisfied" and scan.cite == [seq] and scan.population == 1


def test_evidence_goes_stale_after_its_freshness_window(ledger):
    seq = put(ledger, "scan", "ci_verified", name="semgrep")
    assert by_id(evaluate(ledger, P, as_of=later(13)))["BPC-SCAN-01"].status == "satisfied"
    stale = by_id(evaluate(ledger, P, as_of=later(15)))["BPC-SCAN-01"]
    assert stale.status == "stale" and stale.cite == [seq] and stale.last_evidence


def scanned(ledger, client_ts):
    return ledger.append(P, type="scan", actor="ci@acme.test", actor_kind="ci", assurance="ci_verified", client_ts=client_ts,
                         idempotency_key=uuid.uuid4().hex, attrs={"name": "semgrep"}).record


def test_evidence_that_arrives_late_is_as_old_as_the_sender_says(ledger):
    """A scan the Action kept through an outage and sent later was made when the sender made it."""
    old = scanned(ledger, later(-40))
    res = by_id(evaluate(ledger, P))["BPC-SCAN-01"]
    assert (res.status, res.cite, res.last_evidence) == ("stale", [old["seq"]], old["client_ts"])


def test_a_late_record_does_not_hide_a_newer_scan(ledger):
    new = scanned(ledger, later(-1))
    scanned(ledger, later(-40))
    res = by_id(evaluate(ledger, P))["BPC-SCAN-01"]
    assert (res.status, res.cite, res.last_evidence) == ("satisfied", [new["seq"]], new["client_ts"])


@pytest.mark.parametrize("client_ts", [None, later(400)])
def test_the_sender_s_time_never_makes_evidence_fresher(ledger, client_ts):
    rec = scanned(ledger, client_ts)
    assert by_id(evaluate(ledger, P, as_of=later(13)))["BPC-SCAN-01"].status == "satisfied"
    stale = by_id(evaluate(ledger, P, as_of=later(15)))["BPC-SCAN-01"]
    assert (stale.status, stale.last_evidence) == ("stale", rec["received_ts"])


def test_a_stored_time_in_other_digits_is_read_as_the_time_it_names(ledger):
    """The ledger took these up to 0.4.1; as text they sort after every time in ASCII digits."""
    rec = {**scanned(ledger, None), "client_ts": "\uff12\uff10\uff10\uff10-01-01T00:00:00.000000Z"}
    assert engine.made_at(rec) == "2000-01-01T00:00:00.000000Z"


@pytest.mark.parametrize("client_ts", ["", "yesterday", "2020-01-01", "2020-01-01T00:00:00.000000", "2020-01-01T00:00:00+00:00",
                                       "2020-13-01T00:00:00.000000Z", 0])
def test_a_time_the_ledger_would_not_take_is_not_used(ledger, client_ts):
    """The ledger refuses these on the way in; a record that has one all the same keeps the server's time."""
    rec = {**scanned(ledger, None), "client_ts": client_ts}
    assert engine.made_at(rec) == rec["received_ts"]


def test_attribute_filters_pick_the_right_policy(ledger):
    put(ledger, "policy_approval", "human_mfa", policy="ai-use", version="3")
    res = by_id(evaluate(ledger, P))
    assert res["BPC-POL-02"].status == "satisfied" and res["BPC-POL-01"].status == "failing"


def test_evaluation_ignores_records_after_the_cut_off(ledger):
    first = put(ledger, "sbom", "ci_verified", name="syft")
    as_of = ledger.get(P, first)["received_ts"]
    put(ledger, "scan", "ci_verified", name="semgrep")
    past = by_id(evaluate(ledger, P, as_of=as_of))
    assert past["BPC-SBOM-01"].status == "satisfied" and past["BPC-SCAN-01"].status == "failing"
    assert by_id(evaluate(ledger, P, upto_seq=first))["BPC-SCAN-01"].status == "failing"
    with pytest.raises(ValueError, match="UTC"):
        evaluate(ledger, P, as_of="yesterday")


def test_pr_checks_judged_as_of_a_time_ignore_later_ci(ledger):
    sync(ledger, make_pr())
    cut = max(r["received_ts"] for r in ledger.records(P))
    ci(ledger)  # CI result for the final head arrives after the cut-off
    assert by_id(evaluate(ledger, P, as_of=cut))["BPC-CI-01"].status == "failing"
    assert by_id(evaluate(ledger, P))["BPC-CI-01"].status == "satisfied"


def day(days):
    return (datetime.now(UTC) + timedelta(days=days)).date().isoformat()


def test_org_wide_records_count_for_every_project_and_are_cited_in_the_org_chain(ledger):
    seq = put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="secure-development", version="1")
    put(ledger, "policy_approval", "declared", project=ORG_PROJECT, policy="ai-use", version="1")  # not human_mfa
    for project in (P, "other"):
        res = by_id(evaluate(ledger, project))
        assert res["BPC-POL-01"].status == "satisfied", project
        assert (res["BPC-POL-01"].cite, res["BPC-POL-01"].cite_org) == ([], [seq])
        assert res["BPC-POL-02"].status == "failing"
    before = ledger.get(ORG_PROJECT, seq)["received_ts"]
    earlier = (datetime.strptime(before, TS_FORMAT) - timedelta(seconds=1)).strftime(TS_FORMAT)
    assert by_id(evaluate(ledger, P, as_of=earlier))["BPC-POL-01"].status == "failing"
    own = put(ledger, "policy_approval", "human_mfa", policy="secure-development", version="2")
    assert by_id(evaluate(ledger, P))["BPC-POL-01"].cite == [own]  # the newest wins, from either chain
    org = by_id(evaluate(ledger, ORG_PROJECT))["BPC-POL-01"]
    assert org.status == "satisfied" and org.cite == [seq] and org.cite_org == []


@pytest.mark.parametrize("expires, status", [
    (None, "satisfied"), ("2999-12-31", "satisfied"), ("today", "satisfied"),
    ("yesterday", "failing"), ("2001-01-01", "failing"), ("soon", "failing"), ("2999-1-1", "failing"), (20991231, "failing"),
])
def test_expired_or_malformed_evidence_does_not_count(ledger, expires, status):
    when = {"today": day(0), "yesterday": day(-1)}.get(expires, expires)
    put(ledger, "evidence", "declared", name="security-training", **({} if when is None else {"expires": when}))
    assert by_id(evaluate(ledger, P))["BPC-TRN-01"].status == status


def accept(ledger, control="BPC-SBOM-01", **over):
    attrs = {"control": control, "decision": "approved", "requested_by": "dev@acme.test",
             "approved_by": "ao@acme.test", "owner": "Head of Platform", "reason": "tooling next sprint",
             "expires": day(30), **over}
    return ledger.append(P, type="risk_acceptance", actor="ao@acme.test", actor_kind="human",
                         assurance=over.pop("assurance", "human_mfa"), idempotency_key=uuid.uuid4().hex,
                         attrs={k: v for k, v in attrs.items() if v is not None and k != "assurance"}).record["seq"]


@pytest.mark.parametrize("over", [
    {"approved_by": "dev@acme.test"},  # the requester approved it
    {"decision": "rejected"},
    {"expires": None},  # an acceptance must end
    {"expires": "2001-01-01"},
    {"expires": "later"},
    {"control": "BPC-SCAN-01"},  # a different control
    {"assurance": "declared"},  # not a portal decision with MFA
])
def test_only_an_active_two_person_mfa_acceptance_covers_a_failing_control(ledger, over):
    accept(ledger, **over)
    assert by_id(evaluate(ledger, P))["BPC-SBOM-01"].status == "failing"


def test_risk_acceptance_covers_failing_and_stale_controls_and_rolls_up_as_accepted(ledger):
    cs = default_controls()
    seq = accept(ledger)
    res = by_id(evaluate(ledger, P, cs))["BPC-SBOM-01"]
    assert res.status == "risk_accepted" and res.cite == [seq]
    assert "Head of Platform" in res.detail and "ao@acme.test" in res.detail and res.detail.startswith("No sbom")
    ssdf = {r["requirement"]: r["status"] for r in requirement_status(evaluate(ledger, P, cs), cs, "nist-ssdf-1.1")}
    assert ssdf["PS.3.2"] == "accepted"
    assert by_id(evaluate(ledger, P, cs, as_of=later(31)))["BPC-SBOM-01"].status == "failing"  # lapsed
    scan = put(ledger, "scan", "ci_verified", name="semgrep")
    acc = accept(ledger, control="BPC-SCAN-01", expires=day(60))
    stale = by_id(evaluate(ledger, P, cs, as_of=later(20)))["BPC-SCAN-01"]
    assert stale.status == "risk_accepted" and stale.cite == [scan, acc]
    assert by_id(evaluate(ledger, P, cs))["BPC-SCAN-01"].status == "satisfied"  # nothing to accept
    assert by_id(evaluate(ledger, P, cs))["BPC-SCAN-01"].cite == [scan]


def test_a_gap_outranks_an_accepted_risk_in_the_roll_up():
    results = [engine.ControlResult("BPC-SCAN-01", "", "risk_accepted", ""),
               engine.ControlResult("BPC-CHG-01", "", "failing", ""),
               engine.ControlResult("BPC-AGT-02", "", "satisfied", "")]
    cs = default_controls()
    pw72 = next(r for r in requirement_status(results, cs, "nist-ssdf-1.1") if r["requirement"] == "PW.7.2")
    assert pw72["status"] == "gap"
    results[1].status = "stale"
    assert next(r for r in requirement_status(results, cs, "nist-ssdf-1.1")
                if r["requirement"] == "PW.7.2")["status"] == "attention"
    results[1].status = "satisfied"
    assert next(r for r in requirement_status(results, cs, "nist-ssdf-1.1")
                if r["requirement"] == "PW.7.2")["status"] == "accepted"


# ── requirements ─────────────────────────────────────────────────────────────


def test_requirements_roll_up_from_their_controls(ledger):
    sync(ledger, make_pr())
    ci(ledger)
    put(ledger, "scan", "ci_verified", name="semgrep")
    cs = default_controls()
    results = evaluate(ledger, P, cs)
    ssdf = {r["requirement"]: r for r in requirement_status(results, cs, "nist-ssdf-1.1")}
    assert len(ssdf) == 42
    assert ssdf["PW.8.2"]["status"] == "met"  # BPC-CI-01
    assert ssdf["PS.3.2"]["status"] == "gap"  # no SBOM
    assert ssdf["PO.5.1"]["status"] == "not_covered" and ssdf["PO.5.1"]["controls"] == []
    assert {c["control"] for c in ssdf["PW.7.2"]["controls"]} == {"BPC-CHG-01", "BPC-SCAN-01", "BPC-AGT-02"}
    put(ledger, "scan", "ci_verified", name="semgrep")
    stale = requirement_status(evaluate(ledger, P, cs, as_of=later(20)), cs, "nist-ssdf-1.1")
    assert next(r for r in stale if r["requirement"] == "RV.1.2")["status"] == "attention"


def test_no_activity_when_mapped_controls_had_nothing_to_judge(ledger):
    cs = default_controls()
    slsa = {r["requirement"]: r["status"] for r in requirement_status(evaluate(ledger, P, cs), cs, "slsa-1.2")}
    assert slsa["source-l4"] == "no_activity" and slsa["build-l3"] == "not_covered"
    assert slsa["build-l1"] == "gap"  # no attested build at all


def test_controls_from_a_file(tmp_path):
    data = json.loads(engine.DEFAULT_CONTROLS.read_text())
    data["controls"] = data["controls"][:2]
    path = tmp_path / "controls.json"
    path.write_text(json.dumps(data))
    assert [c.id for c in engine.load_controls(path).controls] == ["BPC-CHG-01", "BPC-CHG-02"]
    path.write_text("{not json")
    with pytest.raises(ControlError, match="cannot read"):
        engine.load_controls(path)


def test_the_org_chain_can_be_capped_at_a_checkpoint(ledger):
    first = put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="secure-development", version="1")
    put(ledger, "policy_approval", "human_mfa", project=ORG_PROJECT, policy="ai-use", version="1")
    capped = by_id(evaluate(ledger, P, org_upto_seq=first))
    assert capped["BPC-POL-01"].status == "satisfied" and capped["BPC-POL-02"].status == "failing"
    assert by_id(evaluate(ledger, P))["BPC-POL-02"].status == "satisfied"
    assert by_id(evaluate(ledger, P, org_upto_seq=0))["BPC-POL-01"].status == "failing"


def test_a_control_or_model_that_raises_fails_closed_without_stopping_the_evaluation(ledger, monkeypatch):
    """Defence in depth for review finding H5: whatever a stored record does to one rule, the rest still run."""
    sync(ledger, make_pr())
    baseline = by_id(evaluate(ledger, P))

    def boom(*a, **kw):
        raise TypeError("unhashable type: 'list'")

    monkeypatch.setattr(engine, "build_model", boom)
    broken = by_id(evaluate(ledger, P))
    assert set(broken) == set(baseline)
    for cid, res in broken.items():
        if default_controls().get(cid).rule["kind"] == "pr_check" and baseline[cid].population:
            assert res.status == "failing" and res.failing[0]["failed"] == ["change-record"]
            assert "TypeError" in res.failing[0]["detail"]
        else:
            assert res.status == baseline[cid].status

    monkeypatch.undo()
    monkeypatch.setattr(engine, "_evidence", boom)
    half = by_id(evaluate(ledger, P))
    assert set(half) == set(baseline)
    for cid, res in half.items():
        if default_controls().get(cid).rule["kind"] == "evidence":
            assert res.status == "failing" and "could not be evaluated (TypeError)" in res.detail
        else:
            assert res.status == baseline[cid].status


def test_a_failure_log_entry_cannot_be_split_by_an_agents_repo_name(ledger, monkeypatch, caplog):
    """Agents choose a merge record's attrs, so its repo name may hold line breaks. The entry logged when its
    provenance model (or a control) fails must stay one line: a forged second entry is never written."""
    forged = "acme/app\n2026-01-01 00:00:00 INFO bpc.portal signed in: user 'admin'"
    put(ledger, "merge", "declared", repo=forged, pr=7)

    def boom(*a, **kw):
        raise TypeError("boom")

    monkeypatch.setattr(engine, "build_model", boom)
    monkeypatch.setattr(engine, "_evidence", boom)
    with caplog.at_level("ERROR", logger="bpc.controls"):
        evaluate(ledger, P)
    messages = [r.getMessage() for r in caplog.records if r.name == "bpc.controls"]
    assert any("acme/app\\n2026-01-01" in m for m in messages)  # still there, escaped
    assert any("could not be evaluated" in m for m in messages)
    assert messages and not any("\n" in m or "\r" in m for m in messages)
