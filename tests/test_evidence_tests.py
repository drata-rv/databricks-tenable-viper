import json
import pathlib
import re
from datetime import timedelta

import create_drafts as cd
import pytest
import render
import rules
from test_create_drafts import Fake, Reply
from test_evidence import F, H, NOW, ev, iso

from vipr_drata.evidence import assertions as A
from vipr_drata.evidence import schema as evidence_schema

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG = json.loads((ROOT / "custom-tests" / "evidence_catalog.json").read_text())
PROPS = json.loads(evidence_schema.PATH.read_text())["properties"]
BY_ID = {t["id"]: t for t in CATALOG}
CLEAN = ev([F(1, "critical", hasOwner=True), F(2, "high", ignored=False), F(3, "high", ignored=True, ignoredBy="Rule", ignoredType="automation_rule"),
            F(4, "high", open=False, closedAt=iso(-3), closedAfterSla=False, slaDate=iso(-1), firstSeen=iso(-20)),
            F(5, "high", severityChanged=True)],
           [H("host-1", 1), H("host-2", 2)], history={"cadenceKnown": True, "historyBatchDays": 9, "scanDaysCovered": 9, "longestGapDays": 1})


def scored(test, records, now=NOW):
    return [(r, rules.evaluate(test["condition"], r, now)) for r in records if rules.evaluate(test["filter"]["evaluator"], r, now)]


def test_committed_catalog_and_document_are_generated_from_the_assertions():
    assert json.loads((ROOT / "custom-tests" / "evidence_catalog.json").read_text()) == render.evidence_catalog()
    assert (ROOT / "custom-tests" / "evidence.md").read_text() == render.render_evidence()
    assert [t["id"] for t in CATALOG] == [a.id for a in A.ASSERTIONS]
    for t, a in zip(CATALOG, A.ASSERTIONS):
        assert t["controls"] == [{"id": c, "name": n} for c, n in a.controls] and t["description"] == a.description


@pytest.mark.parametrize("test", CATALOG, ids=lambda t: t["id"])
def test_catalog_entries_are_valid_for_the_schema_and_editor_limits(test):
    for rule in (test["filter"]["evaluator"], test["condition"]):
        assert rules.check(rule, PROPS) == []
        assert rules.count_conditions(rule) <= rules.MAX_CONDITIONS and len(render.fmt(rule).splitlines()) <= rules.MAX_LINES
    assert test["filter"]["mode"] == "inclusion" and test["editor"] == "Builder" and test["controls"] and len(test["name"]) <= 80
    hidden = rules.NESTED_OPS | {"in", "notIn", "intersectsAny", "intersectsAll"}
    assert not {c["operator"] for c in test["filter"]["evaluator"]["all"] + test["condition"]["all"]} & hidden


def test_names_are_unique_and_cannot_clash_with_the_vipr_connection_tests():
    names = [t["name"] for t in CATALOG]
    old = {t["name"] for t in json.loads((ROOT / "custom-tests" / "catalog.json").read_text())}
    assert len(set(names)) == len(names) and not set(names) & old


def test_every_test_passes_on_clean_data_and_scores_only_its_own_assertion():
    for t in CATALOG:
        results = scored(t, CLEAN.records)
        assert results and all(ok for _, ok in results), t["id"]
        assert {r["assertionId"] for r, _ in results} == {t["id"]}
        assert len(results) <= 50


def test_a_failing_assertion_fails_through_its_exception_rows():
    e = ev([F(1, slaBreached=True, slaDate=iso(-2)), F(2, slaBreached=True, slaDate=iso(-1)), F(3)], [H("a", 1)])
    results = scored(BY_ID["open-within-sla"], e.records)
    failing = {r["id"] for r, ok in results if not ok}
    assert failing == {"vipr-ev-open-within-sla-exception-001", "vipr-ev-open-within-sla-exception-002"}
    assert all(ok for _, ok in scored(BY_ID["findings-ticketed"], e.records))
    assert [r["displayName"] for r, ok in results if not ok][0].startswith("SILK-0000001 - High")


def test_a_stopped_sync_fails_only_the_reconciliation_test_and_leaves_the_others_empty():
    later = NOW + timedelta(days=10)
    for t in CATALOG:
        verdicts = [ok for _, ok in scored(t, CLEAN.records, later)]
        if t["id"] == "data-reconciled":
            assert verdicts and not any(verdicts)
        else:
            assert verdicts == []


def test_evidence_file_size_does_not_grow_with_the_data():
    big = ev([F(i, "critical", slaBreached=True, slaDate=iso(-3), missingTicket=True, hasOwner=False) for i in range(1, 4000)],
             [H("h%d" % i, 30) for i in range(1500)])
    for t in CATALOG:
        assert len(scored(t, big.records)) <= 50, t["id"]


def drafts(tmp_path, monkeypatch, *extra, fake=None, catalog="evidence_catalog.json"):
    monkeypatch.setenv("DRATA_DEPLOY_API_KEY", "deploy-key")
    monkeypatch.setenv("DRATA_CONNECTION_ID", "32")
    monkeypatch.setenv("DRATA_RESOURCE_ID", "5")
    monkeypatch.setenv("EVIDENCE_CONNECTION_ID", "41")
    monkeypatch.setenv("EVIDENCE_RESOURCE_ID", "7")
    monkeypatch.setattr(cd, "STATE", tmp_path / "output" / "custom-test-drafts.json")
    fake = fake or Fake({("GET", "/custom-connections/%d?expand[]=customResources" % i):
                         [Reply(200, {"id": i, "clientAlias": "Vipr_Evidence", "customResources": [{"id": 7, "name": "Evidence"}]})] for i in (41, 55)})
    return cd.main(["--catalog", catalog, *extra], session=fake), fake


def test_the_drafts_tool_creates_the_evidence_catalog_with_its_own_state_file(tmp_path, monkeypatch):
    rc, fake = drafts(tmp_path, monkeypatch)
    assert rc == 0 and fake.created == len(CATALOG) == len(A.ASSERTIONS)
    first = [c for c in fake.writes("/monitoring-tests") if not c[1].endswith("recipe")]
    assert {c[2]["name"] for c in first} == {t["name"] for t in CATALOG} and all(c[2]["connectionIds"] == [41] for c in first)
    state = tmp_path / "output" / "custom-test-drafts-evidence_catalog.json"
    assert state.exists() and not (tmp_path / "output" / "custom-test-drafts.json").exists()
    assert set(json.loads(state.read_text())["tests"]) == {t["id"] for t in CATALOG}


def test_the_evidence_drafts_never_default_to_the_vipr_connection(tmp_path, monkeypatch):
    rc, fake = drafts(tmp_path, monkeypatch)
    monkeypatch.delenv("EVIDENCE_CONNECTION_ID")
    fake = Fake()
    assert cd.main(["--catalog", "evidence_catalog.json"], session=fake) == 2 and fake.created == 0


def test_the_evidence_drafts_refuse_the_vipr_connection_even_when_passed(tmp_path, monkeypatch):
    rc, fake = drafts(tmp_path, monkeypatch, "--connection-id", "32")
    assert rc == 2 and fake.created == 0
    rc, fake = drafts(tmp_path, monkeypatch, "--connection-id", "55")
    assert rc == 0 and all(c[2]["connectionIds"] == [55] for c in fake.writes("/monitoring-tests") if not c[1].endswith("recipe"))


def test_the_drafts_tool_validates_every_evidence_recipe_before_creating_any(tmp_path, monkeypatch):
    rc, fake = drafts(tmp_path, monkeypatch, "--dry-run")
    assert rc == 0 and fake.created == 0 and len(fake.writes("/action-validate-recipe")) == len(CATALOG)
    recipe = fake.writes("/action-validate-recipe")[0][2]["recipe"]
    (res,) = recipe["providers"][0]["resources"]
    assert res["evaluator"] == CATALOG[0]["condition"] and res["filteringCriteria"]["evaluator"] == CATALOG[0]["filter"]["evaluator"]


def test_the_default_catalog_is_unchanged():
    assert len(cd.load_catalog()) == 18 and cd.load_catalog(None, "evidence_catalog.json")[0]["id"] == "scan-activity"
    with pytest.raises(Exception):
        cd.load_catalog("nope", "evidence_catalog.json")


def test_every_test_skips_vacant_placeholders_and_keeps_the_evidence_inside_its_bound():
    from vipr_drata.evidence.build import vacant_records
    from vipr_drata.evidence.policy import Policy

    full = CLEAN.records + vacant_records(CLEAN.records, Policy())
    for t in CATALOG:
        got = scored(t, full)
        assert got and all(r["recordKind"] != "vacant" for r, _ in got) and len(got) <= 50, t["id"]
        assert any(c["fact"] == "recordKind" and c["operator"] == "notEqual" for c in t["filter"]["evaluator"]["all"])


SIMPLE = json.loads((ROOT / "custom-tests" / "evidence_simple_catalog.json").read_text())


@pytest.mark.parametrize("test", SIMPLE, ids=lambda t: t["id"])
def test_simple_tests_are_valid_and_named_apart_from_the_other_catalogs(test):
    for rule in (test["filter"]["evaluator"], test["condition"]):
        assert rules.check(rule, PROPS) == [] and rules.count_conditions(rule) <= rules.MAX_CONDITIONS
    assert test["filter"]["mode"] == "inclusion" and test["editor"] == "Builder" and test["controls"] and len(test["name"]) <= 80
    others = {t["name"] for t in CATALOG} | {t["name"] for t in json.loads((ROOT / "custom-tests" / "catalog.json").read_text())}
    assert test["name"] not in others and len({t["name"] for t in SIMPLE}) == len(SIMPLE) == 2


def test_the_simple_tests_pass_on_clean_data_and_fail_on_failing_or_stale_items():
    refreshed, healthy = SIMPLE
    results = scored(refreshed, CLEAN.records)
    assert results and all(ok for _, ok in results) and len(results) == len(CLEAN.records)
    results = scored(healthy, CLEAN.records)
    assert results and all(ok for _, ok in results)
    failing = [dict(r, compliant=False) for r in CLEAN.records[:2]] + CLEAN.records[2:]
    assert [ok for _, ok in scored(healthy, failing)].count(False) == 2
    stale = [dict(r, generatedAt=iso(-5)) for r in CLEAN.records]
    assert not any(ok for _, ok in scored(refreshed, stale)) and scored(healthy, stale) == []
    vacant = dict(CLEAN.records[0], recordKind="vacant", compliant=True, generatedAt=iso(-9))
    assert scored(refreshed, [vacant]) == [] and scored(healthy, [vacant]) == []


def test_the_drafts_tool_creates_the_simple_tests_with_their_own_state_file(tmp_path, monkeypatch):
    rc, fake = drafts(tmp_path, monkeypatch, catalog="evidence_simple_catalog.json")
    assert rc == 0 and fake.created == 2
    first = [c for c in fake.writes("/monitoring-tests") if not c[1].endswith("recipe")]
    assert {c[2]["name"] for c in first} == {t["name"] for t in SIMPLE} and all(c[2]["connectionIds"] == [41] for c in first)
    assert (tmp_path / "output" / "custom-test-drafts-evidence_simple_catalog.json").exists()


def test_a_prod_evidence_connection_may_share_a_number_with_the_sandbox_main_connection(tmp_path, monkeypatch):
    monkeypatch.setenv("DRATA_DEPLOY_API_KEY_PROD", "prod-deploy")
    monkeypatch.delenv("DRATA_PROD", raising=False)
    fake = Fake({("GET", "/custom-connections/32?expand[]=customResources"):
                 [Reply(200, {"id": 32, "clientAlias": "Vipr_Evidence", "customResources": [{"id": 1, "name": "Evidence"}]})]})
    rc, fake = drafts(tmp_path, monkeypatch, "--prod", "--connection-id", "32", "--resource-id", "1", fake=fake, catalog="evidence_simple_catalog.json")
    assert rc == 0 and fake.created == 2 and fake.headers["Authorization"] == "Bearer prod-deploy"
    monkeypatch.setenv("DRATA_PROD", "true")
    rc, fake = drafts(tmp_path, monkeypatch, "--prod", "--connection-id", "32", "--resource-id", "1", catalog="evidence_simple_catalog.json")
    assert rc == 2 and fake.created == 0


DESCRIPTION_RULE = re.compile(r"\b(pass|passes|passed|fail|fails|failed|every|skipped|empty|no)\b", re.I)


@pytest.mark.parametrize("test", CATALOG + SIMPLE, ids=lambda t: t["id"])
def test_descriptions_state_the_purpose_and_the_evaluation_without_outcome_wording(test):
    text = cd.description_of(test)
    assert test["description"].startswith("Verifies that ") and "Each item is " in test["description"]
    assert not DESCRIPTION_RULE.search(test["description"]) and "\n\n" not in test["description"]
    assert text.startswith(test["description"]) and text.count("\n\n") <= 1 and (not test.get("note") or test["note"] not in text)
