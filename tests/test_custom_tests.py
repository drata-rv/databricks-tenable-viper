import json
import pathlib
from datetime import datetime, timedelta, timezone

import pytest
import render
import rules
from helpers import flatten

from vipr_drata.batching import SEVERITIES, build_records

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG = json.loads((ROOT / "custom-tests" / "catalog.json").read_text())
PROPS = json.loads((ROOT / "schemas" / "vipr_unified.schema.json").read_text())["properties"]
NOW = datetime(2026, 10, 1, 12, tzinfo=timezone.utc)
ONE = {sev: 1 for sev in SEVERITIES}


def F(i, sev, **kw):
    row = {"id": "f%d" % i, "viprSeverity": sev, "open": True, "hasTicket": True, "missingTicket": False,
           "slaBreached": False, "firstSeen": (NOW - timedelta(days=5)).isoformat(), "hasOwner": True,
           "slaDate": (NOW + timedelta(days=10)).isoformat(), "viprLastSeenStale": False, "cvssScore": 7.5,
           "severityBelowCvss": False, "severityDiffersFromCvss": False, "inDailyLoad": True, "inFindingsTable": True, "assetResolved": True}
    row.update(kw)
    return row


def records(findings, assets, age_days=1):
    dates = {"findings": NOW - timedelta(days=age_days), "assets": NOW - timedelta(days=age_days)}
    return build_records(findings, assets, now=NOW, finding_partitions=ONE, asset_partitions=1, source_dates=dates)


def scoped(test, recs):
    return {r["id"].replace("vipr-", ""): rules.evaluate(test["condition"], r, NOW)
            for r in recs if rules.evaluate(test["filter"]["evaluator"], r, NOW)}


BY_ID = {t["id"]: t for t in CATALOG}
MIXED = records(
    [F(1, "critical", slaBreached=True, firstSeen=(NOW - timedelta(days=40)).isoformat()),
     F(2, "critical", hasTicket=False, missingTicket=True), F(3, "high", slaBreached=None),
     F(4, "high", open=False), F(5, "medium", slaBreached=True), F(6, "low")],
    [{"id": "a1", "viprLastSeenStale": True, "isActive": True}, {"id": "a2", "viprLastSeenStale": False, "isActive": True}])
HOST = {"id": "a1", "viprLastSeenStale": False, "isActive": True, "hostOpenCriticalCount": 1, "hostSlaBreachedCount": 0}
SOUND_IGNORES = [F(5, "low", ignored=True, ignoredBy="Rule A", ignoredType="automation_rule", ignoredHasRationale=False, hasOwner=True),
                 F(6, "low", ignored=True, ignoredBy="a@example.com", ignoredType="ui", ignoredHasRationale=True, hasOwner=True)]
CLEAN = records([F(1, "critical", assetId="a1"), F(2, "high", severityChanged=True), F(3, "medium"), F(4, "low")] + SOUND_IGNORES, [HOST])
OLD = (NOW - timedelta(days=40)).isoformat()
RECONCILE = records(
    [F(1, "critical", assetId="a1"), F(2, "critical", assetId="a2", inDailyLoad=False, firstSeen=OLD),
     F(3, "high", inFindingsTable=False), F(4, "high", assetResolved=False), F(5, "high", cvssScore=9.5, severityBelowCvss=True, severityDiffersFromCvss=True),
     F(6, "high", viprLastSeenStale=True), F(7, "high", severityChanged=True, hasOwner=False),
     F(8, "high", severityChanged=True, slaDate=None), F(9, "weird")],
    [{"id": "a1", "viprLastSeenStale": False, "isActive": True, "hostOpenCriticalCount": 2, "hostSlaBreachedCount": 1},
     {"id": "a2", "viprLastSeenStale": False, "isActive": True, "hostOpenCriticalCount": 1, "hostSlaBreachedCount": 0},
     {"id": "a3", "viprLastSeenStale": False, "isActive": True, "hostOpenCriticalCount": 0, "hostSlaBreachedCount": 0}])
EVERY = {"finding-f%d" % i: True for i in range(1, 9)}


@pytest.mark.parametrize("test", CATALOG, ids=lambda t: t["id"])
def test_catalog_entries_are_valid_for_the_schema_and_editor_limits(test):
    for rule in (test["filter"]["evaluator"], test["condition"]):
        assert rules.check(rule, PROPS) == []
        assert rules.count_conditions(rule) <= rules.MAX_CONDITIONS
        assert len(render.fmt(rule).splitlines()) <= rules.MAX_LINES
    assert test["filter"]["mode"] == "inclusion" and test["editor"] in ("Builder", "Advanced")
    assert (test["controls"] or test.get("diagnostic")) and len(test["name"]) <= 80


def test_catalog_names_are_unique_and_builder_tests_use_builder_operators():
    assert len({t["name"] for t in CATALOG}) == len(CATALOG)
    hidden = rules.NESTED_OPS | {"in", "notIn", "intersectsAny", "intersectsAll"}

    def ops(node):
        for item in node.get("all") or node.get("any") or []:
            if "operator" in item:
                yield item["operator"]
            else:
                yield from ops(item)
    for t in CATALOG:
        used = set(ops(t["filter"]["evaluator"])) | set(ops(t["condition"]))
        assert (t["editor"] == "Advanced") == bool(used & hidden), t["id"]


def test_reference_document_matches_the_catalog():
    assert (ROOT / "custom-tests" / "README.md").read_text() == render.render()


@pytest.mark.parametrize("test_id, expected", [
    ("scan-data-current", {"summary": True}),
    ("finding-within-sla", {"finding-f1": False, "finding-f2": True, "finding-f3": False}),
    ("finding-ticketed", {"finding-f1": True, "finding-f2": False, "finding-f3": True}),
    ("finding-age", {"finding-f1": False, "finding-f2": True, "finding-f3": True}),
    ("assets-seen-recently", {"asset-a1": False}),
    ("host-active", {"asset-a1": True}),
])
def test_tests_score_the_expected_partitions_on_mixed_data(test_id, expected):
    assert scoped(BY_ID[test_id], MIXED) == expected


@pytest.mark.parametrize("test_id, expected", [
    ("finding-seen-recently", dict(EVERY, **{"finding-f6": False})),
    ("critical-patched-in-30-days", {"finding-f1": True, "finding-f2": False}),
    ("host-within-sla", {"asset-a1": False, "asset-a2": True}),
    ("finding-prioritized", dict(EVERY, **{"finding-f7": False, "finding-f8": False})),
    ("severity-change-governed", {"finding-f5": True, "finding-f7": False, "finding-f8": False}),
    ("finding-reconciled", dict(EVERY, **{"finding-f2": False, "finding-f3": False, "finding-f4": False})),
    ("severity-known", {"summary": False}),
    ("records-reconcile", {"summary": False}),
    ("item-records-complete", {"summary": True}),
])
def test_item_and_reconciliation_tests_name_the_failing_finding_or_host(test_id, expected):
    assert scoped(BY_ID[test_id], RECONCILE) == expected


def test_reconciliation_summary_counts_each_gap_once():
    head = RECONCILE[0]
    assert (head["openFindingsNotInDailyLoadCount"], head["dailyLoadOnlyFindingCount"], head["findingsWithoutAssetCount"]) == (1, 1, 1)
    assert head["dailyLoadFindingCount"] == 8 and head["staleFindingCount"] == 1 and head["severityBelowCvssCount"] == 1
    clean = CLEAN[0]
    assert clean["openFindingsNotInDailyLoadCount"] == clean["dailyLoadOnlyFindingCount"] == clean["findingsWithoutAssetCount"] == 0


def test_hosts_without_an_asset_row_are_not_scored_for_the_active_flag():
    unresolved = records([F(1, "critical", assetId="a1")], [{"id": "a1", "viprLastSeenStale": True, "isActive": None}])
    assert scoped(BY_ID["host-active"], unresolved) == {}
    assert scoped(BY_ID["assets-seen-recently"], unresolved) == {"asset-a1": False}


def test_ignored_findings_are_not_sla_violations():
    old = (NOW - timedelta(days=60)).isoformat()
    data = records([F(1, "critical", slaBreached=True, ignored=True, firstSeen=old),
                    F(2, "high", slaBreached=None, ignored=True)], [{"id": "a1", "viprLastSeenStale": False}])
    assert scoped(BY_ID["finding-within-sla"], data) == {}
    live = records([F(1, "critical", slaBreached=True, ignored=False)], [{"id": "a1", "viprLastSeenStale": False}])
    assert scoped(BY_ID["finding-within-sla"], live) == {"finding-f1": False}


def test_every_test_passes_on_clean_data_and_only_the_freshness_test_fails_on_stale_data():
    stale = records([F(1, "critical", assetId="a1"), F(2, "high", severityChanged=True), F(3, "medium"), F(4, "low")] + SOUND_IGNORES,
                    [HOST], age_days=30)
    for t in CATALOG:
        clean, old = scoped(t, CLEAN), scoped(t, stale)
        assert clean and all(clean.values()), t["id"]
        assert (not any(old.values())) == (t["id"] == "scan-data-current"), t["id"]


def test_sync_age_rule_fails_when_the_nightly_run_is_old():
    t = BY_ID["scan-data-current"]
    summary = flatten(CLEAN)["summary"]
    assert rules.evaluate(t["condition"], summary, NOW + timedelta(days=2)) is True
    assert rules.evaluate(t["condition"], summary, NOW + timedelta(days=3)) is False


def test_a_failing_result_is_one_finding_or_host_that_names_it():
    for tid, failing in (("finding-within-sla", {"f1", "f3"}), ("finding-ticketed", {"f2"}), ("finding-age", {"f1"})):
        t = BY_ID[tid]
        bad = [r for r in MIXED if rules.evaluate(t["filter"]["evaluator"], r, NOW) and not rules.evaluate(t["condition"], r, NOW)]
        assert {r["viprId"] for r in bad} == failing and all(r["displayName"].endswith("- no asset") for r in bad), tid
    t = BY_ID["assets-seen-recently"]
    (host,) = [r for r in MIXED if rules.evaluate(t["filter"]["evaluator"], r, NOW) and not rules.evaluate(t["condition"], r, NOW)]
    assert host["viprId"] == "a1" and host["displayName"] == "a1 - asset"


def test_null_array_fails_all_four_array_operators():
    for op in ("all", "any", "none", "notAll"):
        assert rules.evaluate({"all": [{"fact": "findings", "operator": op, "value": {"all": []}}]}, {"findings": None}) is False


@pytest.mark.parametrize("rule, fragment", [
    ({"all": [{"fact": "sourceFresh", "operator": "equals", "value": True}]}, "not offered"),
    ({"all": [{"fact": "sourceFresh", "operator": "equal", "value": "true"}]}, "invalid for equal"),
    ({"all": [{"fact": "sourceFresh", "operator": "greaterThan", "value": 1}]}, "not offered"),
    ({"all": [{"fact": "nope", "operator": "equal", "value": 1}]}, "unknown fact"),
    ({"all": [{"fact": "findingCount", "operator": "equal", "value": "3"}]}, "invalid for equal"),
    ({"all": [{"fact": "findings.length", "operator": "greaterThan", "value": 0}]}, "unknown fact"),
    ({"all": [{"fact": "findings", "operator": "all", "value": {"all": [{"fact": "bogus", "operator": "equal", "value": 1}]}}]}, "unknown fact"),
    ({"all": [{"fact": "severity", "operator": "in", "value": [1]}]}, "list items"),
    ({"all": [{"fact": "sourceFresh", "operator": "equal", "value": True}], "any": []}, "exactly one"),
])
def test_validator_rejects_what_drata_rejects(rule, fragment):
    assert any(fragment in e for e in rules.check(rule, PROPS))


def test_array_length_path_accepts_number_operators():
    rule = {"all": [{"fact": "findings", "path": "length", "operator": "greaterThan", "value": 0}]}
    assert rules.check(rule, PROPS) == []
    assert rules.evaluate(rule, {"findings": [{}]}, NOW) is True and rules.evaluate(rule, {"findings": []}, NOW) is False


def test_a_stopped_sync_fails_the_freshness_test_and_leaves_the_others_without_results():
    later = NOW + timedelta(days=10)
    for t in CATALOG:
        verdicts = [rules.evaluate(t["condition"], r, later) for r in CLEAN if rules.evaluate(t["filter"]["evaluator"], r, later)]
        gated = any(c.get("fact") == "generatedAt" for c in t["filter"]["evaluator"]["all"])
        if t["id"] == "scan-data-current":
            assert verdicts == [False]
        elif gated:
            assert verdicts == [], t["id"]


def _ig(i, by=None, kind=None, rationale=False, owner=True):
    return F(i, "low", ignored=True, ignoredBy=by, ignoredType=kind, ignoredHasRationale=rationale, hasOwner=owner)


IGNORE_TESTS = ("ignored-source-recorded", "ignored-have-owner", "manual-ignores-have-rationale")


def _ignore_verdicts(findings):
    data = records(findings, [{"id": "a1", "viprLastSeenStale": False}])
    return {tid: scoped(BY_ID[tid], data) for tid in IGNORE_TESTS}


def test_ignore_tests_score_one_ignored_finding_each_and_name_it():
    got = _ignore_verdicts([_ig(1, "Rule A", "automation_rule"), _ig(2, "a@example.com", "ui", rationale=True)])
    assert got == {"ignored-source-recorded": {"ignored-f1": True, "ignored-f2": True},
                   "ignored-have-owner": {"ignored-f1": True, "ignored-f2": True},
                   "manual-ignores-have-rationale": {"ignored-f2": True}}


def test_each_ignore_concern_fails_only_the_finding_that_has_it():
    got = _ignore_verdicts([_ig(1), _ig(2, "Rule A", "automation_rule", owner=False), _ig(3, "a@example.com", "ui"),
                            _ig(4, "a@example.com", "ui", rationale=True, owner=False)])
    assert got["ignored-source-recorded"] == {"ignored-f1": False, "ignored-f2": True, "ignored-f3": True, "ignored-f4": True}
    assert got["ignored-have-owner"] == {"ignored-f2": False, "ignored-f3": True, "ignored-f4": False}
    assert got["manual-ignores-have-rationale"] == {"ignored-f3": False, "ignored-f4": True}


def test_ignore_tests_pass_with_nothing_to_score_only_when_nothing_is_ignored():
    assert _ignore_verdicts([F(1, "high")]) == {tid: {} for tid in IGNORE_TESTS}
    ok, verdict = _complete([_ig(1, "Rule A", "automation_rule"), _ig(2)], [HOST], max_item_records=1)
    assert verdict == {"summary": False} and ok["ignoredRecordsOmittedCount"] == 1 and ok["ignoredInScopeCount"] == 2
    full, verdict = _complete([F(1, "critical"), _ig(1, "Rule A", "automation_rule"), _ig(2)], [HOST])
    assert verdict == {"summary": True} and full["ignoredRecordCount"] == 2 and full["ignoredRecordsOmittedCount"] == 0


def test_rendered_blocks_are_valid_json_equal_to_the_catalog():
    text = (ROOT / "custom-tests" / "README.md").read_text()
    blocks = [json.loads(b.split("```")[0]) for b in text.split("```json\n")[1:]]
    expected = [r for t in CATALOG for r in (t["filter"]["evaluator"], t["condition"])]
    assert blocks == expected


def _complete(findings, assets, **kw):
    recs = build_records(findings, assets, now=NOW, finding_partitions=ONE, asset_partitions=1, source_dates={"findings": NOW}, **kw)
    return recs[0], scoped(BY_ID["item-records-complete"], recs)


def test_item_records_complete_fails_when_a_test_could_pass_on_an_empty_or_capped_set():
    crit = [F(1, "critical"), F(2, "critical")]
    ok, verdict = _complete(crit, [HOST])
    assert verdict == {"summary": True} and ok["openCriticalFindingCount"] == 2 and ok["findingRecordCount"] == 2
    off, verdict = _complete(crit, [HOST], max_item_records=0)
    assert verdict == {"summary": False} and off["findingsInScopeCount"] == 2 and off["findingRecordCount"] == 0
    assert off["findingRecordsOmittedCount"] == 0
    capped, verdict = _complete(crit, [HOST], max_item_records=1)
    assert verdict == {"summary": False} and capped["findingRecordsOmittedCount"] == 1
    only_low, verdict = _complete([F(1, "low")], [HOST])
    assert verdict == {"summary": False} and only_low["openLowFindingCount"] == 1 and only_low["findingRecordCount"] == 0
    narrow, verdict = _complete([F(1, "medium")], [HOST], item_severities=("medium",))
    assert verdict == {"summary": True} and narrow["itemSeverities"] == "medium"


def test_hosts_with_a_breached_sla_get_a_record_whatever_the_severity():
    low = [F(1, "low", assetId="a1", slaBreached=True, assetName="web1")]
    host = {"id": "a1", "name": "web1", "viprLastSeenStale": False, "isActive": True, "hostSlaBreachedCount": 1}
    quiet = dict(host, id="a2", name="web2", hostSlaBreachedCount=0)
    data = records(low, [host, quiet])
    assert scoped(BY_ID["host-within-sla"], data) == {"asset-web1": False}


def test_severity_deviation_in_either_direction_is_in_scope_of_the_governance_test():
    data = records([F(1, "high", severityDiffersFromCvss=True, hasOwner=False), F(2, "critical", severityChanged=True),
                    F(3, "high", severityDiffersFromCvss=True, slaDate=None), F(4, "high")], [HOST])
    assert scoped(BY_ID["severity-change-governed"], data) == {"finding-f1": False, "finding-f2": True, "finding-f3": False}
