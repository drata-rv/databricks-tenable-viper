import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from vipr_drata.db.secrets import ConfigError
from vipr_drata.evidence import assertions as A
from vipr_drata.evidence import schema as evidence_schema
from vipr_drata.evidence.build import build_evidence, max_records, vacant_records
from vipr_drata.evidence.history import aggregate, cadence, fetch_history, history_sql
from vipr_drata.evidence.policy import (Policy, check_limits, parse_allow_empty, parse_resource_map, parse_severities,
                                       parse_targets)
from vipr_drata.evidence.sampling import checksum, quotas, rank, stratified

NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
STAMP = {"generatedAt": NOW.isoformat(), "sourceAsOf": NOW.isoformat(), "sourceAgeDays": 0, "sourceFresh": True}
SPAN = ", ".join(a.id for a in A.ASSERTIONS)


def iso(days):
    return (NOW + timedelta(days=days)).isoformat()


def F(i, sev="high", **kw):
    row = {"id": "f%03d" % i, "displayId": "SILK-%07d" % i, "viprSeverity": sev, "scannerSeverity": sev, "open": True, "ignored": False,
           "hasTicket": True, "missingTicket": False, "slaDate": iso(10), "slaBreached": False, "closedAfterSla": None,
           "firstSeen": iso(-5), "closedAt": None, "hasOwner": True, "owningTeam": "team-a", "assetName": "host-%d" % (i % 3),
           "assetResolved": True, "inDailyLoad": True, "inFindingsTable": True, "severityChanged": False,
           "severityDiffersFromCvss": False, "lastSeen": iso(-1)}
    row.update(kw)
    return row


def H(name, days=1, **kw):
    row = {"id": "host:" + name, "name": name, "lastSeen": None if days is None else iso(-days), "daysSinceSeen": days,
           "viprLastSeenStale": None if days is None else days > 7, "openFindingsCount": 2}
    row.update(kw)
    return row


def ev(findings, hosts=None, history=None, rejected=0, stamp=None, **policy):
    policy.setdefault("exception_cap", 25)
    pol = replace(Policy(seed="seed-1"), **policy)
    return build_evidence(findings, hosts or [], now=NOW, policy=pol, stamp=stamp or STAMP, history=history, rejected=rejected)


def on(hosts):
    return [F(i, assetName=h["name"]) for i, h in enumerate(hosts, 1)]


def att(e, assertion_id):
    return next(r["summary"] for r in e.results if r["assertion"] == assertion_id)


def rows(e, assertion_id, kind):
    return [r for r in e.records if r["assertionId"] == assertion_id and r["recordKind"] == kind]


def reasons(e, assertion_id):
    return {r["itemId"]: r["reason"] for r in rows(e, assertion_id, "exception")}


def test_sample_is_deterministic_and_depends_on_the_seed():
    pool = [{"id": "i%d" % n, "s": "x"} for n in range(200)]
    pick = lambda seed: [i["id"] for i in stratified(pool, 10, seed, "a", lambda i: i["id"], lambda i: i["s"])]  # noqa: E731
    assert pick("2026-12-01") == pick("2026-12-01") and pick("2026-12-01") != pick("2026-12-02")
    assert rank("s", "a", "i1") != rank("s", "b", "i1")


def test_sample_takes_every_stratum_in_turn_and_never_more_than_the_pool():
    pool = [{"id": "c%d" % n, "s": "critical"} for n in range(50)] + [{"id": "l%d" % n, "s": "low"} for n in range(2)]
    got = stratified(pool, 10, "x", "a", lambda i: i["id"], lambda i: i["s"])
    assert sorted(i["s"] for i in got).count("low") == 2 and len(got) == 10
    assert len(stratified(pool[:3], 25, "x", "a", lambda i: i["id"], lambda i: i["s"])) == 3
    assert stratified([], 5, "x", "a", str, str) == [] and stratified(pool, 0, "x", "a", lambda i: i["id"], str) == []
    assert quotas({"a": 3, "b": 1, "c": 9}, 7) == {"a": 3, "b": 1, "c": 3}


def test_checksum_ignores_order_and_changes_with_membership():
    assert checksum(["a", "b", "c"]) == checksum(["c", "a", "b"]) != checksum(["a", "b"])
    assert len(checksum([])) == 16 and checksum([]) == "0" * 16


def test_prioritized_judges_owner_and_sla_for_open_findings_in_scope_only():
    fs = [F(1, "critical"), F(2, "high", hasOwner=False), F(3, "high", slaDate=None), F(4, "medium", hasOwner=False),
          F(5, "high", ignored=True, hasOwner=False), F(6, "high", open=False, hasOwner=False)]
    e = ev(fs)
    a = att(e, "findings-prioritized")
    assert (a["populationCount"], a["compliantCount"], a["exceptionCount"], a["compliant"]) == (3, 1, 2, False)
    assert "33.33% compliant, target 100.00% (1 of 3)" in a["reason"]
    assert reasons(e, "findings-prioritized") == {"SILK-0000002": "no owner", "SILK-0000003": "no SLA date"}


def test_ticketed_separates_missing_from_unknown_ticket_state():
    e = ev([F(1), F(2, missingTicket=True, hasTicket=False), F(3, missingTicket=None, hasTicket=None)])
    a = att(e, "findings-ticketed")
    assert (a["populationCount"], a["exceptionCount"], a["undeterminedCount"]) == (3, 2, 1)
    assert reasons(e, "findings-ticketed") == {"SILK-0000002": "no ticket", "SILK-0000003": "ticket state unknown"}


def test_open_within_sla_lists_the_most_overdue_first_and_names_the_days():
    e = ev([F(1, "high", slaBreached=True, slaDate=iso(-4)), F(2, "critical", slaBreached=True, slaDate=iso(-2)), F(3),
            F(4, "high", slaBreached=None, slaDate=None)])
    assert list(reasons(e, "open-within-sla").items()) == [("SILK-0000002", "2 days past SLA"), ("SILK-0000001", "4 days past SLA"),
                                                           ("SILK-0000004", "no SLA date")]
    assert rows(e, "open-within-sla", "exception")[0]["daysOverdue"] == 2


def test_remediation_counts_closures_in_the_window_and_scope_only():
    closed = dict(open=False, firstSeen=iso(-30))
    e = ev([F(1, closedAt=iso(-10), closedAfterSla=False, slaDate=iso(-5), **closed),
            F(2, closedAt=iso(-3), closedAfterSla=True, slaDate=iso(-8), **closed),
            F(3, closedAt=iso(-200), closedAfterSla=False, **closed), F(4, "low", closedAt=iso(-1), closedAfterSla=False, **closed),
            F(5, closedAt=iso(-1), closedAfterSla=None, **closed), F(6, ignored=True, closedAt=iso(-1), closedAfterSla=True, **closed), F(7)])
    a = att(e, "remediation-within-sla")
    assert (a["populationCount"], a["compliantCount"], a["undeterminedCount"], a["medianDaysToClose"]) == (3, 1, 1, 27)
    assert list(reasons(e, "remediation-within-sla").values()) == ["closed 5 days after SLA", "no SLA date or closed date"]
    assert [r["itemId"] for r in rows(e, "remediation-within-sla", "sample")] == ["SILK-0000001"]


def test_critical_window_covers_open_and_closed_criticals_and_follows_the_policy_limit():
    fs = [F(1, "critical", firstSeen=iso(-40)), F(2, "critical", firstSeen=iso(-10)),
          F(3, "critical", open=False, firstSeen=iso(-50), closedAt=iso(-30)),
          F(4, "critical", open=False, firstSeen=iso(-80), closedAt=iso(-5)),
          F(5, "critical", open=False, firstSeen=iso(-300), closedAt=iso(-200)), F(6, "high", firstSeen=iso(-90)),
          F(7, "critical", firstSeen=None)]
    e = ev(fs)
    a = att(e, "critical-patched-in-30-days")
    assert (a["populationCount"], a["compliantCount"], a["undeterminedCount"]) == (5, 2, 1)
    assert reasons(e, "critical-patched-in-30-days") == {"SILK-0000004": "closed after 75 days (limit 30)",
                                                         "SILK-0000001": "still open after 40 days (limit 30)",
                                                         "SILK-0000007": "no first-seen or closed date"}
    by = {r["itemId"]: r for r in rows(e, "critical-patched-in-30-days", "exception")}
    assert by["SILK-0000001"]["daysOpen"] == 40 and by["SILK-0000001"]["daysOverdue"] == 10 and by["SILK-0000004"]["daysToClose"] == 75
    assert att(ev(fs, critical_days=60), "critical-patched-in-30-days")["compliantCount"] == 3


def test_ignores_need_source_owner_and_rationale_and_never_name_the_person():
    fs = [F(1, ignored=True, ignoredBy="Rule A", ignoredType="automation_rule"),
          F(2, ignored=True, ignoredBy="a@example.test", ignoredType="ui", ignoredHasRationale=False),
          F(3, ignored=True), F(4, ignored=True, ignoredBy="p@example.test", ignoredType="ui", ignoredHasRationale=True, hasOwner=False)]
    e = ev(fs)
    a = att(e, "ignores-governed")
    assert (a["populationCount"], a["compliantCount"], a["ignoredByRuleCount"], a["ignoredByPersonCount"]) == (4, 1, 1, 2)
    assert reasons(e, "ignores-governed") == {"SILK-0000003": "no recorded source", "SILK-0000002": "manual ignore without rationale",
                                              "SILK-0000004": "no owner"}
    text = json.dumps(e.records)
    assert "example.test" not in text and rows(e, "ignores-governed", "sample")[0]["ignoredBy"] == "Rule A"
    assert all(r["ignoredByPerson"] for r in rows(e, "ignores-governed", "exception") if r["itemId"] != "SILK-0000003")


def test_severity_deviations_are_counted_in_both_directions_and_an_empty_set_passes():
    e = ev([F(1, severityChanged=True), F(2, severityDiffersFromCvss=True, hasOwner=False), F(3)])
    assert (att(e, "severity-deviations-governed")["populationCount"], att(e, "severity-deviations-governed")["compliantCount"]) == (2, 1)
    clean = att(ev([F(1)]), "severity-deviations-governed")
    assert clean["compliant"] is True and clean["populationCount"] == 0 and "compliantPct" not in clean


def test_data_reconciled_gates_on_freshness_and_rejected_rows():
    fs = [F(1), F(2, inDailyLoad=False), F(3, assetResolved=False), F(4, viprSeverity="weird"), F(5, inFindingsTable=False)]
    e = ev(fs)
    a = att(e, "data-reconciled")
    assert (a["populationCount"], a["compliantCount"], a["openFindingsNotInDailyLoadCount"], a["findingsWithoutAssetCount"],
            a["dailyLoadOnlyFindingCount"], a["unknownSeverityCount"]) == (5, 4, 1, 1, 1, 1)
    assert [r["itemId"] for r in rows(e, "data-reconciled", "exception")] == ["SILK-0000004"] and a["compliant"] is False
    sound = [F(1), F(2)]
    assert att(ev(sound), "data-reconciled")["compliant"] is True
    stale = att(ev(sound, stamp=dict(STAMP, sourceFresh=False, sourceAgeDays=9)), "data-reconciled")
    assert stale["compliant"] is False and "stale or undated (age 9 days)" in stale["reason"]
    assert "2 source rows were rejected" in att(ev(sound, rejected=2), "data-reconciled")["reason"]
    assert att(ev(sound, stamp=dict(STAMP, sourceFresh=None)), "data-reconciled")["compliant"] is False


def test_scan_activity_lists_undated_hosts_first_then_the_oldest():
    hosts = [H("a", 1), H("b", 3), H("c", 20), H("d", None)]
    e = ev(on(hosts), hosts)
    a = att(e, "scan-activity")
    assert (a["populationCount"], a["compliantCount"], a["undeterminedCount"], a["newestObservationAgeDays"]) == (4, 2, 1, 1)
    assert list(reasons(e, "scan-activity")) == ["d", "c"]


@pytest.mark.parametrize("hosts, history, fragment", [
    ([H("a", 1)], {"cadenceKnown": True, "historyBatchDays": 10, "scanDaysCovered": 6, "longestGapDays": 9}, "longest gap between scan days is 9"),
    ([H("a", 12)], {}, "newest observation is 12 days old (limit 7)"),
    ([H("a", None)], {}, "no observation date on any host"),
])
def test_scan_activity_gates_on_the_newest_observation_and_the_cadence(hosts, history, fragment):
    a = att(ev(on(hosts), hosts, history=history), "scan-activity")
    assert fragment in a["reason"]
    ok = att(ev(on([H("a", 1)]), [H("a", 1)], history={"cadenceKnown": True, "longestGapDays": 1}), "scan-activity")
    assert ok["compliant"] is True and "reason" not in ok


def test_a_target_below_100_tolerates_deviations_without_listing_them():
    fs = [F(i) for i in range(1, 10)] + [F(10, slaBreached=True, slaDate=iso(-1))]
    strict = ev(fs)
    assert "reason" in att(strict, "open-within-sla") and len(rows(strict, "open-within-sla", "exception")) == 1
    loose = ev(fs, targets={"open-within-sla": 90.0})
    a = att(loose, "open-within-sla")
    assert (a["compliant"], a["exceptionCount"], a["exceptionsListed"], a["targetPct"]) == (True, 1, 0, 90.0) and "reason" not in a
    assert rows(loose, "open-within-sla", "exception") == [] and all(r["compliant"] for r in rows(loose, "open-within-sla", "sample"))


def test_exceptions_are_capped_and_worst_first():
    fs = [F(i, "high", slaBreached=True, slaDate=iso(-i)) for i in range(1, 41)] + [F(99, "critical", slaBreached=True, slaDate=iso(-1))]
    e = ev(fs)
    listed = rows(e, "open-within-sla", "exception")
    assert len(listed) == 25 and listed[0]["itemId"] == "SILK-0000099" and listed[1]["daysOverdue"] == 40
    a = att(e, "open-within-sla")
    assert (a["exceptionCount"], a["exceptionsListed"], a["criticalExceptionCount"], a["highExceptionCount"]) == (41, 25, 1, 40)
    assert rows(ev(fs, exception_cap=0), "open-within-sla", "exception") == []


def test_sample_basis_compliant_draws_only_compliant_items_and_all_draws_everything_unlisted():
    fs = [F(i) for i in range(1, 9)] + [F(i, slaBreached=True, slaDate=iso(-1)) for i in range(9, 13)]
    ok = rows(ev(fs, targets={"open-within-sla": 50.0}), "open-within-sla", "sample")
    assert len(ok) == 8 and all(r["compliant"] for r in ok)
    mixed = rows(ev(fs, targets={"open-within-sla": 50.0}, sample_basis="all"), "open-within-sla", "sample")
    assert len(mixed) == 12 and sum(1 for r in mixed if not r["compliant"]) == 4
    failing = ev(fs, sample_basis="all", exception_cap=2)
    drawn = {r["itemId"] for r in rows(failing, "open-within-sla", "sample")}
    assert not drawn & {r["itemId"] for r in rows(failing, "open-within-sla", "exception")} and len(drawn) == 10


def test_sample_is_bounded_stratified_and_repeatable():
    fs = [F(i, "critical") for i in range(1, 31)] + [F(i, "high") for i in range(31, 61)]
    first, again = ev(fs), ev(fs)
    sample = rows(first, "findings-ticketed", "sample")
    assert len(sample) == 25 and sorted(r["severity"] for r in sample).count("critical") == 13
    assert [r["id"] for r in sample] == [r["id"] for r in rows(again, "findings-ticketed", "sample")]
    assert [r["itemId"] for r in sample] != [r["itemId"] for r in rows(ev(fs, seed="seed-2"), "findings-ticketed", "sample")]
    assert att(first, "findings-ticketed")["sampleSize"] == 25 and len({r["id"] for r in sample}) == 25


def test_an_empty_population_fails_unless_the_assertion_may_be_empty():
    a = att(ev([]), "findings-ticketed")
    assert a["compliant"] is False and a["reason"] == "no open finding is in scope" and a["populationCount"] == 0
    assert att(ev([], allow_empty=frozenset({"findings-ticketed"})), "findings-ticketed")["compliant"] is True
    assert att(ev([]), "ignores-governed")["compliant"] is True


def test_an_assertion_that_raises_becomes_a_failing_record_and_the_rest_still_build():
    with mock.patch.object(A.FindingsTicketed, "population", side_effect=KeyError("boom")):
        e = ev([F(1)], [H("a")])
    assert e.errors == ["findings-ticketed"]
    broken = rows(e, "findings-ticketed", "exception")
    assert len(broken) == 1 and broken[0]["compliant"] is False and broken[0]["reason"] == "evaluation error: KeyError"
    assert att(e, "findings-prioritized")["compliant"] is True and len(e.results) == len(A.ASSERTIONS)


def test_records_are_small_unique_typed_and_inside_the_schema():
    fs = [F(i, ("critical", "high", "medium", "low")[i % 4], slaBreached=i % 3 == 0, slaDate=iso(-i), missingTicket=i % 5 == 0,
            ignored=i % 11 == 0, ignoredBy="Rule", ignoredType="automation_rule") for i in range(1, 600)]
    e = ev(fs, [H("h%d" % i, i % 12) for i in range(80)], history={"cadenceKnown": True, "historyBatchDays": 9, "scanDaysCovered": 9, "longestGapDays": 1})
    ids = [r["id"] for r in e.records]
    assert len(ids) == len(set(ids)) and len(ids) <= max_records(Policy(exception_cap=25))
    facts = evidence_schema.facts()
    for r in e.records:
        assert set(r) <= set(facts), set(r) - set(facts)
        assert all(v is not None for v in r.values()) and 0 < len(r["displayName"]) <= 200
        assert r["id"].startswith("vipr-ev-" + r["assertionId"] + "-" + r["recordKind"])
        assert r["generatedAt"] == STAMP["generatedAt"] and r["methodVersion"] == "evidence-1" and r["evidencePeriod"] == "2026-12-01"
        kinds = {"integer": int, "number": (int, float), "string": str, "boolean": bool}
        for k, v in r.items():
            assert isinstance(v, kinds[facts[k]]) and (facts[k] != "integer" or not isinstance(v, bool)), (k, v)


def test_the_shipped_schema_is_generated_from_the_fact_registry():
    assert evidence_schema.PATH.read_text() == evidence_schema.render()
    schema = json.loads(evidence_schema.PATH.read_text())
    required = schema["required"]
    assert required == ["id", "recordType", "displayName"]
    assert all(schema["properties"][k] == {"type": "string"} for k in required)
    assert all("null" in p["type"] for k, p in schema["properties"].items() if k not in required)


def test_policy_parsers_reject_what_cannot_work():
    known = [a.id for a in A.ASSERTIONS]
    assert parse_targets('{"open-within-sla": 95}', known) == {"open-within-sla": 95.0} and parse_targets("", known) == {}
    for bad in ("[1]", "nope", '{"nope": 90}', '{"open-within-sla": 101}', '{"open-within-sla": true}', '{"open-within-sla": "9"}'):
        with pytest.raises(ConfigError):
            parse_targets(bad, known)
    assert parse_allow_empty("findings-ticketed, ignores-governed", known) == {"findings-ticketed", "ignores-governed"}
    with pytest.raises(ConfigError):
        parse_allow_empty("nope", known)
    assert parse_severities("high, critical") == ("critical", "high") and parse_severities("") == ("critical", "high")
    with pytest.raises(ConfigError):
        parse_severities("urgent")
    for field, value in (("sample_size", 0), ("sample_size", 101), ("exception_cap", -1), ("window_days", 0), ("max_records", 5), ("sample_basis", "some")):
        with pytest.raises(ConfigError):
            check_limits(replace(Policy(seed="s"), **{field: value}))
    assert check_limits(Policy(seed="s")).sample_size == 25


def test_bound_is_the_same_for_every_data_volume():
    small, large = ev([F(1)], [H("a")]), ev([F(i, slaBreached=True, slaDate=iso(-1), missingTicket=True) for i in range(1, 5000)],
                                            [H("h%d" % i, 30) for i in range(2000)])
    assert len(small.records) < len(large.records) <= max_records(Policy(exception_cap=25)) == len(A.ASSERTIONS) * 50


def test_history_aggregates_batches_and_reports_the_longest_gap():
    rows_ = [{"__date": "2026-11-%02d" % d, "asset_name": "h%d" % n, "last_seen": "2026-11-%02d 03:00:00" % d if n else "2026-10-01 00:00:00"}
             for d in (10, 11, 12, 20) for n in range(3)] + [{"__date": "2026-01-01", "asset_name": "old", "last_seen": "2026-01-01 00:00:00"},
                                                             {"__date": "2026-11-12", "asset_name": "", "last_seen": "2026-11-12 03:00:00"}]
    batches = aggregate(rows_, NOW, 30)
    assert [b["batch_date"] for b in batches] == ["2026-11-10", "2026-11-11", "2026-11-12", "2026-11-20"]
    assert all(b["hosts_present"] == 3 and b["hosts_observed"] == 2 for b in batches)
    facts = cadence(batches, NOW)
    assert facts == {"cadenceKnown": True, "historyBatchDays": 4, "scanDaysCovered": 4, "longestGapDays": 11}
    assert cadence(batches[:1], NOW)["cadenceKnown"] is False and cadence(None, NOW) == {"cadenceKnown": False}
    assert cadence([dict(b, hosts_observed=0) for b in batches], NOW)["cadenceKnown"] is False


def test_history_query_reads_batch_counts_only_and_validates_the_table_name():
    sql = history_sql("c.s.t_open", 30)
    assert "SELECT *" not in sql and "GROUP BY CAST(__date AS STRING)" in sql and "date_sub(current_date(), 30)" in sql
    for bad in ("t; DROP TABLE x", "", None, "a b"):
        with pytest.raises(ConfigError):
            history_sql(bad, 30)
    fake = [{"batch_date": "2026-11-30", "hosts_present": "10", "hosts_observed": "9"}, {"batch_date": "", "hosts_present": "1"}]
    with mock.patch("vipr_drata.evidence.history.run_sql", return_value=fake) as run:
        assert fetch_history(object(), "w", "c.s.t_open", 30) == [{"batch_date": "2026-11-30", "hosts_present": 10, "hosts_observed": 9}]
    assert "t_open" in run.call_args.args[2]


def test_vacant_slots_complete_the_fixed_layout_of_every_assertion():
    e = ev([F(1, slaBreached=True, slaDate=iso(-1)), F(2)], [H("a")])
    vacant = vacant_records(e.records, Policy(exception_cap=25))
    layout = [r["id"] for r in e.records] + [r["id"] for r in vacant]
    assert len(layout) == len(set(layout)) == max_records(Policy(exception_cap=25)) == len(A.ASSERTIONS) * 50
    assert all(r["recordKind"] == "vacant" and r["compliant"] is True and r["displayName"] == "vacant slot" for r in vacant)
    assert set(vacant[0]) <= set(evidence_schema.facts()) and vacant[0]["generatedAt"] == STAMP["generatedAt"]


def test_overwriting_every_slot_removes_a_fixed_exception_from_the_resource():
    broken = ev([F(i, slaBreached=True, slaDate=iso(-i)) for i in range(1, 6)], [H("a")])
    fixed = ev([F(i) for i in range(1, 6)], [H("a")])
    store = {}
    for run in (broken, fixed):
        store.update({r["id"]: r for r in run.records + vacant_records(run.records, Policy(exception_cap=25))})
    live = [r for r in store.values() if r["recordKind"] != "vacant"]
    assert not [r for r in live if r["recordKind"] == "exception"]
    assert att(fixed, "open-within-sla")["compliant"] is True and len(store) == len(A.ASSERTIONS) * 50
    assert len([r for r in broken.records if r["recordKind"] == "exception" and r["assertionId"] == "open-within-sla"]) == 5


def test_resource_map_must_name_every_assertion_once():
    known = [a.id for a in A.ASSERTIONS]
    assert parse_resource_map("", known) == {} and parse_resource_map(json.dumps({k: " %d " % n for n, k in enumerate(known)}), known)[known[1]] == "1"
    with pytest.raises(ConfigError):
        parse_resource_map(json.dumps({k: 1 for k in known[:-1]}), known)
    with pytest.raises(ConfigError):
        parse_resource_map(json.dumps(dict({k: 1 for k in known}, extra=2)), known)
    with pytest.raises(ConfigError):
        parse_resource_map(json.dumps({k: "" for k in known}), known)


def _random_findings(rng, n):
    sevs = ("critical", "high", "medium", "low", "info", "weird", None)
    fs = []
    for i in range(n):
        f = F(i, rng.choice(sevs), open=rng.choice((True, True, False, None)), ignored=rng.choice((False, False, True, None)),
              slaBreached=rng.choice((True, False, None)), missingTicket=rng.choice((True, False, None)),
              hasOwner=rng.choice((True, False)), slaDate=rng.choice((None, iso(rng.randint(-60, 60)))),
              firstSeen=rng.choice((None, iso(-rng.randint(0, 200)))), closedAt=rng.choice((None, iso(-rng.randint(0, 200)))),
              closedAfterSla=rng.choice((True, False, None)), severityChanged=rng.choice((True, False, None)),
              severityDiffersFromCvss=rng.choice((True, False, None)), inDailyLoad=rng.choice((True, False, None)),
              inFindingsTable=rng.choice((True, False, None)), assetResolved=rng.choice((True, False, None)),
              ignoredBy=rng.choice((None, "Rule", "p@example.test")), ignoredType=rng.choice((None, "automation_rule", "ui")))
        for key in rng.sample(sorted(f), rng.randint(0, 6)):
            if key not in ("id", "displayId"):
                del f[key]
        fs.append(f)
    return fs


@pytest.mark.parametrize("seed", range(6))
@pytest.mark.parametrize("policy", [{}, {"sample_basis": "all", "sample_size": 7, "exception_cap": 3},
                                    {"targets": {"open-within-sla": 40.0, "findings-ticketed": 70.0}, "exception_cap": 1}])
def test_invariants_hold_on_random_incomplete_data(seed, policy):
    import random

    rng = random.Random(seed)
    hosts = [H("h%d" % i, rng.choice((None, 0, 3, 8, 40))) for i in range(rng.randint(0, 30))]
    e = ev(_random_findings(rng, rng.randint(0, 400)), hosts, **policy)
    pol = replace(Policy(seed="seed-1"), **policy)
    assert not e.errors and len(e.records) <= max_records(pol)
    assert len(e.records) + len(vacant_records(e.records, pol)) == len(A.ASSERTIONS) * (pol.sample_size + pol.exception_cap)
    ids = [r["id"] for r in e.records]
    assert len(ids) == len(set(ids))
    for a in A.ASSERTIONS:
        at = att(e, a.id)
        assert at["populationCount"] == at["compliantCount"] + at["exceptionCount"] and at["undeterminedCount"] <= at["exceptionCount"]
        samples, listed = rows(e, a.id, "sample"), rows(e, a.id, "exception")
        assert at["sampleSize"] == len(samples) <= min(pol.sample_size, at["populationCount"])
        assert at["exceptionsListed"] == len(listed) <= pol.exception_cap
        assert len(listed) <= at["exceptionCount"] or not at["exceptionCount"]
        assert at["compliant"] is ("reason" not in at)
        assert not (at["populationCount"] and not at["compliant"]) or listed
        assert not any(r["recordKind"] == "attestation" for r in e.records)
        if pol.sample_basis == "compliant":
            assert all(r["compliant"] for r in samples)
        assert all(r["compliant"] is False for r in listed) and len({r["itemId"] for r in samples + listed}) == len(samples + listed)
        if "reason" not in at and at["populationCount"]:
            assert at["compliantPct"] >= at["targetPct"] - 0.01
        assert set(at) <= set(evidence_schema.facts())


def test_only_item_rows_reach_drata_and_the_verdict_stays_in_the_run_summary():
    bad = ev([F(i, hasOwner=False) for i in range(1, 5)] + [F(5)])
    assert {r["recordKind"] for r in bad.records} <= {"sample", "exception"}
    assert not [r for r in bad.records if r["id"].endswith("attestation")]
    summary = att(bad, "findings-prioritized")
    assert (summary["populationCount"], summary["compliantCount"], summary["compliant"], summary["compliantPct"]) == (5, 1, False, 20.0)
    assert len(rows(bad, "findings-prioritized", "exception")) == 4 and len(rows(bad, "findings-prioritized", "sample")) == 1


def test_a_failure_no_single_item_carries_is_carried_by_the_sample_items_and_an_empty_scope_sends_no_rows():
    carried = ev([F(1, slaBreached=True, slaDate=iso(-1)), F(2)])
    assert len(rows(carried, "open-within-sla", "exception")) == 1
    stale = ev([F(1), F(2)], [H("a", 1)], stamp=dict(STAMP, sourceFresh=False, sourceAgeDays=9))
    gate = rows(stale, "data-reconciled", "exception")
    assert len(gate) == 2 and all(r["compliant"] is False and "stale or undated (age 9 days)" in r["reason"] for r in gate)
    assert not rows(stale, "data-reconciled", "sample") and att(stale, "data-reconciled")["compliant"] is False
    empty = ev([])
    assert not [r for r in empty.records if r["assertionId"] == "remediation-within-sla"]
    assert att(empty, "remediation-within-sla")["compliant"] is False
    capped = ev([F(1, slaBreached=True, slaDate=iso(-1)), F(2, slaBreached=True, slaDate=iso(-2))], exception_cap=1)
    assert len(rows(capped, "open-within-sla", "exception")) == 1 and att(capped, "open-within-sla")["exceptionCount"] == 2


def test_the_report_counts_the_source_findings_by_severity_so_an_empty_population_can_be_explained():
    from vipr_drata.evidence.report import render_report, source_profile
    closed = dict(open=False, firstSeen=iso(-30))
    findings = [F(1, "critical"), F(2, "critical", ignored=True), F(3, "high", closedAt=iso(-10), **closed),
                F(4, "high", closedAt=iso(-400), **closed), F(5, "medium", open=None)]
    prof = source_profile(findings, NOW, 90)
    assert prof["newest_closed"] == iso(-10)[:10]
    assert dict(prof["rows"]["critical"]) == {"total": 2, "open": 1, "ignored": 1, "open_owner": 1, "open_sla": 1, "open_ticket": 1, "ignored_owner": 1}
    assert prof["rows"]["high"]["closed"] == 2 and prof["rows"]["high"]["closed_in_window"] == 1
    assert prof["rows"]["medium"]["open_unknown"] == 1
    text = render_report(ev(findings).results, Policy(seed="s"), STAMP, prof)
    assert "| critical | 1 | 1 | 1 | 1 | 1 | 1 |" in text
    assert "## Source findings" in text and "| critical | 2 | 1 | 0 | 0 | 1 | 0 |" in text and "| high | 2 | 0 | 2 | 1 | 0 | 0 |" in text


def test_each_result_counts_why_its_items_fail_with_the_numbers_masked():
    e = ev([F(1, hasOwner=False), F(2, hasOwner=False, slaDate=None), F(3, slaBreached=True, slaDate=iso(-4)),
            F(4, slaBreached=True, slaDate=iso(-9))])
    by = {r["assertion"]: dict(r["reasonCounts"]) for r in e.results}
    assert by["findings-prioritized"] == {"no owner": 1, "no owner and no SLA date": 1}
    assert by["open-within-sla"] == {"N days past SLA": 2}


def test_critical_remediation_with_no_critical_findings_passes_and_says_so():
    e = ev([F(1, "high"), F(2, "low")])
    a = att(e, "critical-patched-in-30-days")
    assert a["compliant"] is True and a["populationCount"] == 0 and "reason" not in a


def test_closed_table_rows_become_closed_findings_once_and_feed_remediation():
    from vipr_drata.evidence.closures import closed_findings, closed_sql, closed_table

    rows = [{"display_name": "SILK-1", "severity": "High", "first_seen": iso(-60), "sla_date": iso(-20), "closed_timestamp": iso(-10)},
            {"display_name": "SILK-1", "severity": "High", "first_seen": iso(-60), "sla_date": iso(-20), "closed_timestamp": iso(-9)},
            {"display_name": "SILK-2", "severity": "High", "first_seen": iso(-30), "sla_date": iso(-1), "closed_timestamp": iso(-3)},
            {"display_name": "SILK-3", "severity": "Low", "first_seen": iso(-30), "sla_date": None, "closed_timestamp": iso(-2)},
            {"display_name": "SILK-9", "severity": "High", "closed_timestamp": iso(-2)}, {"display_name": "", "closed_timestamp": iso(-2)},
            {"display_name": "SILK-4", "severity": "High", "closed_timestamp": None}]
    got = closed_findings(rows, known_ids={"SILK-9"})
    assert [(f["displayId"], f["closedAfterSla"], f["viprSeverity"]) for f in got] == [("SILK-1", True, "high"), ("SILK-2", False, "high"),
                                                                                       ("SILK-3", None, "low")]
    assert got[0]["closedAt"] == iso(-10)
    a = att(ev(got), "remediation-within-sla")
    assert (a["populationCount"], a["compliantCount"], a["exceptionCount"], a["compliant"]) == (2, 1, 1, False)
    assert closed_table({"VIPR_FINDINGS_TABLE": "c.s.t_vipr_all_findings"}) == "c.s.t_vipr_closed_last_24hr_findings"
    assert closed_table({"VIPR_FINDINGS_TABLE": "c.s.t_vipr_all_findings", "EVIDENCE_CLOSED_TABLE": "x.y.z"}) == "x.y.z"
    assert closed_table({}) == "" and "date_sub(current_date(), 90)" in closed_sql("c.s.t", 90)
    with pytest.raises(ConfigError):
        closed_sql("t; drop table x", 90)


def test_every_failing_item_in_scope_is_named_under_the_default_cap_and_a_passing_test_stays_small():
    from vipr_drata.evidence.policy import Policy as P

    bad = [F(i, "high", slaBreached=True, slaDate=iso(-3)) for i in range(1, 301)]
    e = build_evidence(bad + [F(999, "low", slaBreached=True, slaDate=iso(-3))], [], now=NOW, policy=replace(P(seed="s")), stamp=STAMP)
    named = rows(e, "open-within-sla", "exception")
    assert len(named) == 300 and len({r["itemId"] for r in named}) == 300 and att(e, "open-within-sla")["exceptionsListed"] == 300
    good = build_evidence([F(i, "high") for i in range(1, 301)], [], now=NOW, policy=P(seed="s"), stamp=STAMP)
    assert len([r for r in good.records if r["assertionId"] == "open-within-sla"]) == 25


def test_ignores_deviations_and_hosts_follow_the_severity_scope():
    fs = [F(1, "high", ignored=True, open=False), F(2, "low", ignored=True, open=False), F(3, "low", ignored=True, open=False, scannerSeverity="high"),
          F(4, "high", severityChanged=True, hasOwner=False), F(5, "low", severityChanged=True, hasOwner=False),
          F(6, "low", severityChanged=True, hasOwner=False, scannerSeverity="critical"), F(7, "high", assetName="in-scope"),
          F(8, "low", assetName="low-only")]
    e = ev(fs, [H("in-scope"), H("low-only"), H("unrelated")])
    assert att(e, "ignores-governed")["populationCount"] == 2
    assert att(e, "severity-deviations-governed")["populationCount"] == 2
    assert att(e, "scan-activity")["populationCount"] == 1 and [r["itemId"] for r in rows(e, "scan-activity", "sample")] == ["in-scope"]
    wide = ev(fs, [H("in-scope"), H("low-only")], severities=("critical", "high", "low"))
    assert att(wide, "scan-activity")["populationCount"] == 2


def test_the_exception_cap_goes_to_5000_and_no_further():
    from vipr_drata.evidence.policy import check_limits

    check_limits(replace(Policy(seed="s"), exception_cap=5000, max_records=50000))
    with pytest.raises(ConfigError):
        check_limits(replace(Policy(seed="s"), exception_cap=5001))
