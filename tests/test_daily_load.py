from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from vipr_drata import cli
from vipr_drata.etl import extract
from vipr_drata.etl.extract import active_specs, merge, table_name
from vipr_drata.transform import build_payloads, cvss_severity

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
DENIED = "PERMISSION_DENIED: User does not have SELECT on table c.s.t_vipr_all_open_findings"


def ts(days):
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def bulk(i, **kw):
    row = {"silk_id": "customer____DedupedTask____%02d" % i, "finding_display_id": "SILK-%07d" % i,
           "display_name": "SILK-%07d" % i, "severity": "high", "open": "true", "is_ignored": "false",
           "has_ticket": "false", "asset_silk_id": "a%d" % i}
    row.update(kw)
    return row


def day(i, **kw):
    row = {"display_name": "SILK-%07d" % i, "asset_name": "host%06d" % i, "asset_type": "host", "severity": "High",
           "last_seen": ts(1), "first_seen": ts(40), "sla_date": ts(-10), "sla_days_remaining": "10", "ticket_key": "",
           "open": "true", "ignored": "false", "max_open_cvss_score": "7.5", "risk_score": "40", "open_cves_count": "2",
           "owning_team": "Platform", "software_name": "openssl", "remediation_type": "patch"}
    row.update(kw)
    return row


def asset(i, **kw):
    row = {"silk_id": "a%d" % i, "name": "other-name-%d" % i, "is_active": "true", "last_seen": None, "priority": "3",
           "risk_score": "55"}
    row.update(kw)
    return row


def build(findings, daily, assets=()):
    joined, rows = merge({"findings": list(findings), "assets": list(assets)})
    fs, hosts, rejected = build_payloads(joined, rows, 7, NOW, open_rows=daily)
    return {f["displayId"]: f for f in fs}, {h["name"]: h for h in hosts}, rejected


def test_open_table_name_derives_from_the_bulk_table_and_can_be_overridden(monkeypatch):
    spec = next(s for s in extract.TABLE_REGISTRY if s.label == "open_findings")
    monkeypatch.setenv("VIPR_FINDINGS_TABLE", "example_prod_catalog.example_schema.t_vipr_all_findings")
    assert table_name(spec) == "example_prod_catalog.example_schema.t_vipr_all_open_findings"
    assert spec in active_specs()
    monkeypatch.setenv("VIPR_OPEN_FINDINGS_TABLE", " c.s.mine ")
    assert table_name(spec) == "c.s.mine"
    monkeypatch.delenv("VIPR_OPEN_FINDINGS_TABLE")
    monkeypatch.setenv("VIPR_FINDINGS_TABLE", "c.s.f")
    assert table_name(spec) == "" and spec not in active_specs()


def test_a_configured_daily_load_without_access_fails_closed_but_tenable_is_skipped(monkeypatch):
    for k, v in (("VIPR_FINDINGS_TABLE", "c.s.t_vipr_all_findings"), ("VIPR_ASSETS_TABLE", "c.s.a"), ("TENABLE_ASSETS_TABLE", "c.s.t")):
        monkeypatch.setenv(k, v)

    def run(client, warehouse, sql):
        if "t_vipr_all_open_findings" in sql or "FROM c.s.t " in sql:
            raise Exception(DENIED)
        return []
    monkeypatch.setattr(extract, "run_sql", run)
    with pytest.raises(RuntimeError, match="tables unavailable: open_findings"):
        extract.extract_all(None, "w")


def test_the_daily_load_adds_freshness_sla_ticket_and_cvss_to_the_finding():
    fs, _, _ = build([bulk(1, last_seen=None)], [day(1, ticket_key="SEC-9", max_open_cvss_score="9.4")], [asset(1)])
    f = fs["SILK-0000001"]
    assert (f["lastSeen"], f["daysSinceSeen"], f["viprLastSeenStale"]) == ("2026-12-09T12:00:00+00:00", 1, False)
    assert (f["slaDaysRemaining"], f["slaBreached"], f["ticketKey"], f["hasTicket"], f["missingTicket"]) == (10, False, "SEC-9", True, False)
    assert (f["cvssScore"], f["cvssSeverity"], f["severityBelowCvss"], f["riskScore"], f["cveCount"]) == (9.4, "critical", True, 40, 2)
    assert (f["owningTeam"], f["softwareName"], f["remediationType"], f["assetType"]) == ("Platform", "openssl", "patch", "host")
    assert (f["inDailyLoad"], f["inFindingsTable"], f["assetResolved"], f["assetName"]) == (True, True, True, "host000001")


@pytest.mark.parametrize("has_ticket, key, expected", [("false", "", False), ("true", "", True), ("false", "SEC-1", True), (None, "", False), (None, "SEC-1", True)])
def test_a_finding_is_ticketed_when_either_source_names_a_ticket(has_ticket, key, expected):
    fs, _, _ = build([bulk(1, has_ticket=has_ticket)], [day(1, ticket_key=key)])
    assert fs["SILK-0000001"]["hasTicket"] is expected and fs["SILK-0000001"]["missingTicket"] is (not expected)


def test_a_finding_only_in_the_daily_load_is_kept_and_flagged():
    fs, hosts, rejected = build([bulk(1)], [day(1), day(2)])
    only = fs["SILK-0000002"]
    assert (only["id"], only["inFindingsTable"], only["inDailyLoad"], only["open"], only["assetName"]) == ("SILK-0000002", False, True, True, "host000002")
    assert fs["SILK-0000001"]["inFindingsTable"] is True and not rejected and set(hosts) == {"host000001", "host000002"}


def test_an_open_finding_missing_from_the_daily_load_is_flagged_and_gives_no_host():
    fs, hosts, _ = build([bulk(1), bulk(2)], [day(1)])
    assert fs["SILK-0000002"]["inDailyLoad"] is False and fs["SILK-0000002"]["assetResolved"] is False and set(hosts) == {"host000001"}


def test_closed_and_ignored_daily_rows_are_not_in_the_open_set():
    fs, hosts, _ = build([bulk(1)], [day(1, open="false"), day(2, ignored="true"), day(3)])
    assert fs["SILK-0000001"]["inDailyLoad"] is False and "SILK-0000002" not in fs and set(hosts) == {"host000003"}


def test_conflicting_duplicate_daily_rows_are_rejected_and_identical_ones_collapse():
    _, _, rejected = build([bulk(1)], [day(1), day(1, severity="Low")])
    assert [(r["resource"], r["reason"]) for r in rejected] == [("open findings", "conflicting duplicate open finding id in latest batch")] * 2
    fs, _, rejected = build([bulk(1)], [day(1), day(1)])
    assert not rejected and fs["SILK-0000001"]["inDailyLoad"] is True


@pytest.mark.parametrize("score, band", [(None, None), (0, None), (0.1, "low"), (3.9, "low"), (4.0, "medium"), (6.9, "medium"),
                                          (7.0, "high"), (8.9, "high"), (9.0, "critical"), (10.0, "critical")])
def test_cvss_bands(score, band):
    assert cvss_severity(score) == band


@pytest.mark.parametrize("severity, cvss, below", [("Low", "9.8", True), ("High", "9.8", True), ("Critical", "9.8", False),
                                                    ("Medium", "5.0", False), ("Low", None, None), ("weird", "9.8", None)])
def test_severity_below_cvss(severity, cvss, below):
    fs, _, _ = build([bulk(1, severity=severity)], [day(1, severity=severity, max_open_cvss_score=cvss)])
    assert fs["SILK-0000001"]["severityBelowCvss"] is below


def test_hosts_merge_by_name_and_a_finding_without_a_name_takes_the_one_its_asset_id_carries():
    findings = [bulk(1, asset_silk_id="a1"), bulk(2, asset_silk_id="a1"), bulk(3, asset_silk_id="a1")]
    daily = [day(1, asset_name="host1"), day(2, asset_name="HOST1"), day(3, asset_name="")]
    fs, hosts, _ = build(findings, daily, [asset(1)])
    assert list(hosts) == ["host1"] and hosts["host1"]["openFindingsCount"] == 3
    assert fs["SILK-0000003"]["assetName"] == "host1" and fs["SILK-0000003"]["assetResolved"] is True


def test_a_host_takes_its_last_seen_from_its_newest_open_finding_and_goes_stale_with_it():
    findings = [bulk(1, asset_silk_id=None), bulk(2, asset_silk_id=None), bulk(3, asset_silk_id=None)]
    daily = [day(1, asset_name="old", last_seen=ts(30)), day(2, asset_name="mixed", last_seen=ts(30)), day(3, asset_name="mixed", last_seen=ts(2))]
    _, hosts, _ = build(findings, daily)
    assert (hosts["old"]["daysSinceSeen"], hosts["old"]["viprLastSeenStale"]) == (30, True)
    assert (hosts["mixed"]["daysSinceSeen"], hosts["mixed"]["viprLastSeenStale"], hosts["mixed"]["openFindingsCount"]) == (2, False, 2)


def test_a_host_counts_its_critical_high_breached_and_unticketed_findings():
    findings = [bulk(1, asset_silk_id=None, severity="critical", has_ticket="false"), bulk(2, asset_silk_id=None, has_ticket="true"),
                bulk(3, asset_silk_id=None, severity="low")]
    daily = [day(1, asset_name="h", severity="Critical", sla_date=ts(5), sla_days_remaining="-5"), day(2, asset_name="h"),
             day(3, asset_name="h", severity="Low")]
    _, hosts, _ = build(findings, daily)
    h = hosts["h"]
    assert (h["hostOpenCriticalCount"], h["hostOpenHighCount"], h["hostSlaBreachedCount"], h["hostMissingTicketCount"]) == (1, 1, 1, 2)


def test_the_asset_row_adds_active_and_priority_only_when_one_row_resolves():
    findings = [bulk(1, asset_silk_id="a1"), bulk(2, asset_silk_id="a2"), bulk(3, asset_silk_id="gone")]
    _, hosts, _ = build(findings, [day(1), day(2), day(3)], [asset(1), asset(2, is_active="false"), asset(2, is_active="true", name="dup")])
    assert (hosts["host000001"]["isActive"], hosts["host000001"]["assetPriority"], hosts["host000001"]["assetRiskScore"]) == (True, 3, 55)
    assert hosts["host000002"]["isActive"] is None and hosts["host000003"]["isActive"] is None and hosts["host000003"]["assetPriority"] is None


def test_the_asset_table_last_seen_never_reaches_a_host():
    _, hosts, _ = build([bulk(1)], [day(1, last_seen=ts(2))], [asset(1, last_seen=ts(500))])
    assert hosts["host000001"]["daysSinceSeen"] == 2


def test_a_finding_without_a_host_name_is_counted_but_is_not_a_host():
    fs, hosts, _ = build([bulk(1, asset_silk_id=None)], [day(1, asset_name="")])
    assert fs["SILK-0000001"]["assetResolved"] is False and hosts == {}


def test_without_a_daily_load_the_run_falls_back_to_the_bulk_tables():
    joined, rows = merge({"findings": [bulk(1)], "assets": [asset(1, last_seen=ts(3))]})
    fs, scans, _ = build_payloads(joined, rows, 7, NOW)
    assert fs[0].get("inDailyLoad") is None and scans[0]["daysSinceSeen"] == 3 and scans[0]["name"] == "other-name-1"


def test_prod_with_a_test_catalog_daily_load_is_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("VIPR_FINDINGS_TABLE", "example_prod_catalog.s.t_vipr_all_findings")
    monkeypatch.setenv("VIPR_ASSETS_TABLE", "example_prod_catalog.s.t_vipr_all_assets")
    monkeypatch.setenv("VIPR_OPEN_FINDINGS_TABLE", "example_test_catalog.s.t_vipr_all_open_findings")
    monkeypatch.setenv("DRATA_CONNECTION_ID", "1")
    monkeypatch.setenv("DRATA_RESOURCE_ID", "2")
    with mock.patch.object(cli, "get_client_for_env"), pytest.raises(SystemExit) as e:
        cli.main(["--warehouse-id", "w", "--output-dir", str(tmp_path), "--drata-prod"])
    assert e.value.code == 2


@pytest.mark.parametrize("severity, cvss, differs", [("Low", "9.8", True), ("Critical", "9.8", False), ("Critical", "5.0", True),
                                                      ("Medium", "5.0", False), ("Low", None, None), ("weird", "9.8", None)])
def test_severity_differs_from_cvss_in_both_directions(severity, cvss, differs):
    fs, _, _ = build([bulk(1, severity=severity)], [day(1, severity=severity, max_open_cvss_score=cvss)])
    assert fs["SILK-0000001"]["severityDiffersFromCvss"] is differs
