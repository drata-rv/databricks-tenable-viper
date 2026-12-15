import json
import pathlib
from unittest import mock

import pytest
from test_batching import A, F, NOW, build

from vipr_drata import cli
from vipr_drata.batching import SEVERITIES, item_key, parse_item_severities
from vipr_drata.db.secrets import ConfigError

SCHEMA = json.loads((pathlib.Path(__file__).parent.parent / "schemas" / "vipr_unified.schema.json").read_text())["properties"]


def items(recs, kind):
    return [r for r in recs if r["recordType"] == kind]


def test_open_findings_of_the_chosen_severities_get_one_record_each():
    findings = [F(1, viprSeverity="critical"), F(2, viprSeverity="high"), F(3, viprSeverity="high", open=False),
                F(4, viprSeverity="medium"), F(5, viprSeverity="high", ignored=True)]
    recs = build(findings, [])
    got = items(recs, "finding")
    assert sorted(r["viprId"] for r in got) == ["f00001", "f00002"]
    assert sorted(r["viprId"] for r in items(build(findings, [], item_severities=("medium",)), "finding")) == ["f00004"]
    assert all(r["recordType"] == "finding" and "findings" not in r and r["open"] is True for r in got)


def test_finding_record_is_named_and_carries_every_field_top_level():
    rec = items(build([F(1, viprSeverity="high", displayId="SILK-0100001", assetName="host-0001", assetId="a9", slaBreached=True)], []), "finding")[0]
    assert rec["id"] == "vipr-finding-SILK-0100001" and rec["displayName"] == "SILK-0100001 - High - host-0001"
    assert (rec["severity"], rec["slaBreached"], rec["assetId"], rec["displayId"]) == ("high", True, "a9", "SILK-0100001")
    assert {"generatedAt", "sourceAsOf", "sourceAgeDays", "sourceFresh"} <= set(rec) and "viprSeverity" not in rec


def test_record_ids_use_the_tail_of_the_vipr_id_and_stay_unique():
    full = "customer____DedupedTask____" + "ab" * 20
    assert item_key(full) == "ab" * 20 and item_key("plain") == "plain"
    twin = build([F(1, id=full, viprSeverity="high", displayId=None),
                  F(2, id=full.replace("DedupedTask", "Other"), viprSeverity="high", displayId=None)], [])
    ids = [r["id"] for r in items(twin, "finding")]
    assert len(ids) == len(set(ids)) == 2 and ids[0] == "vipr-finding-" + "ab" * 20


def test_record_ids_carry_the_finding_and_host_name_and_stay_unique():
    recs = build([F(1, id="x1", displayId="SILK-0100002", viprSeverity="high"),
                  F(2, id="x2", displayId="SILK-0100002", viprSeverity="high")],
                 [A(1, name="ip-10-0-0-1.example.internal", viprLastSeenStale=True), A(2, name="IP 10/0", viprLastSeenStale=True)])
    ids = [r["id"] for r in recs if r["recordType"] in ("finding", "asset")]
    assert ids[0] == "vipr-finding-SILK-0100002" and ids[1].startswith("vipr-finding-SILK-0100002-") and len(set(ids)) == 4
    assert "vipr-asset-ip-10-0-0-1.example.internal" in ids and "vipr-asset-IP-10-0" in ids


def test_assets_are_recorded_when_stale_inactive_or_holding_an_open_finding():
    assets = [A(1, viprLastSeenStale=True), A(2, isActive=False), A(3, tenableScanStale=True), A(4), A(5)]
    findings = [F(1, viprSeverity="critical", assetId="a0005"), F(2, viprSeverity="low", assetId="a0004")]
    got = {r["viprId"] for r in items(build(findings, assets), "asset")}
    assert got == {"a0001", "a0002", "a0003", "a0005"}


def test_asset_record_is_named_and_renames_the_host_finding_count():
    rec = items(build([], [A(1, viprLastSeenStale=True, assetType="host", name="host-0002", openFindingsCount=4)]), "asset")[0]
    assert rec["displayName"] == "host-0002 - host" and rec["hostOpenFindingCount"] == 4
    assert "openFindingsCount" not in rec and rec["viprLastSeenStale"] is True and "assets" not in rec


def test_the_cap_keeps_the_most_urgent_findings_and_the_summary_counts_the_rest():
    findings = [F(1, viprSeverity="high", slaBreached=False), F(2, viprSeverity="critical", slaBreached=False),
                F(3, viprSeverity="high", slaBreached=True, firstSeen="2025-01-02T00:00:00+00:00"),
                F(4, viprSeverity="high", slaBreached=True, firstSeen="2025-01-01T00:00:00+00:00")]
    recs = build(findings, [A(1, viprLastSeenStale=True)], max_item_records=3)
    assert [r["viprId"] for r in items(recs, "finding")] == ["f00002", "f00004", "f00003"]
    assert [r["viprId"] for r in items(recs, "asset")] == ["a0001"]
    assert (recs[0]["findingRecordsOmittedCount"], recs[0]["assetRecordsOmittedCount"]) == (1, 0)


def test_findings_and_hosts_are_capped_separately_and_zero_disables_item_records():
    both = [A(1, viprLastSeenStale=True), A(2, viprLastSeenStale=True)]
    recs = build([F(1, viprSeverity="high"), F(2, viprSeverity="high")], both, max_item_records=1)
    assert len(items(recs, "finding")) == 1 and len(items(recs, "asset")) == 1
    assert (recs[0]["findingRecordsOmittedCount"], recs[0]["assetRecordsOmittedCount"]) == (1, 1)
    room = build([F(1, viprSeverity="high")], both, max_item_records=2)
    assert len(items(room, "finding")) == 1 and len(items(room, "asset")) == 2 and room[0]["assetRecordsOmittedCount"] == 0
    off = build([F(1, viprSeverity="high")], [A(1, viprLastSeenStale=True)], max_item_records=0)
    assert not items(off, "finding") and not items(off, "asset") and off[0]["findingRecordsOmittedCount"] == 0


def test_every_ignored_finding_gets_a_named_record_with_the_facts_the_ignore_tests_read():
    ign = [F(1, ignored=True, displayId="SILK-11", ignoredBy="Rule A", ignoredType="automation_rule", hasOwner=True, assetName="h1"),
           F(2, ignored=True, displayId="SILK-12", ignoredBy="a@example.com", ignoredType="ui", ignoredHasRationale=True, hasOwner=False, open=False),
           F(3, ignored=True, displayId="SILK-13"), F(4, viprSeverity="high")]
    recs = build(ign, [])
    got = {r["displayId"]: r for r in items(recs, "ignoredFinding")}
    assert sorted(got) == ["SILK-11", "SILK-12", "SILK-13"] and "SILK-14" not in got
    a, b, c = got["SILK-11"], got["SILK-12"], got["SILK-13"]
    assert a["id"] == "vipr-ignored-SILK-11" and a["displayName"] == "SILK-11 - Ignored - Low - h1" and a["viprId"] == "f00001"
    assert (a["ignoreSourceRecorded"], a["ignoredByPerson"], a["hasOwner"], a["ignoredHasRationale"]) == (True, False, True, False)
    assert (b["ignoreSourceRecorded"], b["ignoredByPerson"], b["hasOwner"], b["ignoredHasRationale"]) == (True, True, False, True)
    assert (c["ignoreSourceRecorded"], c["ignoredByPerson"], c["hasOwner"]) == (False, False, False)
    assert {"generatedAt", "sourceAsOf"} <= set(a) and "findings" not in a and "viprSeverity" not in a
    assert (recs[0]["ignoredInScopeCount"], recs[0]["ignoredRecordCount"], recs[0]["ignoredRecordsOmittedCount"]) == (3, 3, 0)


def test_the_cap_drops_compliant_ignores_before_ignores_with_a_gap():
    ok = F(1, ignored=True, displayId="SILK-1", ignoredBy="Rule A", ignoredType="automation_rule", hasOwner=True)
    no_owner = F(2, ignored=True, displayId="SILK-2", ignoredBy="Rule A", ignoredType="automation_rule", hasOwner=False)
    no_why = F(3, ignored=True, displayId="SILK-3", ignoredBy="a@example.com", ignoredType="ui", hasOwner=True)
    no_source = F(4, ignored=True, displayId="SILK-4", hasOwner=True)
    recs = build([ok, no_owner, no_why, no_source], [], max_item_records=3)
    assert sorted(r["displayId"] for r in items(recs, "ignoredFinding")) == ["SILK-2", "SILK-3", "SILK-4"]
    assert recs[0]["ignoredRecordsOmittedCount"] == 1 and recs[0]["itemRecordsComplete"] is False
    off = build([ok], [], max_item_records=0)
    assert not items(off, "ignoredFinding") and off[0]["ignoredRecordsOmittedCount"] == 0 and off[0]["itemRecordsComplete"] is False


def test_every_key_the_batcher_can_emit_is_declared_in_the_schema():
    from vipr_drata.batching import ASSET_KEYS, FINDING_KEYS, IGNORED_KEYS, ITEM_FINDING_KEYS
    schema = json.loads((pathlib.Path(__file__).parent.parent / "schemas" / "vipr_unified.schema.json").read_text())["properties"]
    top = {k for k in ITEM_FINDING_KEYS + ASSET_KEYS + IGNORED_KEYS if k != "id"} - {"openFindingsCount", "viprSeverity"}
    assert not sorted(k for k in top if k not in schema), "missing top-level facts"
    assert not sorted(k for k in FINDING_KEYS if k not in schema["findings"]["items"]["properties"])
    assert not sorted(k for k in ASSET_KEYS if k not in schema["assets"]["items"]["properties"])


def test_every_fact_on_an_item_record_is_declared_in_the_schema():
    findings = [F(1, viprSeverity="high", displayId="SILK-1", assetName="h", assetId="a1", cves=["CVE-2026-1"], slaDate="2026-12-01T00:00:00+00:00",
                  scannerSeverity="high", severityChanged=False, severityDirection="upgraded", toolSeverities="t=1", closedAfterSla=None)]
    assets = [A(1, viprLastSeenStale=True, assetType="host", lastSeen="2026-09-01T00:00:00+00:00", daysSinceSeen=3, openFindingsCount=2,
                tenableLastScan="2026-09-01T00:00:00+00:00", tenableDaysSinceScan=3, tenableScanStale=False,
                tenableLastAuthenticatedScan="2026-09-01T00:00:00+00:00")]
    ign = F(2, ignored=True, displayId="SILK-2", ignoredBy="a@example.com", ignoredType="ui", ignoredHasRationale=True, hasOwner=True,
            assetName="h", assetId="a1", firstSeen="2026-01-01T00:00:00+00:00", closedAt="2026-02-01T00:00:00+00:00", open=False)
    recs = build(findings + [ign], assets)
    for rec in items(recs, "finding") + items(recs, "asset") + items(recs, "ignoredFinding") + recs[:1]:
        assert not sorted(k for k in rec if k not in SCHEMA), rec["id"]


@pytest.mark.parametrize("raw, expected", [
    (None, ("critical", "high")), ("", ("critical", "high")), ("high, critical", ("critical", "high")),
    ("MEDIUM", ("medium",)), ("low,info", ("low", "info"))])
def test_item_severities_parse(raw, expected):
    assert parse_item_severities(raw) == expected


@pytest.mark.parametrize("raw", ["urgent", "high,bogus", ",,"])
def test_item_severities_reject_unknown_names(raw):
    with pytest.raises(ConfigError, match="ITEM_SEVERITIES"):
        parse_item_severities(raw)


def test_cli_options_reach_the_records_and_a_capped_run_is_loud(monkeypatch, tmp_path, capsys):
    base = ["--local", "--local-rows", "400", "--local-data", str(tmp_path / "d"), "--output-dir", str(tmp_path / "o")]
    assert cli.main(base + ["--max-item-records", "5"]) == 0
    recs = json.load(open(tmp_path / "o" / "records.json"))
    assert len(items(recs, "finding")) == 5 and len(items(recs, "asset")) <= 5 and recs[0]["findingRecordsOmittedCount"] > 0
    err = capsys.readouterr().err
    assert "records items.capped cap=5" in err
    with pytest.raises(SystemExit):
        cli.main(base + ["--max-item-records", "-1"])
    assert cli.main(base + ["--item-severities", "nope"]) == 2
    assert "config.invalid" in capsys.readouterr().err


def test_item_records_are_part_of_what_the_run_pushes(monkeypatch, tmp_path):
    monkeypatch.setenv("DRATA_CONNECTION_ID", "1")
    monkeypatch.setenv("DRATA_RESOURCE_ID", "2")
    monkeypatch.setenv("DRATA_API_KEY", "k")
    with mock.patch.object(cli, "DrataClient") as DC:
        DC.return_value.upsert.return_value = (1, [])
        DC.return_value.unverified = 0
        assert cli.main(["--local", "--push", "--push-mode", "upsert", "--local-rows", "200", "--local-data", str(tmp_path / "d"),
                         "--output-dir", str(tmp_path / "o")]) == 0
    sent = DC.return_value.upsert.call_args.args[2]
    assert {"finding", "asset"} <= {r["recordType"] for r in sent} and len({r["id"] for r in sent}) == len(sent)
