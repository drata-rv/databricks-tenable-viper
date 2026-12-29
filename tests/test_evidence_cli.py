import json
from unittest import mock

import pytest

from vipr_drata import cli
from vipr_drata.evidence import assertions as A
from vipr_drata.evidence import schema as evidence_schema
from vipr_drata.evidence.cli import evidence_main

SHIPPED = json.loads(evidence_schema.PATH.read_text())
FILES = ("evidence_records.json", "evidence_exceptions.json", "evidence_report.md", "_evidence_run.log")


def local(tmp_path, *extra):
    cap = [] if "--exception-cap" in extra else ["--exception-cap", "25"]
    return cli.main(["evidence", "--local", "--local-data", str(tmp_path / "d"), "--output-dir", str(tmp_path / "o"), *cap, *extra])


def records(tmp_path):
    return json.load(open(tmp_path / "o" / "evidence_records.json"))


def target(monkeypatch, conn="41", res="9"):
    monkeypatch.setenv("EVIDENCE_CONNECTION_ID", conn)
    monkeypatch.setenv("EVIDENCE_RESOURCE_ID", res)
    monkeypatch.setenv("DRATA_API_KEY", "k")


def pushed(monkeypatch, tmp_path, *extra, stored=SHIPPED):
    target(monkeypatch)
    with mock.patch.object(cli, "DrataClient") as DC:
        client = DC.return_value
        client.resource_schema.return_value = stored
        client.upsert.return_value = (36, [])
        client.replace_via_session.return_value = (36, [], "complete")
        client.unverified, client.http_counts = 0, {200: 1}
        client.list_records.return_value = None
        return local(tmp_path, "--push", *extra), client


def scan_summary(tmp_path):
    return next(x for x in json.load(open(tmp_path / "o" / "evidence_summary.json")) if x["assertionId"] == "scan-activity")


def test_local_run_writes_the_records_the_exceptions_and_the_report(tmp_path):
    assert local(tmp_path) == 0
    assert all((tmp_path / "o" / f).exists() for f in FILES)
    recs = records(tmp_path)
    assert {r["assertionId"] for r in recs} <= {a.id for a in A.ASSERTIONS} and {"scan-activity", "data-reconciled"} <= {r["assertionId"] for r in recs} and 0 < len(recs) < 100
    assert all(r["recordKind"] in ("sample", "exception") for r in recs)
    summary = json.load(open(tmp_path / "o" / "evidence_summary.json"))
    assert {x["assertionId"] for x in summary} == {a.id for a in A.ASSERTIONS} and all("populationChecksum" in x for x in summary)
    assert "| scan-activity |" in (tmp_path / "o" / "evidence_report.md").read_text()
    assert all(e["assertionId"] and e["reason"] for e in json.load(open(tmp_path / "o" / "evidence_exceptions.json")))


def test_the_main_entry_point_dispatches_the_subcommand_and_applies_env_pairs(tmp_path):
    rc = cli.main(["evidence", "--local", "--local-data", str(tmp_path / "d"), "--output-dir", str(tmp_path / "o"),
                   "--env", "EVIDENCE_SAMPLE_SIZE=2", "--env", "EVIDENCE_SEED=fixed"])
    assert rc == 0
    samples = [r for r in records(tmp_path) if r["recordKind"] == "sample"]
    assert samples and all(x["sampleSeed"] == "fixed" for x in json.load(open(tmp_path / "o" / "evidence_summary.json")))
    per = {}
    for r in samples:
        per[r["assertionId"]] = per.get(r["assertionId"], 0) + 1
    assert max(per.values()) <= 2
    assert evidence_main is not None and cli.run_evidence is not None


def test_scale_volume_stays_bounded(tmp_path):
    assert local(tmp_path, "--local-rows", "20000") == 0
    recs = records(tmp_path)
    assert len(recs) <= len(A.ASSERTIONS) * 50 and sum(len(json.dumps(r)) for r in recs) < 400_000


@pytest.mark.parametrize("extra, fragment", [
    (["--sample-size", "0"], "sample_size must be an integer from 1 to 100"),
    (["--sample-size", "100", "--exception-cap", "2000"], "over EVIDENCE_MAX_RECORDS"),
    (["--targets", '{"nope": 90}'], "unknown assertion"),
    (["--sample-basis", "some"], "EVIDENCE_SAMPLE_BASIS"),
    (["--severities", "urgent"], "EVIDENCE_SEVERITIES"),
    (["--allow-empty", "nope"], "unknown assertion"),
])
def test_invalid_evidence_settings_abort_with_exit_2_before_any_work(tmp_path, capsys, extra, fragment):
    assert local(tmp_path, *extra) == 2
    assert fragment in capsys.readouterr().err and not (tmp_path / "o" / "evidence_records.json").exists()


def test_push_needs_an_evidence_target_of_its_own(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        local(tmp_path, "--push")
    assert e.value.code == 2 and "EVIDENCE_CONNECTION_ID" in capsys.readouterr().err
    monkeypatch.setenv("DRATA_CONNECTION_ID", "41")
    monkeypatch.setenv("DRATA_RESOURCE_ID", "9")
    target(monkeypatch)
    with pytest.raises(SystemExit) as e:
        local(tmp_path, "--push")
    assert e.value.code == 2 and "must differ" in capsys.readouterr().err


def test_upsert_push_overwrites_every_unused_slot_so_nothing_stale_survives(monkeypatch, tmp_path):
    rc, client = pushed(monkeypatch, tmp_path, "--push-mode", "upsert")
    assert rc == 0
    conn, res, sent = client.upsert.call_args.args
    built = records(tmp_path)
    assert (conn, res) == ("41", "9") and sent[:len(built)] == built and all(r["id"].startswith("vipr-ev-") for r in sent)
    assert len(sent) == len(A.ASSERTIONS) * 50 and len({r["id"] for r in sent}) == len(A.ASSERTIONS) * 50
    assert {r["recordKind"] for r in sent[len(built):]} == {"vacant"} and not client.replace_via_session.called


def test_session_is_the_default_and_replaces_the_evidence_resource_with_the_compact_set(monkeypatch, tmp_path):
    rc, client = pushed(monkeypatch, tmp_path)
    assert rc == 0 and not client.upsert.called
    conn, res, sent, _ = client.replace_via_session.call_args.args
    assert (conn, res) == ("41", "9") and sent == records(tmp_path) and all(r["recordKind"] != "vacant" for r in sent)


def test_an_unusable_session_falls_back_to_an_upsert_that_still_clears_old_slots(monkeypatch, tmp_path):
    target(monkeypatch)
    with mock.patch.object(cli, "DrataClient") as DC:
        client = DC.return_value
        client.resource_schema.return_value = SHIPPED
        client.replace_via_session.return_value = (0, [{"id": None, "error": "session unusable"}], "unusable")
        client.upsert.return_value = (459, [])
        client.unverified, client.http_counts = 0, {200: 1}
        client.list_records.return_value = None
        assert local(tmp_path, "--push") == 0
    assert len(client.upsert.call_args.args[2]) == len(A.ASSERTIONS) * 50


def test_one_resource_per_assertion_routes_each_group_to_its_own_resource(monkeypatch, tmp_path):
    mapping = {a.id: 100 + n for n, a in enumerate(A.ASSERTIONS)}
    monkeypatch.setenv("EVIDENCE_RESOURCE_MAP", json.dumps(mapping))
    monkeypatch.setenv("EVIDENCE_CONNECTION_ID", "41")
    monkeypatch.setenv("DRATA_API_KEY", "k")
    with mock.patch.object(cli, "DrataClient") as DC:
        client = DC.return_value
        client.resource_schema.return_value = SHIPPED
        client.upsert.return_value = (1, [])
        client.unverified, client.http_counts = 0, {200: 1}
        client.list_records.return_value = None
        assert local(tmp_path, "--push", "--push-mode", "upsert") == 0
    calls = {c.args[1]: c.args[2] for c in client.upsert.call_args_list}
    assert set(calls) == {str(v) for v in mapping.values()}
    for assertion_id, res in mapping.items():
        assert {r["assertionId"] for r in calls[str(res)]} == {assertion_id} and len(calls[str(res)]) == 50


@pytest.mark.parametrize("raw, fragment", [("nope", "JSON object"), ('{"scan-activity": 1}', "must name every assertion"),
                                           (json.dumps({a.id: True for a in A.ASSERTIONS}), "must be resource ids")])
def test_a_bad_resource_map_aborts(monkeypatch, tmp_path, capsys, raw, fragment):
    monkeypatch.setenv("EVIDENCE_RESOURCE_MAP", raw)
    assert local(tmp_path) == 2 and fragment in capsys.readouterr().err


def test_a_mapped_resource_equal_to_the_main_one_is_refused(monkeypatch, tmp_path, capsys):
    mapping = {a.id: 7 for a in A.ASSERTIONS}
    monkeypatch.setenv("EVIDENCE_RESOURCE_MAP", json.dumps(mapping))
    monkeypatch.setenv("EVIDENCE_CONNECTION_ID", "41")
    monkeypatch.setenv("DRATA_CONNECTION_ID", "41")
    monkeypatch.setenv("DRATA_RESOURCE_ID", "7")
    with pytest.raises(SystemExit) as e:
        local(tmp_path, "--push")
    assert e.value.code == 2 and "must differ" in capsys.readouterr().err


def test_old_resource_schema_is_refused_with_the_evidence_schema_named(monkeypatch, tmp_path, capsys):
    closed = dict(SHIPPED, additionalProperties=False, properties={"id": {}, "recordType": {}, "displayName": {}})
    rc, client = pushed(monkeypatch, tmp_path, stored=closed)
    err = capsys.readouterr().err
    assert rc == 2 and not client.upsert.called and "schemas/vipr_evidence.schema.json" in err


def test_missing_facts_in_the_resource_schema_warn_with_the_evidence_schema(monkeypatch, tmp_path, capsys):
    thin = json.loads(json.dumps(SHIPPED))
    del thin["properties"]["compliant"]
    rc, client = pushed(monkeypatch, tmp_path, stored=thin)
    err = capsys.readouterr().err
    assert rc == 0 and "schema facts_missing" in err and "paste schemas/vipr_evidence.schema.json" in err


def test_failed_records_report_the_evidence_schema_remedy(monkeypatch, tmp_path, capsys):
    target(monkeypatch)
    with mock.patch.object(cli, "DrataClient") as DC:
        client = DC.return_value
        client.resource_schema.return_value = SHIPPED
        client.upsert.return_value = (0, [{"id": "vipr-ev-x", "error": "item status 400: Schema validation failed"}])
        client.unverified, client.http_counts = 0, {400: 1}
        assert local(tmp_path, "--push", "--push-mode", "upsert") == 1
    assert "paste schemas/vipr_evidence.schema.json" in capsys.readouterr().err and (tmp_path / "o" / "_failed.json").exists()


def test_an_assertion_error_is_pushed_as_a_failing_record_and_exits_1(monkeypatch, tmp_path):
    with mock.patch.object(A.FindingsTicketed, "population", side_effect=KeyError("x")):
        rc, client = pushed(monkeypatch, tmp_path)
    broken = next(r for r in client.replace_via_session.call_args.args[2] if r["id"] == "vipr-ev-findings-ticketed-exception-001")
    assert rc == 1 and broken["compliant"] is False and broken["reason"] == "evaluation error: KeyError"


def test_too_few_findings_abort_a_push_but_not_a_dry_run(monkeypatch, tmp_path, capsys):
    target(monkeypatch)
    with mock.patch.object(cli, "DrataClient") as DC:
        assert local(tmp_path, "--push", "--min-findings", "999") == 2 and not DC.return_value.upsert.called
    assert "min_records.violated" in capsys.readouterr().err
    assert local(tmp_path, "--min-findings", "999") == 0


def test_dry_run_never_touches_drata(tmp_path):
    with mock.patch.object(cli, "DrataClient") as DC:
        assert local(tmp_path, "--dry-run") == 0
    assert not DC.called


ROW = {"silk_id": "f1", "finding_display_id": "SILK-0000001", "severity": "high", "tool_severity": '{"tenable": "high"}', "open": "true",
       "has_ticket": "true", "sla_date": "2999-01-01 00:00:00", "asset_silk_id": "a1", "__date": "2999-01-01", "__hour": "1"}
ASSET = {"silk_id": "a1", "name": "host1", "is_active": "true", "last_seen": "2999-01-01 00:00:00", "__date": "2999-01-01", "__hour": "1"}
DAILY = {"display_name": "SILK-0000001", "asset_name": "host1", "severity": "High", "open": "true", "ignored": "false",
         "last_seen": "2999-01-01 00:00:00", "sla_date": "2999-01-01 00:00:00", "ticket_key": "SEC-1", "__date": "2999-01-01", "__hour": "1"}


def databricks(monkeypatch, tmp_path, history, *extra, batch="2999-01-01"):
    monkeypatch.setenv("VIPR_FINDINGS_TABLE", "c.s.t_vipr_all_findings")
    monkeypatch.setenv("VIPR_ASSETS_TABLE", "c.s.t_vipr_all_assets")
    dated = lambda row: dict(row, __date=batch)  # noqa: E731

    def rows(client, wh, sql):
        assert "SELECT *" not in sql and "__raw" not in sql
        return [dated(ROW)] if "FROM c.s.t_vipr_all_findings" in sql else [dated(DAILY)] if "t_vipr_all_open_findings" in sql else [dated(ASSET)]

    with mock.patch("vipr_drata.evidence.cli.get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", rows), \
            mock.patch("vipr_drata.evidence.history.run_sql", history) as hist:
        rc = cli.main(["evidence", "--warehouse-id", "w", "--output-dir", str(tmp_path / "o"), "--dry-run", *extra])
    return rc, hist


def test_databricks_run_reads_the_batch_history_with_one_small_query(monkeypatch, tmp_path):
    batches = [{"batch_date": "2999-01-0%d" % d, "hosts_present": "5", "hosts_observed": "4"} for d in (1, 2)]
    rc, hist = databricks(monkeypatch, tmp_path, mock.Mock(return_value=batches))
    assert rc == 0 and hist.call_count == 1
    sql = hist.call_args.args[2]
    assert "t_vipr_all_open_findings" in sql and "COUNT(DISTINCT" in sql and "GROUP BY" in sql
    assert scan_summary(tmp_path)["cadenceKnown"] is True and scan_summary(tmp_path)["historyBatchDays"] == 2 and scan_summary(tmp_path)["scanDaysCovered"] == 2


def test_a_failing_history_query_degrades_to_unknown_cadence(monkeypatch, tmp_path, capsys):
    rc, hist = databricks(monkeypatch, tmp_path, mock.Mock(side_effect=RuntimeError("PERMISSION_DENIED: no access")))
    assert rc == 0
    assert "evidence history.unavailable reason=denied" in capsys.readouterr().err
    scan = scan_summary(tmp_path)
    assert scan["cadenceKnown"] is False and "longestGapDays" not in scan


def test_stale_source_tables_are_logged_and_fail_only_the_reconciliation_assertion(monkeypatch, tmp_path, capsys):
    rc, _ = databricks(monkeypatch, tmp_path, mock.Mock(return_value=[]), "--max-source-age-days", "3", batch="2020-01-01")
    assert rc == 0 and "evidence source.stale table=findings" in capsys.readouterr().err
    verdicts = {x["assertionId"]: x["compliant"] for x in json.load(open(tmp_path / "o" / "evidence_summary.json"))}
    assert verdicts["data-reconciled"] is False and verdicts["findings-ticketed"] is True and verdicts["open-within-sla"] is True


def test_env_example_lists_every_evidence_setting_the_cli_reads():
    import pathlib
    import re

    root = pathlib.Path(__file__).resolve().parent.parent
    code = (root / "src" / "vipr_drata" / "evidence" / "cli.py").read_text()
    env = (root / ".env.example").read_text()
    used = set(re.findall(r'"(EVIDENCE_[A-Z_]+)"', code))
    assert used and all(re.search(r"^%s=" % k, env, flags=re.M) for k in used), sorted(used)


def test_a_mistyped_prod_flag_is_a_config_error_not_a_silent_sandbox_run(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("DRATA_PROD", "ture")
    assert local(tmp_path) == 2 and "DRATA_PROD must be true or false" in capsys.readouterr().err
