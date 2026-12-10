import json
from unittest import mock

import pytest

from helpers import flatten
from datetime import datetime, timezone

from vipr_drata import cli

FINDINGS = [{"silk_id": "f1", "finding_display_id": "SILK-0000001", "severity": "medium",
             "tool_severity": '{"tenable": "high"}', "open": "true", "has_ticket": "true", "sla_date": "2999-01-01 00:00:00",
             "asset_silk_id": "a1"}]
ASSETS = [{"silk_id": "a1", "name": "host1", "is_active": "true", "last_seen": "2000-01-01 00:00:00"}]
DAILY = [{"display_name": "SILK-0000001", "asset_name": "host1", "severity": "Medium", "open": "true", "ignored": "false",
          "last_seen": "2000-01-01 00:00:00", "sla_date": "2999-01-01 00:00:00", "sla_days_remaining": "900",
          "ticket_key": "SEC-1", "max_open_cvss_score": "9.1", "risk_score": "50"}]


def routed(findings=None, assets=None, daily=None):
    def rows(client, wh, sql):
        if "FROM c.s.t_vipr_all_findings" in sql:
            return FINDINGS if findings is None else findings
        if "FROM c.s.t_vipr_all_open_findings" in sql:
            return DAILY if daily is None else daily
        return ASSETS if assets is None else assets
    return rows
CONN, RES = "11", "12"


def fake_run_sql(client, wh, sql):
    assert "SELECT *" not in sql and "__raw" not in sql
    assert "MAX(__date)" in sql
    return routed()(client, wh, sql)


def _env(monkeypatch, tmp_path):
    monkeypatch.setenv("VIPR_FINDINGS_TABLE", "c.s.t_vipr_all_findings")
    monkeypatch.setenv("VIPR_ASSETS_TABLE", "c.s.t_vipr_all_assets")
    monkeypatch.setenv("DRATA_CONNECTION_ID", CONN)
    monkeypatch.setenv("DRATA_RESOURCE_ID", RES)
    return ["--warehouse-id", "w", "--output-dir", str(tmp_path)]


def _patched(**kw):
    stack = [mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql)]
    return stack


def test_dry_run_end_to_end(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql):
        assert cli.main(args + ["--dry-run"]) == 0
    flat = flatten(json.load(open(tmp_path / "records.json")))
    f, a = flat["findings"]["f1"], flat["assets"]["a1"]
    assert f["severityDirection"] == "downgraded" and f["slaBreached"] is False and f["assetId"] == "a1"
    assert a["viprLastSeenStale"] is True and a["tenableMatch"] == "not_configured"
    assert flat["summary"]["openFindingCount"] == 1 and flat["summary"]["assetCount"] == 1


def _patched_run(monkeypatch, tmp_path, extra=(), upsert=False):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "sandbox-key")
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql), \
            mock.patch.object(cli, "DrataClient") as DC:
        DC.return_value.upsert.return_value = (18, [])
        DC.return_value.replace_via_session.return_value = (18, [], "complete")
        DC.return_value.unverified = 0
        rc = cli.main(args + list(extra))
    return rc, DC


def test_push_defaults_to_one_atomic_session_with_the_fixed_record_set(monkeypatch, tmp_path, capsys):
    rc, DC = _patched_run(monkeypatch, tmp_path)
    assert rc == 0 and DC.call_args.args[1] == "sandbox-key"
    DC.return_value.upsert.assert_not_called()
    (call,) = DC.return_value.replace_via_session.call_args_list
    assert call.args[:2] == (CONN, RES)
    ids = [r["id"] for r in call.args[2]]
    assert ids[0] == "vipr-summary" and len(ids) == 2 + 13 + 4 + 1 and len(set(ids)) == len(ids)
    assert "vipr-findings-medium-004" in ids and "vipr-assets-004" in ids and any(i.startswith("vipr-asset-") for i in ids)
    assert "drata target tenant=sandbox push_mode=session" in capsys.readouterr().out


def test_upsert_mode_sends_the_same_record_set_without_a_session(monkeypatch, tmp_path):
    rc, DC = _patched_run(monkeypatch, tmp_path, ["--push-mode", "upsert"])
    assert rc == 0
    DC.return_value.replace_via_session.assert_not_called()
    (call,) = DC.return_value.upsert.call_args_list
    assert len(call.args[2]) == 20


def test_push_mode_env_and_invalid_values(monkeypatch, tmp_path):
    monkeypatch.setenv("DRATA_PUSH_MODE", "upsert")
    rc, DC = _patched_run(monkeypatch, tmp_path)
    assert rc == 0 and DC.return_value.upsert.call_count == 1
    monkeypatch.setenv("DRATA_PUSH_MODE", "Session")
    with pytest.raises(SystemExit) as e:
        _patched_run(monkeypatch, tmp_path)
    assert e.value.code == 2


def test_unverified_bulk_responses_print_a_warning(monkeypatch, tmp_path, capsys):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "k")
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql), \
            mock.patch.object(cli, "DrataClient") as DC:
        DC.return_value.replace_via_session.return_value = (18, [], "complete")
        DC.return_value.unverified = 3
        assert cli.main(args) == 0
    assert "bulk_response.unverified count=3" in capsys.readouterr().err


def test_prod_flag_uses_prod_key_and_never_sandbox(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "sandbox-key")
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql):
        assert cli.main(args + ["--drata-prod"]) == 2
        monkeypatch.setenv("DRATA_API_KEY_PROD", "prod-key")
        with mock.patch.object(cli, "DrataClient") as DC:
            DC.return_value.replace_via_session.return_value = (18, [], "complete")
            DC.return_value.unverified = 0
            assert cli.main(args + ["--drata-prod"]) == 0
    assert DC.call_args.args[1] == "prod-key"


def test_session_mode_failure_returns_nonzero(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "k")
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql), \
            mock.patch.object(cli.DrataClient, "replace_via_session",
                              return_value=(0, [{"id": "f1", "error": "x"}], "cancel")):
        assert cli.main(args + ["--push-mode", "session"]) == 1
    assert (tmp_path / "_failed.json").exists()


def test_rejected_items_do_not_block_the_session_replace(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "k")
    bad = FINDINGS + [dict(FINDINGS[0], silk_id="")]
    with mock.patch.object(cli, "get_client_for_env"), \
            mock.patch("vipr_drata.etl.extract.run_sql", routed(findings=bad)), \
            mock.patch.object(cli.DrataClient, "list_records", return_value=None), \
            mock.patch.object(cli.DrataClient, "replace_via_session", return_value=(18, [], "complete")) as sess:
        assert cli.main(args + ["--max-reject-ratio", "0.9"]) == 0
    (call,) = sess.call_args_list
    assert call.args[2][0]["rejectedCount"] == 1


@pytest.mark.parametrize("which,flag", [("findings", "--min-findings"), ("assets", "--min-assets")])
def test_empty_source_aborts_before_any_push(monkeypatch, tmp_path, capsys, which, flag):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "k")
    def rows(c, w, sql):
        if "t_vipr_all_open_findings" in sql:
            return []
        is_findings = "FROM c.s.t_vipr_all_findings" in sql
        return [] if (is_findings == (which == "findings")) else (FINDINGS if is_findings else ASSETS)
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", rows), \
            mock.patch.object(cli, "DrataClient") as DC:
        assert cli.main(args) == 2
        DC.assert_not_called()
        assert "ERROR guard min_records.violated short=%s" % which in capsys.readouterr().err
        assert cli.main(args + [flag, "0", "--dry-run"]) == 0
        assert cli.main(args + ["--dry-run"]) == 0
        assert "WARN  guard min_records.violated" in capsys.readouterr().err


def test_a_stale_findings_table_is_not_hidden_by_a_fresh_assets_table(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    old = [dict(FINDINGS[0], __date="2020-01-01", __hour="3")]
    fresh = [dict(ASSETS[0], __date=datetime.now(timezone.utc).date().isoformat(), __hour="1")]
    fresh_daily = [dict(DAILY[0], __date=datetime.now(timezone.utc).date().isoformat(), __hour="1")]
    with mock.patch.object(cli, "get_client_for_env"), \
            mock.patch("vipr_drata.etl.extract.run_sql", lambda c, w, sql: old if "FROM c.s.t_vipr_all_findings" in sql else (fresh_daily if "open_findings" in sql else fresh)):
        assert cli.main(args + ["--dry-run"]) == 0
    s = flatten(json.load(open(tmp_path / "records.json")))["summary"]
    assert s["sourceFresh"] is False and s["findingsSourceAsOf"].startswith("2020-01-01T03") and s["sourceAgeDays"] > 1000


@pytest.mark.parametrize("flags", [["--asset-partitions", "0"], ["--asset-partitions", "257"], ["--closed-lookback-days", "0"],
                                   ["--max-record-bytes", "5000000"], ["--max-record-bytes", "99999"],
                                   ["--max-source-age-days", "-1"], ["--min-findings", "-1"], ["--stale-days", "-1"],
                                   ["--finding-partitions", "{\"high\": 0}"], ["--finding-partitions", "x"]])
def test_invalid_sizing_settings_exit_2(monkeypatch, tmp_path, flags):
    args = _env(monkeypatch, tmp_path)
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql):
        try:
            code = cli.main(args + ["--dry-run"] + flags)
        except SystemExit as e:
            code = e.code
    assert code == 2


def test_sizing_settings_reach_the_records(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("ASSET_PARTITIONS", "3")
    monkeypatch.setenv("FINDING_PARTITIONS", '{"low": 2, "high": 1, "medium": 1, "critical": 1, "info": 1, "unknown": 1}')
    monkeypatch.setenv("MAX_SOURCE_AGE_DAYS", "36500")
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql):
        assert cli.main(args + ["--dry-run"]) == 0
    recs = json.load(open(tmp_path / "records.json"))
    assert [r["id"] for r in recs] == ["vipr-summary", "vipr-ignores", "vipr-findings-critical-001", "vipr-findings-high-001", "vipr-findings-medium-001",
                                       "vipr-findings-low-001", "vipr-findings-low-002", "vipr-findings-info-001", "vipr-findings-unknown-001",
                                       "vipr-assets-001", "vipr-assets-002", "vipr-assets-003", "vipr-asset-host1"]
    assert recs[0]["assetPartitionCount"] == 3 and recs[0]["sourceFresh"] is None
    monkeypatch.setenv("CLOSED_LOOKBACK_DAYS", "x")
    assert cli.main(args + ["--dry-run"]) == 2


def test_sigterm_cancels_the_session_and_exits_130(monkeypatch, tmp_path, capsys):
    import os
    import signal
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "k")
    posts = []

    def fake_post(url, data, timeout):
        posts.append((url.rsplit("/sessions/", 1)[-1], json.loads(data)))
        if len(posts) == 1:
            os.kill(os.getpid(), signal.SIGTERM)
        resp = mock.Mock(status_code=200, headers={}, text="")
        resp.json.return_value = None
        return resp

    session = mock.Mock()
    session.post.side_effect = fake_post
    session.get.return_value = mock.Mock(status_code=200, json=lambda: [])
    before = signal.getsignal(signal.SIGTERM)
    with mock.patch.object(cli, "get_client_for_env"), mock.patch("vipr_drata.etl.extract.run_sql", fake_run_sql), \
            mock.patch.object(cli.DrataClient, "_build_session", lambda self: session):
        assert cli.main(args) == 130
    assert signal.getsignal(signal.SIGTERM) == before
    cancels = [p for p in posts if p[1] == {"action": "cancel"}]
    assert len(cancels) == 1 and not any(p[1] == {"action": "complete"} for p in posts)
    assert "interrupted" in capsys.readouterr().err


def test_reject_ratio_guard_aborts_before_push(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("DRATA_API_KEY", "k")
    bad = [dict(FINDINGS[0], silk_id="")] * 3 + FINDINGS
    with mock.patch.object(cli, "get_client_for_env"), \
            mock.patch("vipr_drata.etl.extract.run_sql", routed(findings=bad)), \
            mock.patch.object(cli, "DrataClient") as DC:
        assert cli.main(args) == 2
    DC.assert_not_called()


def test_prod_with_test_catalog_source_refused(monkeypatch, tmp_path):
    args = _env(monkeypatch, tmp_path)
    monkeypatch.setenv("VIPR_FINDINGS_TABLE", "example_test_catalog.s.t")
    with pytest.raises(SystemExit) as e:
        cli.main(args + ["--drata-prod"])
    assert e.value.code == 2


def test_bad_env_values_fail_loudly(monkeypatch, tmp_path):
    with pytest.raises(SystemExit):
        cli.main(["--local", "--env", "NOEQUALS", "--local-data", str(tmp_path / "d")])
    monkeypatch.setenv("DRATA_PUSH_MODE", "Session")
    with pytest.raises(SystemExit):
        cli.main(["--local", "--local-data", str(tmp_path / "d"), "--output-dir", str(tmp_path)])


def test_env_flag_forms_and_precedence(monkeypatch, tmp_path):
    monkeypatch.setenv("OUTPUT_DIR", "ignored")
    out = tmp_path / "o"
    rc = cli.main(["--local", "--local-data", str(tmp_path / "d"), "--env", "OUTPUT_DIR=" + str(out),
                   "--env=SCAN_STALE_DAYS=3"])
    assert rc == 0 and (out / "records.json").exists()
    import os
    assert os.environ["SCAN_STALE_DAYS"] == "3"


def test_run_exits_with_main_status(monkeypatch):
    monkeypatch.setattr(cli, "main", lambda: 1)
    with pytest.raises(SystemExit) as e:
        cli.run()
    assert e.value.code == 1


def test_run_returns_without_exiting_on_success(monkeypatch):
    monkeypatch.setattr(cli, "main", lambda: 0)
    assert cli.run() is None


def test_local_mode_runs_without_databricks(tmp_path):
    out = tmp_path / "out"
    with mock.patch.object(cli, "get_client_for_env") as gc, mock.patch.object(cli.DrataClient, "upsert") as up:
        assert cli.main(["--local", "--local-data", str(tmp_path / "data"), "--output-dir", str(out)]) == 0
    gc.assert_not_called()
    up.assert_not_called()
    flat = flatten(json.load(open(out / "records.json")))
    f, a = flat["findings"], flat["assets"]
    rej = json.load(open(out / "_rejected.json"))
    assert f["f-001"]["viprSeverity"] == "medium" and f["f-001"]["severityDirection"] == "downgraded"
    assert f["f-002"]["slaBreached"] and f["f-002"]["missingTicket"]
    assert f["f-005"]["severityChanged"] is None and f["f-006"]["assetName"] == "host-ghost"
    assert a["a-001"]["tenableMatch"] == "matched" and a["a-002"]["tenableMatch"] == "ambiguous"
    assert a["a-002"]["viprLastSeenStale"] is True and "a-004" not in a
    assert {(r["resource"], r["reason"]) for r in rej} == {
        ("findings", "missing silk_id"), ("assets", "conflicting duplicate asset id in latest batch")}
    assert flat["summary"]["rejectedCount"] == 3 and flat["summary"]["sourceFresh"] is True
    severities = {r["severity"] for r in flat["partitions"]["findingPartition"] if r["itemCount"]}
    assert severities == {"critical", "high", "medium", "low"}


def test_local_regenerates_when_dir_empty_and_rejects_prod(monkeypatch, tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    assert cli.main(["--local", "--local-data", str(d), "--output-dir", str(tmp_path / "o")]) == 0
    assert (d / "findings.csv").exists()
    with pytest.raises(SystemExit):
        cli.main(["--local", "--drata-prod", "--local-data", str(d), "--output-dir", str(tmp_path)])


def test_local_push_goes_to_sandbox_only(monkeypatch, tmp_path):
    monkeypatch.setenv("DRATA_CONNECTION_ID", CONN)
    monkeypatch.setenv("DRATA_RESOURCE_ID", RES)
    monkeypatch.setenv("DRATA_API_KEY", "sandbox-key")
    monkeypatch.setenv("DRATA_API_KEY_PROD", "prod-key")
    with mock.patch.object(cli, "DrataClient") as DC:
        DC.return_value.replace_via_session.return_value = (18, [], "complete")
        DC.return_value.unverified = 0
        assert cli.main(["--local", "--push", "--local-data", str(tmp_path / "d"), "--output-dir", str(tmp_path)]) == 0
    assert DC.call_args.args[1] == "sandbox-key"
    assert DC.return_value.replace_via_session.call_count == 1


def test_local_rows_generates_scale_data_in_its_own_directory(tmp_path, capsys):
    base = tmp_path / "ld"
    assert cli.main(["--local", "--local-data", str(base), "--output-dir", str(tmp_path / "o"), "--local-rows", "2000"]) == 0
    assert (base / "scale" / "findings.csv").exists() and not (base / "findings.csv").exists()
    recs = json.load(open(tmp_path / "o" / "records.json"))
    parts = [r for r in recs if r["recordType"] not in ("finding", "asset")]
    assert 19 <= len(parts) <= 40 and recs[0]["findingCount"] <= 2000 and recs[0]["assetCount"] == 200
    assert "records=%d" % len(recs) in capsys.readouterr().out
