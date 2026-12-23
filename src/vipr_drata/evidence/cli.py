import argparse
import os
from datetime import datetime, timezone

from .. import __version__, log
from ..batching import freshness, size_of, source_as_of
from ..cli import (_dump, _env_bool, _env_number, _env_str, _has_tables, deliver, parse_scale)
from ..db.access import classify
from ..db.auth import get_client_for_env
from ..db.secrets import ConfigError
from ..etl.extract import TABLE_REGISTRY, active_specs, extract_all, merge, table_name
from ..etl.local import load_local_tables
from ..etl.sample_data import write_sample_data, write_scale_data
from ..transform import build_payloads
from .assertions import ASSERTIONS
from .build import build_evidence, max_records, vacant_records
from .closures import closed_findings, closed_table, fetch_closed, local_closed
from .history import cadence, fetch_history, local_history
from .policy import Policy, check_limits, parse_allow_empty, parse_resource_map, parse_severities, parse_targets
from .report import render_report, source_profile

SCHEMA_FILE = "schemas/vipr_evidence.schema.json"
SOURCE_LABELS = ("findings", "assets", "open_findings", "tenable_assets")


def build_parser():
    p = argparse.ArgumentParser(prog="vipr-drata evidence", description="Push item evidence: a seeded sample and the failing items.")
    p.add_argument("--workspace", default=_env_str("DATABRICKS_WORKSPACE", "test"), help="Databricks source: test|prod")
    p.add_argument("--profile", default=_env_str("DATABRICKS_CONFIG_PROFILE", ""), help="Databricks CLI profile")
    p.add_argument("--warehouse-id", default=os.getenv("DATABRICKS_WAREHOUSE_ID"))
    p.add_argument("--output-dir", default=_env_str("OUTPUT_DIR", "output"))
    p.add_argument("--stale-days", type=int, default=_env_number("SCAN_STALE_DAYS", 7, int), help="a host is stale beyond this age")
    p.add_argument("--drata-prod", action="store_true", default=_env_bool("DRATA_PROD"), help="push to the Drata prod tenant")
    p.add_argument("--push-mode", choices=["upsert", "session"], default=None, help="session replaces the resource (default, falls back to upsert); env EVIDENCE_PUSH_MODE")
    p.add_argument("--connection-id", default=os.getenv("EVIDENCE_CONNECTION_ID"), help="evidence connection, never the main one")
    p.add_argument("--resource-id", default=os.getenv("EVIDENCE_RESOURCE_ID"))
    p.add_argument("--resource-map", default=os.getenv("EVIDENCE_RESOURCE_MAP", ""), help="JSON of assertion id to resource id: one resource each")
    p.add_argument("--scanner-tool", default=os.getenv("SCANNER_TOOL") or "tenable")
    p.add_argument("--scanner-severity-map", default=os.getenv("SCANNER_SEVERITY_MAP", ""))
    p.add_argument("--max-source-age-days", type=int, default=_env_number("MAX_SOURCE_AGE_DAYS", 3, int))
    p.add_argument("--min-findings", type=int, default=_env_number("MIN_FINDINGS", 1, int))
    p.add_argument("--min-assets", type=int, default=_env_number("MIN_ASSETS", 1, int))
    p.add_argument("--max-reject-ratio", type=float, default=_env_number("MAX_REJECT_RATIO", None, float))
    p.add_argument("--allow-test-source-with-prod", action="store_true")
    p.add_argument("--sample-size", type=int, default=_env_number("EVIDENCE_SAMPLE_SIZE", 25, int), help="sample rows per assertion")
    p.add_argument("--exception-cap", type=int, default=_env_number("EVIDENCE_EXCEPTION_CAP", 1000, int), help="exception rows per failing assertion, 1-5000")
    p.add_argument("--window-days", type=int, default=_env_number("EVIDENCE_WINDOW_DAYS", 90, int), help="closed findings count from this window")
    p.add_argument("--critical-days", type=int, default=_env_number("EVIDENCE_CRITICAL_DAYS", 30, int))
    p.add_argument("--history-days", type=int, default=_env_number("EVIDENCE_HISTORY_DAYS", 30, int), help="batch history read for scan cadence")
    p.add_argument("--max-records", type=int, default=_env_number("EVIDENCE_MAX_RECORDS", 12000, int))
    p.add_argument("--severities", default=os.getenv("EVIDENCE_SEVERITIES", ""), help="severities in scope, default critical,high")
    p.add_argument("--targets", default=os.getenv("EVIDENCE_TARGETS", ""), help='JSON of assertion id to percent, e.g. {"open-within-sla":95}')
    p.add_argument("--sample-basis", default=_env_str("EVIDENCE_SAMPLE_BASIS", "compliant"), help="compliant|all")
    p.add_argument("--seed", default=os.getenv("EVIDENCE_SEED", ""), help="sample seed, default the run date")
    p.add_argument("--allow-empty", default=os.getenv("EVIDENCE_ALLOW_EMPTY", ""), help="assertion ids allowed to have no items")
    p.add_argument("--local", action="store_true", help="read --local-data files; no Databricks, no push unless --push")
    p.add_argument("--local-data", default=_env_str("LOCAL_DATA_DIR", "local_data"))
    p.add_argument("--local-rows", type=int, default=_env_number("LOCAL_ROWS", 0, int))
    p.add_argument("--push", action="store_true", help="with --local: push the synthetic evidence")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--cancel-open-sessions", action="store_true")
    p.add_argument("--env", action="append", metavar="KEY=VALUE")
    return p


def make_policy(args, now):
    known = [a.id for a in ASSERTIONS]
    return check_limits(Policy(
        sample_size=args.sample_size, exception_cap=args.exception_cap, window_days=args.window_days,
        critical_days=args.critical_days, stale_days=args.stale_days, history_days=args.history_days,
        max_records=args.max_records, severities=parse_severities(args.severities), sample_basis=args.sample_basis,
        seed=(args.seed or "").strip() or now.date().isoformat(), targets=parse_targets(args.targets, known),
        allow_empty=parse_allow_empty(args.allow_empty, known)))


def _source_dates(tables, now, limit):
    dates = {label: source_as_of(tables.get(label, [])) for label in ("findings", "assets")}
    dates.update({label: source_as_of(tables[label]) for label in SOURCE_LABELS[2:] if tables.get(label) is not None})
    log.info("evidence", "sources", **{k: (v.isoformat() if v else None) for k, v in dates.items()})
    for label, d in dates.items():
        age = None if d is None else (now - d).days
        if age is None or age > limit:
            log.warn("evidence", "source.stale", table=label, as_of=d.isoformat() if d else None, age_days=age, limit_days=limit)
    return dates


def _closed(client, args, policy):
    table = closed_table()
    if not table:
        log.warn("evidence", "closed.skipped", reason="no_closed_table", remedy="set EVIDENCE_CLOSED_TABLE")
        return None
    try:
        rows = fetch_closed(client, args.warehouse_id, table, policy.window_days)
    except Exception as e:
        log.warn("evidence", "closed.unavailable", error_type=type(e).__name__, detail=str(e)[:300], table=table)
        return None
    log.info("evidence", "closed.read", rows=len(rows), table=table, window_days=policy.window_days)
    return rows


def _history(client, args, tables, now, policy):
    spec = next(s for s in TABLE_REGISTRY if s.label == "open_findings")
    if args.local:
        rows = local_history(args.local_data, now, policy.history_days) if tables.get("open_findings") is not None else None
        return cadence(rows, now)
    table = table_name(spec)
    if not table or tables.get("open_findings") is None:
        log.warn("evidence", "history.skipped", reason="no_daily_load")
        return cadence(None, now)
    try:
        rows = fetch_history(client, args.warehouse_id, table, policy.history_days)
    except Exception as e:
        log.warn("evidence", "history.unavailable", reason=classify(e), error_type=type(e).__name__)
        return cadence(None, now)
    return cadence(rows, now)


def _load(args, now, policy):
    if args.local:
        if args.local_rows > 0:
            args.local_data = os.path.join(args.local_data, "scale")
            write_scale_data(args.local_data, args.local_rows)
            log.info("local", "data.generated", kind="scale", findings=args.local_rows, path=args.local_data)
        elif not _has_tables(args.local_data):
            write_sample_data(args.local_data)
            log.info("local", "data.generated", kind="sample", path=args.local_data)
        tables = load_local_tables(args.local_data)
        log.info("local", "tables.loaded", path=args.local_data, **{k: len(v) for k, v in tables.items()})
        tables["closed_rows"] = local_closed(args.local_data)
        return tables, _history(None, args, tables, now, policy)
    client = get_client_for_env(args.workspace, args.profile or None)
    log.info("extract", "connect", workspace=args.workspace, profile=args.profile or None)
    tables = extract_all(client, args.warehouse_id)
    log.info("extract", "complete", **{k: len(v) for k, v in tables.items()})
    tables["closed_rows"] = _closed(client, args, policy)
    return tables, _history(client, args, tables, now, policy)


def _validate(p, args):
    if args.max_reject_ratio is None:
        args.max_reject_ratio = 1.0 if args.local else 0.05
    for name, ok, hint in (("--min-findings", 0 <= args.min_findings <= 10**9, "0-1000000000"),
                           ("--min-assets", 0 <= args.min_assets <= 10**9, "0-1000000000"),
                           ("--max-source-age-days", 0 <= args.max_source_age_days <= 36500, "0-36500"),
                           ("--local-rows", 0 <= args.local_rows <= 5_000_000, "0-5000000"),
                           ("--max-reject-ratio", 0.0 <= args.max_reject_ratio <= 1.0, "0-1")):
        if not ok:
            p.error("%s out of range (%s)" % (name, hint))
    if args.local and args.drata_prod:
        p.error("--local never pushes to Drata prod; drop --drata-prod and unset DRATA_PROD")
    if args.local and not args.push:
        args.dry_run = True
    if not args.local and not args.warehouse_id:
        p.error("warehouse id required (--warehouse-id or DATABRICKS_WAREHOUSE_ID), or use --local")
    if not args.dry_run and not (args.connection_id and (args.resource_id or args.resource_map)):
        p.error("missing Drata evidence target: EVIDENCE_CONNECTION_ID and EVIDENCE_RESOURCE_ID or EVIDENCE_RESOURCE_MAP (a connection of its own)")
    main_pair = (os.getenv("DRATA_CONNECTION_ID"), os.getenv("DRATA_RESOURCE_ID"))
    if not args.dry_run and any((args.connection_id, res) == main_pair for res in args.destinations):
        p.error("the evidence resource must differ from DRATA_CONNECTION_ID/DRATA_RESOURCE_ID: it has its own schema and tests")
    if args.drata_prod and not args.local and not args.allow_test_source_with_prod:
        test_src = [s.env_var for s in active_specs() if s.label != "tenable_assets" and "test_catalog" in table_name(s).lower()]
        if test_src:
            p.error("refusing to push to Drata PROD from test-catalog tables (%s); set prod tables or pass "
                    "--allow-test-source-with-prod" % ", ".join(test_src))


def evidence_main(argv, bad_pairs=()):
    p = build_parser()
    if bad_pairs:
        p.error("malformed --env (need KEY=VALUE): " + ", ".join(bad_pairs))
    args = p.parse_args(argv)
    log.start(quiet=args.quiet, path=os.path.join(args.output_dir, "_evidence_run.log"))
    now = datetime.now(timezone.utc)
    policy = make_policy(args, now)
    if max_records(policy) > policy.max_records:
        raise ConfigError("sample size and exception cap allow %d records, over EVIDENCE_MAX_RECORDS %d" % (max_records(policy), policy.max_records))
    args.resource_map = parse_resource_map(args.resource_map, [a.id for a in ASSERTIONS])
    args.destinations = sorted(set(args.resource_map.values())) or [args.resource_id]
    scale = parse_scale(args.scanner_severity_map)
    if scale is None:
        p.error("--scanner-severity-map must be a JSON object mapping to info|low|medium|high|critical")
    if not args.local:
        unset = [s.env_var for s in active_specs() if s.required and not (os.getenv(s.env_var) or "").strip()]
        if unset:
            raise ConfigError("missing source table setting(s): " + ", ".join(unset))
    _validate(p, args)
    push_mode = args.push_mode or _env_str("EVIDENCE_PUSH_MODE", "session")
    log.info("evidence", "run.start", version=__version__, source="local" if args.local else "databricks",
             workspace=None if args.local else args.workspace, push_mode="none" if args.dry_run else push_mode, seed=policy.seed,
             sample_size=policy.sample_size, exception_cap=policy.exception_cap, severities=",".join(policy.severities),
             basis=policy.sample_basis)
    for stale in ("evidence_records.json", "evidence_exceptions.json", "evidence_report.md", "_evidence_failed.json"):
        if os.path.exists(os.path.join(args.output_dir, stale)):
            os.remove(os.path.join(args.output_dir, stale))
    try:
        tables, history = _load(args, now, policy)
    except ConfigError:
        raise
    except Exception as e:
        if args.local:
            raise
        log.error("extract", "failed", error_type=type(e).__name__, detail=str(e)[:300])
        return 1
    joined, assets = merge(tables)
    findings, hosts, rejected = build_payloads(joined, assets, args.stale_days, tenable_assets=tables.get("tenable_assets"),
                                               scanner_tool=(args.scanner_tool or "").strip() or "tenable", scanner_scale=scale,
                                               open_rows=tables.get("open_findings"), now=now)
    if tables.get("open_findings") is None:
        log.warn("evidence", "daily_load.missing", effect="scan_activity_undetermined", remedy="set VIPR_OPEN_FINDINGS_TABLE")
    closed = closed_findings(tables.get("closed_rows") or [], {f.get("displayId") for f in findings})
    findings = findings + closed
    log.info("evidence", "closed.merged", rows=len(tables.get("closed_rows") or []), added=len(closed))
    log.info("evidence", "derive.complete", findings=len(findings), hosts=len(hosts), rejected=len(rejected))
    dates = _source_dates(tables, now, args.max_source_age_days)
    stamp = freshness(now, dates, args.max_source_age_days)
    short = [n for n, have, need in (("findings", len(findings), args.min_findings), ("hosts", len(hosts), args.min_assets)) if have < need]
    if short:
        (log.warn if args.dry_run else log.error)("guard", "min_records.violated", short=short, findings=len(findings), hosts=len(hosts),
                                                  min_findings=args.min_findings, min_hosts=args.min_assets, pushed=False)
    if short and not args.dry_run:
        return 2
    evidence = build_evidence(findings, hosts, now=now, policy=policy, stamp=stamp, history=history, rejected=len(rejected))
    records = evidence.records
    for r in evidence.results:
        log.info("evidence", "assertion", id=r["assertion"], population=r.get("population"), compliant=r.get("compliant"),
                 exceptions=r.get("exceptions"), share=r.get("pct"), target=r.get("target"), ok=r.get("ok"),
                 sample=r.get("sample"), listed=r.get("listed"),
                 reasons="|".join("%s:%d" % (k, n) for k, n in r.get("reasonCounts", [])) or None)
    log.info("evidence", "records.built", records=len(records), total_kb=round(sum(size_of(r) for r in records) / 1000, 1),
             failing=sum(1 for r in evidence.results if not r.get("ok")), errors=len(evidence.errors))
    _dump(os.path.join(args.output_dir, "evidence_records.json"), records, indent=None)
    _dump(os.path.join(args.output_dir, "evidence_summary.json"), [r["summary"] for r in evidence.results if "summary" in r], indent=None)
    _dump(os.path.join(args.output_dir, "evidence_exceptions.json"), [e for r in evidence.results for e in r["exceptionList"]], indent=None)
    profile = source_profile(findings, now, policy.window_days)
    log.info("evidence", "source.profile", newest_closed=profile["newest_closed"],
             **{"%s_%s" % (sev, k): v for sev, c in profile["rows"].items() for k, v in c.items() if k != "open_unknown" or v})
    with open(os.path.join(args.output_dir, "evidence_report.md"), "w") as f:
        f.write(render_report(evidence.results, policy, stamp, profile))
    if len(records) > policy.max_records:
        log.error("guard", "records.over_limit", records=len(records), limit=policy.max_records, pushed=False)
        return 2
    code = 1 if evidence.errors else 0
    if args.dry_run:
        return code
    total = len(findings) + len(hosts) + len(rejected)
    if total and len(rejected) / total > args.max_reject_ratio:
        log.error("guard", "reject_ratio.exceeded", ratio=len(rejected) / total, max_ratio=args.max_reject_ratio, pushed=False)
        return 2
    return max([code] + [deliver(send, conn=args.connection_id, res=res, prod=args.drata_prod, workspace=args.workspace,
                                 push_mode=push_mode, output_dir=args.output_dir, cancel_foreign=args.cancel_open_sessions,
                                 local=args.local, schema_file=SCHEMA_FILE, fallback_records=fallback)
                         for res, send, fallback in payloads(records, policy, args)])


def payloads(records, policy, args):
    out = []
    for res, group in routed(records, args):
        ids = {a for a, r in args.resource_map.items() if r == res} if args.resource_map else None
        pad = vacant_records(group, policy, ids)
        out.append((res, group or pad, group + pad))
    return out


def routed(records, args):
    if not args.resource_map:
        return [(args.resource_id, records)]
    groups = {res: [] for res in args.resource_map.values()}
    for r in records:
        groups.setdefault(args.resource_map[r["assertionId"]], []).append(r)
    return sorted(groups.items())

