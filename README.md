# vipr-drata

Databricks Vipr vulnerability tables to one Drata Custom Connection resource.

## Records

A run submits batched records.

| Record id | `recordType` | Content |
|---|---|---|
| `vipr-summary` | `scanSummary` | freshness, counts, source dates |
| `vipr-ignores` | `ignoreSummary` | ignored findings by source: counts, `ignoreRules[]`, `manualIgnores[]` |
| `vipr-findings-<severity>-NNN` | `findingPartition` | one severity, counts, `findings[]` |
| `vipr-assets-NNN` | `assetPartition` | counts, `assets[]` of hosts with open findings |
| `vipr-finding-<SILK id>` | `finding` | one open finding, every field top-level; named `SILK-1234567 - High - host` |
| `vipr-asset-<host name>` | `asset` | one host that is stale, inactive or holds an open finding in scope; named `host - type` |
| `vipr-ignored-<SILK id>` | `ignoredFinding` | one ignored finding: source, person or rule, owner, rationale; named `SILK-1234567 - Ignored - Low - host` |

Severities: `critical high medium low info unknown`. NNN starts at 001. Items are assigned to a partition by a stable hash of their id. Empty partitions are still sent. Partition counts grow in powers of two to keep each record near half of `MAX_RECORD_BYTES`. Closed findings older than `CLOSED_LOOKBACK_DAYS` are omitted. Ignored findings are not in partitions; each has an `ignoredFinding` record, and `vipr-ignores` counts them by source (automation rule or person), owner and rationale, lists each rule with its count, and lists manual ignores (up to 1000).

`finding` records cover open findings of `ITEM_SEVERITIES` and `asset` records the hosts that need attention, so a failing test result names the finding or host. `ignoredFinding` records cover every ignored finding, open or closed, so an ignore test names the finding. Findings, hosts and ignores are each capped at `MAX_ITEM_RECORDS`, most urgent first (ignores with a gap before sound ones); the summary counts what was left out (`findingRecordsOmittedCount`, `assetRecordsOmittedCount`, `ignoredRecordsOmittedCount`). It also counts open findings by severity and the records written (`openCriticalFindingCount`, `findingRecordCount`, `assetRecordCount`, `itemRecordsComplete`), because Drata marks a test Passed when every record is excluded. Records of items that close are not deleted by `upsert`; tests ignore them through a `generatedAt` filter, and `--push-mode session` removes them. Table names are fixed when the bundle is deployed: a deploy without the table `--var`s points the job back at the test catalog, whose newest batch is 2026-02-03. Each run logs `records sources` with every table's newest batch date and a `source.stale table=… age_days=…` warning for any older than `MAX_SOURCE_AGE_DAYS`.

Every record carries `generatedAt`, `sourceAsOf`, `sourceAgeDays` and `sourceFresh`. Partition records carry scalar counts (`openSlaBreachedCount`, `openMissingTicketCount`, `staleAssetCount`) for the guided test builder; the arrays serve Advanced-editor tests.

## Sources

`t_vipr_all_open_findings` is the daily load of what is open: severity, host name, `last_seen`, SLA, ticket key, CVSS, risk score and owning team. It is read from the latest batch, sits beside `VIPR_FINDINGS_TABLE` (override with `VIPR_OPEN_FINDINGS_TABLE`), and once configured it is required. The bulk tables enrich it:

- `t_vipr_all_findings`: closed findings, ignores, scanner severity and the SILK id, joined on `display_name` = `finding_display_id`.
- `t_vipr_all_assets`: whether a host is active and its priority, joined through the finding's asset id. Its `last_seen` is not used.

A host is a name in the daily load; its last-seen date is its newest open finding. A finding counts as ticketed when either source records a ticket. Hosts and findings the two sources disagree about are counted on the summary: `openFindingsNotInDailyLoadCount`, `dailyLoadOnlyFindingCount`, `findingsWithoutAssetCount`. Without a daily-load table the run falls back to the bulk tables alone.

Schema: [`schemas/vipr_unified.schema.json`](schemas/vipr_unified.schema.json). Tests: [`custom-tests/README.md`](custom-tests/README.md).

## Setup

Python 3.10+, from the repo root.

```
python3.12 -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env
pytest
```

The schema contract tests compare the column registry with the customer's table description spreadsheets. Keep those files in a local `docs/` folder, which git ignores; without them the tests skip. Never commit customer files, hostnames, finding ids or table names: use made-up values in tests and examples.

## Run

```
vipr-drata --local                       # synthetic data, no Databricks, no push
vipr-drata --local --local-rows 170000   # volume check
vipr-drata --dry-run                     # Databricks, no push
vipr-drata                               # push (sandbox unless --drata-prod)
vipr-drata --push-mode session           # atomic replace
```

Output in `./output`: `_run.log`, `records.json`, `_profile.json`, `_rejected.json`, `_failed.json` (on push errors). Log lines: `<UTC timestamp> <LEVEL> <component> <event> key=value`; INFO to stdout, WARN and ERROR to stderr, `--quiet` suppresses INFO.

## Configuration

Environment variables; blank means default. All reach the Databricks job.

| Variable | Default | Meaning |
|---|---|---|
| `DRATA_PUSH_MODE` | `upsert` | `upsert` updates in place and never deletes; `session` replaces the dataset atomically |
| `FINDING_PARTITIONS` | `{"critical":1,"high":2,"medium":4,"low":4,"info":1,"unknown":1}` | minimum partitions per severity, 1-256 |
| `ASSET_PARTITIONS` | `4` | minimum asset partitions, 1-256 |
| `ITEM_SEVERITIES` | `critical,high` | severities that get one record per open finding |
| `MAX_ITEM_RECORDS` | `20000` | cap on per-finding records and on per-host records, 0 disables them |
| `MAX_RECORD_BYTES` | `4000000` | record size limit, 100000-4500000 |
| `CLOSED_LOOKBACK_DAYS` | `90` | closed findings older than this are omitted |
| `MAX_SOURCE_AGE_DAYS` | `3` | `sourceFresh` is false when the oldest source table is older |
| `SCAN_STALE_DAYS` | `7` | a finding or host is stale when its last-seen date is older |
| `MIN_FINDINGS`, `MIN_ASSETS` | `1` | abort when fewer remain after the lookback |
| `MAX_REJECT_RATIO` | `0.05` | abort when rejected/total exceeds it; off with `--local` |
| `SCANNER_TOOL` | `tenable` | `tool_severity` key compared with Vipr severity |
| `SCANNER_SEVERITY_MAP` | | JSON map of numeric tool values, e.g. `{"1":"low","2":"medium"}` |
| `VIPR_OPEN_FINDINGS_TABLE` | next to `VIPR_FINDINGS_TABLE` | daily open-findings load |
| `TENABLE_ASSETS_TABLE` | | optional Tenable scan evidence |

## Drata

1. Create a Custom connection from `schemas/vipr_unified.schema.json`; display name key `displayName`.
2. Set `DRATA_CONNECTION_ID`, `DRATA_RESOURCE_ID`, `DRATA_API_KEY` (`DRATA_API_KEY_PROD` with `--drata-prod`).
3. Create the test drafts once with `python custom-tests/create_drafts.py` (needs a key with Create Custom Monitor and List Custom Connections; `--dry-run` validates only), then run, publish and map them in the Drata app. The tests are in [`custom-tests/README.md`](custom-tests/README.md).

Resource id: `GET /public/v2/custom-connections/{id}?expand[]=customResources`, `customResources[0].id`.

Before sending, the run reads the resource schema: it aborts (exit 2) when the schema requires fields the records lack, and warns (`schema facts_missing`) when facts used by the records are not declared, since tests cannot see them. Upgrading from 0.14 adds the `vipr-ignores` record and its fields: paste the schema file again. Upgrading from 0.13 or earlier renames fields: edit the resource schema in Drata and paste the schema file before building tests, or use a new connection. Records from earlier versions are not removed by upsert; run once with `--push-mode session` or use a new connection.

## Evidence pipeline

The records above mirror the source, one per finding and host, so a test's evidence file grows with the data. `vipr-drata evidence` (entry point `vipr-drata-evidence`) is a second pipeline with a Drata connection of its own whose evidence file does not grow. It judges every item of a control action's population, so the verdict covers all the data, and sends per action item rows only: a seeded sample of occurrences and, only when the action fails, the failing items: a passing test stays at about 26 rows, and a failing one names every failing item in scope up to the exception cap (default 1000), so the file grows with the defects, not with the inventory. Populations of ignores, severity deviations and scanned hosts follow `EVIDENCE_SEVERITIES` (default critical, high).

| Assertion | Population | Compliant when |
|---|---|---|
| `scan-activity` | hosts holding open findings | seen within `SCAN_STALE_DAYS`; newest observation recent; no gap in the batch history |
| `findings-prioritized` | open findings in scope | owner and SLA date |
| `findings-ticketed` | open findings in scope | names a ticket |
| `open-within-sla` | open findings in scope | not past SLA |
| `remediation-within-sla` | findings closed in the window | closed on or before SLA |
| `critical-patched-in-30-days` | critical findings, open or closed in the window | within the critical limit of days |
| `ignores-governed` | ignored findings | source, owner and (by a person) rationale |
| `severity-deviations-governed` | open findings differing from scanner or CVSS | owner and SLA date |
| `data-reconciled` | open findings | in both tables, known severity, host; sources fresh, no rejects |

Records `vipr-ev-<assertion>-sample-NNN`, `-exception-NNN` (item rows only); every one has `assertionId`, `recordKind`, `compliant` and `generatedAt`, so each test is `assertionId = X` and `compliant = true`. Population, compliant count and share, target, population checksum, sample seed and method are not sent to Drata; they go to `evidence_summary.json` and `evidence_report.md`. A failure that belongs to no single item (stale source, scan gap) is carried by the sample items as exception rows stating the cause. Samples draw from compliant occurrences by default; the seed is the run date. Names of people never leave: a person's ignore carries no identity. Do not Exclude a sample or exception row in Drata: its id is a slot, not an item. Empty populations fail in the run report and send no rows, except for ignores, severity deviations and critical remediation (no critical, nothing to remediate), which pass. Each run also writes `evidence_report.md`, `evidence_summary.json` (one summary per assertion) and `evidence_exceptions.json` (every exception) to the output directory.

```
vipr-drata evidence --local                # synthetic data, no Databricks, no push
vipr-drata evidence --dry-run              # Databricks, no push
vipr-drata evidence                        # push to EVIDENCE_CONNECTION_ID / EVIDENCE_RESOURCE_ID
```

| Variable | Default | Meaning |
|---|---|---|
| `EVIDENCE_CONNECTION_ID`, `EVIDENCE_RESOURCE_ID` | | the evidence resource; must differ from `DRATA_CONNECTION_ID`/`DRATA_RESOURCE_ID` |
| `EVIDENCE_RESOURCE_MAP` | | JSON of assertion id to resource id: one resource per assertion instead of one shared resource |
| `EVIDENCE_PUSH_MODE` | `session` | `session` replaces the resource, falling back to `upsert`; `upsert` overwrites every unused slot with a `vacant` placeholder the tests skip |
| `EVIDENCE_SAMPLE_SIZE` | `25` | sample rows per assertion, 1-100 |
| `EVIDENCE_EXCEPTION_CAP` | `1000` | named exception rows per failing assertion, 1-5000; the rest are counted in `evidence_summary.json` and listed in `evidence_exceptions.json` |
| `EVIDENCE_SEVERITIES` | `critical,high` | severities in scope of the finding assertions |
| `EVIDENCE_TARGETS` | | JSON of assertion id to required percent, default 100 each |
| `EVIDENCE_WINDOW_DAYS`, `EVIDENCE_CRITICAL_DAYS` | `90`, `30` | window for closed findings; limit for criticals |
| `EVIDENCE_HISTORY_DAYS` | `30` | batch history read for scan cadence (one aggregate query on the daily table) |
| `EVIDENCE_SAMPLE_BASIS` | `compliant` | `compliant`, or `all` (a deviation in the sample then fails the test) |
| `EVIDENCE_SEED` | run date | pin to repeat a sample |
| `EVIDENCE_ALLOW_EMPTY` | | assertion ids allowed to have no items |
| `EVIDENCE_CLOSED_TABLE` | derived from `VIPR_FINDINGS_TABLE` (`t_vipr_all_findings` to `t_vipr_closed_last_24hr_findings`) | table of recent closures, read over the last `EVIDENCE_WINDOW_DAYS` batches and merged as closed findings; unreadable table logs `closed.unavailable` and the run goes on without closures |
| `EVIDENCE_MAX_RECORDS` | `12000` | abort above this; the bound is assertions x (sample size + exception cap) |

It reads the same tables and settings as the main run. Create the evidence connection from [`schemas/vipr_evidence.schema.json`](schemas/vipr_evidence.schema.json) (display name key `displayName`), then `python custom-tests/create_drafts.py --catalog evidence_catalog.json`. For a quick start, `--catalog evidence_simple_catalog.json` creates two simple tests over all item rows: evidence refreshed in the last 2 days, and no failing items. Tests: [`custom-tests/evidence.md`](custom-tests/evidence.md). Regenerate the schema, catalog and document with `python -m vipr_drata.evidence.schema` and `python custom-tests/render.py`.

The bundle job `vipr_drata_evidence` (entry point `vipr-drata-evidence`) runs it nightly at 20:30 America/New_York, after the sync job. It shares the sync job's workspace, warehouse, secret scope, table and freshness variables, and has its own tenant switch `evidence_drata_prod` (the sync job keeps `drata_prod`, so one can push to sandbox while the other pushes to prod), plus `evidence_*` ones: `evidence_connection_id`, `evidence_resource_id`, `evidence_resource_map`, `evidence_push_mode`, `evidence_sample_size`, `evidence_exception_cap`, `evidence_window_days`, `evidence_critical_days`, `evidence_history_days`, `evidence_max_records`, `evidence_severities`, `evidence_targets`, `evidence_sample_basis`, `evidence_seed`, `evidence_allow_empty`, `evidence_closed_table`. It deploys paused: pass `--var evidence_schedule_status=UNPAUSED` to schedule it. The tests keep only records from the last 2 days, so an unscheduled or failing job leaves them without results. `--var` splits on commas, so set JSON values through `BUNDLE_VAR_evidence_targets` and `BUNDLE_VAR_evidence_resource_map`. The job has no failure notification: a bundle cannot leave an empty address out of `email_notifications`, so add one in your own target.

## Databricks

Set `DATABRICKS_{HOST,TOKEN,CLIENT_ID,CLIENT_SECRET}_{TEST|PROD}`, `DATABRICKS_WAREHOUSE_ID`, `VIPR_FINDINGS_TABLE` and `VIPR_ASSETS_TABLE` in `.env`. `--workspace test|prod` picks which set.

To use a Databricks CLI login instead, run `databricks auth login --host <url> --profile <name>`, then `vipr-drata --profile <name>` or `DATABRICKS_CONFIG_PROFILE=<name>`. The profile supplies host and credentials; local runs only.

Serverless has no PyPI access: `vendor/` holds the pure-Python wheels for `databricks-sdk` and `requests`, installed by `databricks.yml`. Refresh with `pip download -d vendor --only-binary=:all: --platform any --python-version 3.12 databricks-sdk==0.40.0 'requests>=2.31,<3'`. `python-dotenv` is an extra for local `.env` loading.

Deploy: bump `version` in `pyproject.toml`, then `databricks bundle deploy -t test|prod`. Prod needs `findings_table`, `assets_table`, `run_as` and `workspace.host`; the daily-load table follows `findings_table`.

Missing access degrades instead of aborting: a denied secret scope falls back to the job identity for SQL; an optional table (`TENABLE_ASSETS_TABLE`) without access is skipped with `extract table.skipped`, but the daily load, once configured, is required; a denied Drata key still builds and writes the records, then logs `drata push.skipped` and exits 1. Required tables without access are all listed in one run (`extract table.failed`).

`_profile.json` explains null fields: tool severity keys and values, asset join outcomes, null counts.

## Exit codes

`0` ok, `1` push or extraction failure, `2` configuration or guard abort, `130` interrupted.
