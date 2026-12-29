# Vipr evidence tests

Paste-ready tests for the evidence connection, built in the Drata UI. The evidence connection is separate from the Vipr connection: it has its own schema ([`schemas/vipr_evidence.schema.json`](../schemas/vipr_evidence.schema.json)) and receives the records of `vipr-drata evidence`. Control mapping is a suggestion; confirm the control names in your tenant.

## What the records are

Each test is one control action. A run judges every item of the action's population in Databricks, so the verdict covers all the data, and sends Drata item rows only, of two kinds:

| Record | `recordKind` | Count | Content |
|---|---|---|---|
| Sample | `sample` | up to `EVIDENCE_SAMPLE_SIZE` (25) | seeded random occurrences of the action, each with its dates, owner and ticket |
| Exception | `exception` | up to `EVIDENCE_EXCEPTION_CAP` (1000), only when the verdict fails | every item in scope that misses the control, worst first, one row each |

A test evaluates its own assertion's records only, so its evidence file holds about 26 rows while the test passes, and one named row per failing item, up to the exception cap, while it fails: it grows with the defects, not with the inventory. Population, compliant count, share, target and checksum are not sent to Drata: they are in `evidence_report.md` and `evidence_summary.json` of each run. When a failure belongs to no single item (stale source, scan gap), the sample items carry it as exception rows whose `reason` states the cause; an assertion with nothing in scope that should have items sends no rows.

A fourth kind, `vacant`, is a placeholder with `recordKind = vacant` that every test's filter skips. It exists only in `upsert` mode, which never deletes: each run overwrites every unused sample and exception slot with a placeholder, so a fixed exception does not linger as a failing row. `--push-mode session` (the default) replaces the whole resource and needs none.

## Create all drafts at once

Create a Custom connection from `schemas/vipr_evidence.schema.json` (display name key `displayName`), then run `python custom-tests/create_drafts.py --catalog evidence_catalog.json --connection-id <evidence connection>`. It validates every test below and creates each as a draft; `--dry-run` validates only. It needs an API key with Create Custom Monitor and List Custom Connections. Drafts do not run or affect compliance: run, publish and map each one in the Drata app.

## Create a test

1. Monitoring > Create test. Enter the name and description below.
2. Category Custom. Provider: the evidence connection. Resource: its resource.
3. Evaluation threshold: All results must pass.
4. Filtering criteria > Add > Inclusion. Paste the filter into the Advanced editor, or add each condition field by field.
5. Condition group: paste the condition, or enter it field by field. Every fact is top level, so the guided builder is enough.
6. Save the draft, run it, publish, then map it to the controls.

## Reading a result

Drata has no percentage threshold, so the target is applied before the push: `EVIDENCE_TARGETS` sets it per assertion (default 100). When the share misses its target, the exception rows fail and each names one finding or host, so the findings list holds only items someone can fix. When it meets the target, the exceptions are counted in `evidence_summary.json` and not sent. The sample rows are drawn from compliant occurrences by default (`EVIDENCE_SAMPLE_BASIS=compliant`); `all` draws from the whole population and a deviation in the sample then fails the test.

Each record carries `generatedAt`, and every filter except the freshness test's skips records older than 2 days.

Do not use Exclude on a sample or exception row: its id is a slot, and tomorrow the slot holds another item. Fix the finding, or change the target with `EVIDENCE_TARGETS`.

## One resource or eleven

A test filters its own assertion's records inside one shared resource. Confirm once, with a draft test, that Drata's evidence file lists only the records the test scored and not the ones its filter skipped. If it lists the skipped ones too, give each assertion a resource of its own: create eleven resources in the evidence connection with the same schema, set `EVIDENCE_RESOURCE_MAP` to `{"<assertion id>": <resource id>, ...}`, and create each draft with `create_drafts.py --catalog evidence_catalog.json --only <assertion id> --resource-id <resource id>`. The filters stay valid and each evidence file then holds one assertion's records only.

## Facts

| Fact | Type |
|---|---|
| `assertionId` | string |
| `assertionTitle` | string |
| `assetResolved` | boolean |
| `cadenceKnown` | boolean |
| `closedAt` | string |
| `compliant` | boolean |
| `compliantCount` | number |
| `compliantPct` | number |
| `controls` | string |
| `criticalCount` | number |
| `criticalExceptionCount` | number |
| `cvssSeverity` | string |
| `dailyLoadOnlyFindingCount` | number |
| `daysOpen` | number |
| `daysOverdue` | number |
| `daysSinceSeen` | number |
| `daysToClose` | number |
| `displayName` | string |
| `evidencePeriod` | string |
| `evidenceSummary` | string |
| `exceptionCount` | number |
| `exceptionsListed` | number |
| `findingsWithoutAssetCount` | number |
| `firstSeen` | string |
| `generatedAt` | string |
| `hasOwner` | boolean |
| `hasTicket` | boolean |
| `highCount` | number |
| `highExceptionCount` | number |
| `historyBatchDays` | number |
| `id` | string |
| `ignoredBy` | string |
| `ignoredByPerson` | boolean |
| `ignoredByPersonCount` | number |
| `ignoredByRuleCount` | number |
| `ignoredHasRationale` | boolean |
| `ignoredType` | string |
| `inDailyLoad` | boolean |
| `inFindingsTable` | boolean |
| `infoCount` | number |
| `infoExceptionCount` | number |
| `itemId` | string |
| `itemKind` | string |
| `itemName` | string |
| `lastSeen` | string |
| `longestGapDays` | number |
| `lowCount` | number |
| `lowExceptionCount` | number |
| `medianDaysToClose` | number |
| `mediumCount` | number |
| `mediumExceptionCount` | number |
| `methodVersion` | string |
| `newestObservationAgeDays` | number |
| `newestObservationAt` | string |
| `openFindingCount` | number |
| `openFindingsNotInDailyLoadCount` | number |
| `owningTeam` | string |
| `populationChecksum` | string |
| `populationCount` | number |
| `reason` | string |
| `recordKind` | string |
| `recordType` | string |
| `rejectedCount` | number |
| `sampleBasis` | string |
| `sampleMethod` | string |
| `sampleSeed` | string |
| `sampleSize` | number |
| `scanDaysCovered` | number |
| `scannerSeverity` | string |
| `scopeSeverities` | string |
| `severity` | string |
| `severityChanged` | boolean |
| `severityDirection` | string |
| `slaDate` | string |
| `sourceAgeDays` | number |
| `sourceAsOf` | string |
| `sourceFresh` | boolean |
| `targetPct` | number |
| `ticketKey` | string |
| `undeterminedCount` | number |
| `unknownCount` | number |
| `unknownExceptionCount` | number |
| `unknownSeverityCount` | number |
| `windowDays` | number |

## Tests

### 1. Vipr Evidence - Vulnerability scanning is active across hosts

- Controls: DCF-18 Vulnerability Scans; DCF-455 Quarterly Internal Vulnerability Scans
- Editor: Builder
- Description: Verifies that vulnerability scanning is active across hosts that hold open findings in scope. Each item is one host, evaluated on its last observation date against the stale window. The run also evaluates the age of the newest observation and the longest gap between daily batches against the same window.
- Note: Needs the daily load: the host last-seen date is the newest observation of its open findings. When the daily table keeps earlier batches, the run summary also reports the scan days covered and the longest gap between them.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"scan-activity"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 2. Vipr Evidence - Open findings are prioritized with an owner and an SLA

- Controls: DCF-23 Security Issues are Prioritized; DCF-20 Name to confirm in tenant; DCF-16 Name to confirm in tenant
- Editor: Builder
- Description: Verifies that open findings in scope are prioritized. Each item is one open finding, evaluated on whether a remediation owner and an SLA date are recorded.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"findings-prioritized"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 3. Vipr Evidence - Open findings are tracked in tickets

- Controls: DCF-18 Vulnerability Scans; DCF-315 Management of Security Vulnerabilities
- Editor: Builder
- Description: Verifies that open findings in scope are tracked in remediation tickets. Each item is one open finding, evaluated on whether it names a remediation ticket.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"findings-ticketed"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 4. Vipr Evidence - Open findings are within their SLA

- Controls: DCF-24 SLA for Security Bugs; DCF-677 Name to confirm in tenant; DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved; DCF-18 Vulnerability Scans
- Editor: Builder
- Description: Verifies that open findings in scope are within their SLA. Each item is one open finding, evaluated on its SLA date against the current date.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"open-within-sla"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 5. Vipr Evidence - Findings are remediated within their SLA

- Controls: DCF-24 SLA for Security Bugs; DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: Verifies that findings closed in the window were closed within their SLA. Each item is one closed finding, evaluated on its closed date against its SLA date.
- Note: Passes only when findings closed in the window. An empty window fails unless the assertion is listed in EVIDENCE_ALLOW_EMPTY.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"remediation-within-sla"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 6. Vipr Evidence - Critical findings are remediated within the critical window

- Controls: DCF-297 Critical Patches Installed; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Verifies that critical findings are remediated within the critical window. Each item is one critical finding, open or closed in the window, evaluated on the days from first seen to closed, or to today while open, against the critical limit.
- Note: An empty population passes: no critical finding exists to remediate. The test then has no rows and the run summary reports zero criticals in scope.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"critical-patched-in-30-days"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 7. Vipr Evidence - Ignored findings have a source, an owner and a rationale

- Controls: DCF-15 Name to confirm in tenant; DCF-17 Name to confirm in tenant; DCF-183 Vulnerability Management
- Editor: Builder
- Description: Verifies that ignored findings are governed. Each item is one ignored finding, evaluated on a recorded ignore source, a remediation owner and, for a manual ignore, a rationale.
- Note: An empty population passes: there is nothing to govern.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"ignores-governed"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 8. Vipr Evidence - Severity deviations have an owner and an SLA

- Controls: DCF-23 Security Issues are Prioritized; DCF-183 Vulnerability Management; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Verifies that severity deviations are governed. Each item is one open finding whose Vipr severity differs from the scanner rating or the CVSS band, evaluated on whether a remediation owner and an SLA date are recorded.
- Note: An empty population passes: there is nothing to govern. The scanner comparison needs SCANNER_TOOL.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"severity-deviations-governed"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 9. Vipr Evidence - Source data is fresh and reconciles across tables

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: Verifies that the source data is current and consistent. Each item is one open finding, evaluated on whether it carries a Vipr severity. The run also evaluates the age of the source tables and the count of rejected source rows.
- Note: Only this test checks freshness and the sync: it also fails when its record is older than 2 days. The others skip records older than 2 days, so a stopped sync leaves them with no results. Reconciliation gaps between tables are counted in the run summary and are not listed as findings.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"data-reconciled"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

### 10. Vipr Evidence - Open findings reconcile between the bulk table and daily load

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: Verifies that open findings reconcile between the bulk findings table and the daily load. Each item is one open finding, evaluated on its presence in both sources.
- Note: Needs the daily load: without it every finding is undetermined and the test fails.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"findings-reconciled"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```

### 11. Vipr Evidence - Open findings are matched to a host

- Controls: DCF-20 Name to confirm in tenant; DCF-23 Security Issues are Prioritized; DCF-16 Name to confirm in tenant
- Editor: Builder
- Description: Verifies that open findings in scope are matched to hosts. Each item is one open finding, evaluated on whether it resolves to a host record.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"assertionId","operator":"equal","value":"findings-matched-to-assets"},
  {"fact":"recordKind","operator":"notEqual","value":"vacant"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"compliant","operator":"equal","value":true}
]}
```
