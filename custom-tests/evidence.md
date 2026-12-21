# Vipr evidence tests

Paste-ready tests for the evidence connection, built in the Drata UI. The evidence connection is separate from the Vipr connection: it has its own schema ([`schemas/vipr_evidence.schema.json`](../schemas/vipr_evidence.schema.json)) and receives the records of `vipr-drata evidence`. Control mapping is a suggestion; confirm the control names in your tenant.

## What the records are

Each test is one control action. A run judges every item of the action's population in Databricks, so the verdict covers all the data, and sends Drata at most three kinds of record for it:

| Record | `recordKind` | Count | Content |
|---|---|---|---|
| Attestation | `attestation` | 1 | population, compliant count and share, target, checksum, source dates; `compliant` is false only when no exception row can carry the failure (empty population, stale source, scan gap) |
| Sample | `sample` | up to `EVIDENCE_SAMPLE_SIZE` (25) | seeded random occurrences of the action, each with its dates, owner and ticket |
| Exception | `exception` | up to `EVIDENCE_EXCEPTION_CAP` (1000), only when the verdict fails | every item in scope that misses the control, worst first, one row each |

A test evaluates its own assertion's records only, so its evidence file holds about 26 rows while the test passes, and one named row per failing item, up to the exception cap, while it fails: it grows with the defects, not with the inventory. The attestation row carries the population counts Drata's evidence does not show on its own.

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

Drata has no percentage threshold, so the target lives in the attestation: `EVIDENCE_TARGETS` sets it per assertion (default 100). When the attestation misses its target, the exception rows fail and each names one finding or host; the attestation itself passes, its `reason` states the miss, so the findings list holds only items someone can fix. When it meets the target, the exceptions are counted on the attestation (`exceptionCount`) and not listed. The sample rows are drawn from compliant occurrences by default (`EVIDENCE_SAMPLE_BASIS=compliant`); `all` draws from the whole population and a deviation in the sample then fails the test.

Each record carries `generatedAt`, and every filter except the freshness test's skips records older than 2 days.

Do not use Exclude on a sample or exception row: its id is a slot, and tomorrow the slot holds another item. Fix the finding, or change the target with `EVIDENCE_TARGETS`.

## One resource or nine

A test filters its own assertion's records inside one shared resource. Confirm once, with a draft test, that Drata's evidence file lists only the records the test scored and not the ones its filter skipped. If it lists the skipped ones too, give each assertion a resource of its own: create nine resources in the evidence connection with the same schema, set `EVIDENCE_RESOURCE_MAP` to `{"<assertion id>": <resource id>, ...}`, and create each draft with `create_drafts.py --catalog evidence_catalog.json --only <assertion id> --resource-id <resource id>`. The filters stay valid and each evidence file then holds one assertion's records only.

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
- Description: Hosts holding open findings in scope were observed by the scanner within the stale window, the newest observation is recent, and the daily batches show no gap longer than the window.
- Note: Needs the daily load: the host last-seen date is the newest observation of its open findings. When the daily table keeps earlier batches, the attestation also reports the scan days covered and the longest gap between them.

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
- Description: Every open finding in scope carries a Vipr severity, a remediation owner and an SLA date. A sample shows the scanner rating, the Vipr rating and the owner and SLA assigned.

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
- Description: Every open finding in scope names a remediation ticket. A sample shows the ticket, owner and SLA of each finding.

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

- Controls: DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved; DCF-24 SLA for Security Bugs; DCF-18 Vulnerability Scans
- Editor: Builder
- Description: No open finding in scope is past its SLA date. A sample shows the SLA date and time remaining of open findings.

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

- Controls: DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Findings closed in the window were closed on or before their SLA date. A sample shows closures with found, closed and SLA dates.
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
- Description: Critical findings closed in the window were closed within the critical limit of days from first sight, and no open critical finding is older than the limit.
- Note: An empty population passes: no critical finding exists to remediate. The attestation then reports zero criticals in scope.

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
- Description: Every ignored finding records who or what ignored it and has an owner; a finding ignored by a person also has a rationale. A sample shows how ignores are recorded.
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
- Description: Every open finding whose Vipr severity differs from the scanner rating or the CVSS band, in either direction, has an owner and an SLA date.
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
- Description: The source tables are within the allowed age, no source row was rejected, and every open finding has a Vipr severity. The attestation counts how the daily load, the bulk table and the host list reconcile.
- Note: Only this test checks freshness and the sync: it also fails when its record is older than 2 days. The others skip records older than 2 days, so a stopped sync leaves them with no results. Reconciliation gaps between tables are counted on the attestation and are not listed as findings.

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
