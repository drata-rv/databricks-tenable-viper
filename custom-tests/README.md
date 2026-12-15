# Vipr custom tests

Paste-ready tests for the Vipr custom connection, built in the Drata UI. Control mapping is a suggestion; confirm the control names in your tenant.

## Create all drafts at once

`python custom-tests/create_drafts.py` validates every test below and creates each as a draft through the Drata API. Run it once, at deployment; the nightly sync never calls it. It needs an API key with Create Custom Monitor and List Custom Connections (`DRATA_DEPLOY_API_KEY`, else `DRATA_API_KEY`) and `DRATA_CONNECTION_ID`; `DRATA_RESOURCE_ID` when the connection has several resources, and `--workspace-id` when the key sees several workspaces. `--dry-run` validates only. Nothing is created unless every recipe validates. A rerun skips drafts it already created (`--update` replaces their logic). Drafts do not run or affect compliance: run, publish and map each one in the Drata app (step 6 below). The suggested controls are in each draft's description.

## Create a test

1. Monitoring > Create test. Enter the name and description below.
2. Category Custom. Provider: the connection name. Resource: the resource name.
3. Evaluation threshold: All results must pass.
4. Filtering criteria > Add > Inclusion. Paste the filter into the Advanced editor.
5. Condition group > Advanced editor. Paste the condition. Tests marked Builder can also be entered field by field; Advanced tests need the Advanced editor.
6. Save the draft, run it, publish, then map it to the controls.

The guided builder lists top-level facts only. Fields inside `findings[]` and `assets[]`, such as `isActive`, are not listed; test them in the Advanced editor with a nested rule (Drata keeps array items out of the guided builder by design).

Each record is one result; records outside the filter are not scored. `finding` and `asset` records are one finding or host each, so a failing result names it and its fields (`displayId`, `assetName`, `slaDate`). Partition and summary records give the totals and pass when nothing fails. Every filter except the summary test's skips records whose `generatedAt` is older than 2 days, which hides records of items that have since closed.

Old records are the main way a test shows stale evidence. `upsert` never deletes, so a record from an earlier run stays in the resource until it is replaced or removed. Run `--push-mode session` (an atomic replace) so the resource holds only the current run; the `generatedAt` filter is the backstop, and a test built without it scores every old record.

## What each of the customer's ideas tests

A test is functional when one failing result is one finding or host someone can act on, it scores only the current run, and it cannot pass on an empty set.

| Idea | A failing result is | Tests |
| --- | --- | --- |
| Rating change / downgrade | a finding whose Vipr severity differs from the scanner rating or the CVSS band, higher or lower, with no owner or no SLA date; an in-scope finding with no SLA date or owner | severity-change-governed, finding-prioritized |
| SLA breach / remediation timeliness | an open finding past its SLA date; a host holding one of any severity; an open critical or any finding older than 30 days | finding-within-sla, host-within-sla, critical-patched-in-30-days, finding-age |
| Finding identity / reconciliation | a finding missing from the daily load or the bulk table, or with no host; a run with unmatched counts | finding-reconciled, records-reconcile |
| Remediation status / rescans | an open finding the scanner has not seen within the stale window; a finding open in one table and absent from the other | finding-seen-recently, finding-reconciled |
| Stale or missing scan data | a feed older than the limit; a host not seen within the stale window; a host marked inactive | scan-data-current, assets-seen-recently, host-active |
| Asset criticality / prioritization | a finding with no host; a finding with no SLA date or owner; a host with a breached SLA | finding-reconciled, finding-prioritized, host-within-sla |
| Exceptions / accepted risk | one ignored finding with no recorded source, no owner, or (ignored by a person) no rationale | ignored-source-recorded, ignored-have-owner, manual-ignores-have-rationale |
| Duplicate / unmapped records | a rejected conflicting duplicate; an open finding with an unknown severity | records-reconcile, severity-known |

Supporting checks: finding-ticketed (an open finding in scope names a ticket) and item-records-complete (no finding, host or ignored-finding record is missing or capped).

Drata reports Passed when every record is excluded, so a finding or host test shows Passed on an empty set. The summary carries `openCriticalFindingCount` and the other open counts by severity, `findingRecordCount`, `assetRecordCount`, `ignoredRecordCount` and `itemRecordsComplete`; the item-records-complete test fails when records are missing, capped or none exist.

What is open, and when each finding was last seen, comes from the daily open-findings load. The bulk findings table adds closed findings and ignores, and the assets table adds whether a host is active. A host is a name in the daily load; its last-seen date is its newest open finding, because the assets table has no usable last-seen date. Asset partitions and `asset` records cover hosts with open findings only.

## Facts

Records: S scanSummary, I ignoreSummary, FP findingPartition, AP assetPartition, F finding, A asset.

| Fact | Type | Records |
|---|---|---|
| `assetCount` | number | S |
| `assetPartitionCount` | number | S |
| `assetRecordCount` | number | S |
| `assetRecordsOmittedCount` | number | S |
| `assets` | array | AP |
| `assetsSourceAsOf` | string | S |
| `closedFindingsExcludedCount` | number | S |
| `cveCount` | number | F |
| `dailyLoadFindingCount` | number | S |
| `dailyLoadOnlyFindingCount` | number | S |
| `dailyLoadSourceAsOf` | string | S |
| `displayName` | string | S, I, FP, AP, F, A |
| `findingCount` | number | S |
| `findingPartitionCount` | number | S |
| `findingRecordCount` | number | S |
| `findingRecordsOmittedCount` | number | S |
| `findings` | array | FP |
| `findingsInScopeCount` | number | S |
| `findingsSourceAsOf` | string | S |
| `findingsWithoutAssetCount` | number | S |
| `generatedAt` | string | S, I, FP, AP, F, A |
| `hostsInScopeCount` | number | S |
| `id` | string | S, I, FP, AP, F, A |
| `ignoreRules` | array | I |
| `ignoredByRuleCount` | number | I |
| `ignoredCount` | number | I |
| `ignoredFindingsExcludedCount` | number | S |
| `ignoredInScopeCount` | number | S |
| `ignoredManualCount` | number | I |
| `ignoredRecordCount` | number | S |
| `ignoredRecordsOmittedCount` | number | S |
| `ignoredWithoutOwnerCount` | number | I |
| `ignoredWithoutSourceCount` | number | I |
| `inactiveAssetCount` | number | S, AP |
| `itemCount` | number | FP, AP |
| `itemRecordsComplete` | boolean | S |
| `itemSeverities` | string | S |
| `manualIgnoreWithoutRationaleCount` | number | I |
| `manualIgnores` | array | I |
| `open` | boolean | F |
| `openCriticalFindingCount` | number | S |
| `openFindingCount` | number | S, FP |
| `openFindingsNotInDailyLoadCount` | number | S |
| `openHighFindingCount` | number | S |
| `openInfoFindingCount` | number | S |
| `openLowFindingCount` | number | S |
| `openMediumFindingCount` | number | S |
| `openMissingTicketCount` | number | S, FP |
| `openSlaBreachedCount` | number | S, FP |
| `openSlaUnknownCount` | number | S, FP |
| `openTicketUnknownCount` | number | S, FP |
| `openUnknownFindingCount` | number | S |
| `partition` | number | FP, AP |
| `partitionCount` | number | FP, AP |
| `recordType` | string | S, I, FP, AP, F, A |
| `rejectedCount` | number | S |
| `severity` | string | FP, F |
| `severityBelowCvssCount` | number | S |
| `severityChangedCount` | number | S |
| `severityDiffersFromCvssCount` | number | S |
| `sourceAgeDays` | number | S, I, FP, AP, F, A |
| `sourceAsOf` | string | S, I, FP, AP, F, A |
| `sourceFresh` | boolean | S, I, FP, AP, F, A |
| `staleAssetCount` | number | S, AP |
| `staleFindingCount` | number | S |
| `tenableSourceAsOf` | string | S |
| `tenableStaleAssetCount` | number | S, AP |
| `tenableUnmatchedAssetCount` | number | S, AP |
| `viprId` | string | F, A |
| `viprLastSeenStale` | boolean | A |

`findings[]` items (Advanced editor, nested rule):

| Fact | Type |
|---|---|
| `assetId` | string |
| `assetName` | string |
| `closedAfterSla` | boolean |
| `closedAt` | string |
| `cveCount` | number |
| `cves` | array |
| `displayId` | string |
| `firstSeen` | string |
| `hasTicket` | boolean |
| `id` | string |
| `ignored` | boolean |
| `missingTicket` | boolean |
| `open` | boolean |
| `scannerSeverity` | string |
| `severityChanged` | boolean |
| `severityDirection` | string |
| `slaBreached` | boolean |
| `slaDate` | string |
| `toolSeverities` | string |
| `viprSeverity` | string |

`assets[]` items (Advanced editor, nested rule):

| Fact | Type |
|---|---|
| `assetPriority` | number |
| `assetRiskScore` | number |
| `assetType` | string |
| `daysSinceSeen` | number |
| `hostMissingTicketCount` | number |
| `hostOpenCriticalCount` | number |
| `hostOpenHighCount` | number |
| `hostSlaBreachedCount` | number |
| `id` | string |
| `isActive` | boolean |
| `lastSeen` | string |
| `name` | string |
| `openFindingsCount` | number |
| `tenableDaysSinceScan` | number |
| `tenableLastAuthenticatedScan` | string |
| `tenableLastScan` | string |
| `tenableMatch` | string |
| `tenableScanStale` | boolean |
| `viprLastSeenStale` | boolean |

`ignoreRules[]` items (Advanced editor, nested rule):

| Fact | Type |
|---|---|
| `findingCount` | number |
| `name` | string |

`manualIgnores[]` items (Advanced editor, nested rule):

| Fact | Type |
|---|---|
| `assetId` | string |
| `displayId` | string |
| `hasOwner` | boolean |
| `hasRationale` | boolean |
| `id` | string |
| `ignoredBy` | string |

## Operators

| Field type | Operators |
|---|---|
| string | `equal`, `notEqual`, `in`, `notIn`, `contains`, `doesNotContain`, `startsWith`, `endsWith`, `exist`, `empty`, `isBefore`, `isAfter`, `withinLastDays`, `withinNextDays`, `withinLastHours`, `olderThanDays` |
| number | `equal`, `notEqual`, `in`, `notIn`, `lessThan`, `lessThanOrEqual`, `greaterThan`, `greaterThanOrEqual`, `exist`, `isBefore`, `isAfter`, `withinLastDays`, `withinNextDays`, `withinLastHours`, `olderThanDays` |
| boolean | `equal`, `notEqual`, `in`, `notIn`, `exist` |
| array of objects | `contains`, `doesNotContain`, `exist`, `empty`, `all`, `any`, `none`, `notAll` |

Operator names are exact: `equal` and `exist`, never `equals` or `exists`. Booleans and numbers are JSON values, not strings.

Date strings stay plain strings, so they offer the string operators and the date operators. Day operators use UTC calendar days: `withinLastDays` includes today and the day N days ago; `olderThanDays` is strictly older. `isBefore` and `isAfter` compare instants. A null or unparseable date is expected to fail every date operator.

Nullable fields (`string` or `null`) offer the same operators as their base type plus a null comparison. `equal true` and `equal false` both fail on null.

Array items are reachable only in the Advanced editor, through `all`, `any`, `none` or `notAll` with a nested rule whose facts are item properties. `all` and `none` pass on an empty array; `any` and `notAll` fail. Use `{"fact":"findings","path":"length","operator":"greaterThan","value":0}` to require items.

Limits: 7 conditions and 70 lines per code block; conditions inside a nested array rule are not counted.

## Tests

### 1. Vipr Scan Data Is Current

- Controls: DCF-18 Vulnerability Scans; DCF-455 Quarterly Internal Vulnerability Scans
- Editor: Builder
- Description: Vipr vulnerability data was refreshed within the allowed age and the nightly sync ran in the last 2 days.
- Note: Only this test checks freshness. The others skip records older than 2 days, so a stopped sync leaves them with no results and fails only this one.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"scanSummary"}
]}
```

Condition:

```json
{"all":[
  {"fact":"sourceFresh","operator":"equal","value":true},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

### 2. Vipr Assets Seen Recently

- Controls: DCF-18 Vulnerability Scans
- Editor: Builder
- Description: Every host that needs attention was seen within the stale window. A failing result is one host and names it.
- Note: A host is a name in the daily open-findings load; its last-seen date is its newest open finding. The window is SCAN_STALE_DAYS.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"asset"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"viprLastSeenStale","operator":"equal","value":false}
]}
```

### 3. Vipr Open Findings Within SLA

- Controls: DCF-18 Vulnerability Scans; DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Every open finding in scope is within its SLA date. A failing result is one finding and names it and its host.
- Note: Scope is ITEM_SEVERITIES (critical and high by default). An undetermined SLA fails.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"slaBreached","operator":"equal","value":false}
]}
```

### 4. Vipr Open Findings Are Ticketed

- Controls: DCF-18 Vulnerability Scans; DCF-315 Management of Security Vulnerabilities
- Editor: Builder
- Description: Every open finding in scope has a ticket. A failing result is one finding and names it and its host.
- Note: An undetermined ticket state fails.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"missingTicket","operator":"equal","value":false}
]}
```

### 5. Vipr Open Findings Are Prioritized With An Owner And An SLA

- Controls: DCF-20 Name to confirm in tenant; DCF-23 Security Issues are Prioritized; DCF-16 Name to confirm in tenant
- Editor: Builder
- Description: Every open finding in scope has an SLA date derived from its Vipr severity and a named owner. A failing result is one finding.
- Note: Scope is ITEM_SEVERITIES (critical and high by default). An open finding with no SLA date or no owner fails.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"hasOwner","operator":"equal","value":true},
  {"fact":"slaDate","operator":"exist","value":true}
]}
```

### 6. Vipr Open Findings Not Older Than 30 Days

- Controls: DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: No open finding in scope was first seen more than 30 days ago. A failing result is one finding and names it and its host.
- Note: The 30-day window is a placeholder; set the day count to the policy window.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"firstSeen","operator":"withinLastDays","value":30}
]}
```

### 7. Vipr Hosts Are Active

- Controls: DCF-18 Vulnerability Scans
- Editor: Builder
- Description: Every host that needs attention is marked active in Vipr. A failing result is one host and names it.
- Note: Hosts whose asset row is missing have no active flag and are not scored.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"asset"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2},
  {"fact":"isActive","operator":"exist","value":true}
]}
```

Condition:

```json
{"all":[
  {"fact":"isActive","operator":"equal","value":true}
]}
```

### 8. Vipr Open Findings Were Seen Recently

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: Every open finding of the chosen severities was seen by Vipr within the stale window. A failing result is one finding.
- Note: The window is SCAN_STALE_DAYS (default 7). The date is the finding's last_seen in the daily open-findings load.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"viprLastSeenStale","operator":"equal","value":false}
]}
```

### 9. Vipr Critical Findings Are Remediated Within 30 Days

- Controls: DCF-297 Critical Patches Installed; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: No open critical finding is older than 30 days. A failing result is one finding and names it.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"severity","operator":"equal","value":"critical"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"firstSeen","operator":"withinLastDays","value":30}
]}
```

### 10. Vipr Hosts Have No Breached SLAs

- Controls: DCF-18 Vulnerability Scans; DCF-23 Security Issues are Prioritized; DCF-160 Service Level Agreements (SLAs) for Security; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Every host with open findings has none past its SLA, whatever the severity. A failing result is one host and names it.
- Note: hostSlaBreachedCount counts breached open findings of every severity on the host. Hosts get a record when they hold an in-scope finding, need attention, or have a breached SLA.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"asset"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"hostSlaBreachedCount","operator":"equal","value":0}
]}
```

### 11. Vipr Severity Deviations Have An Owner And An SLA

- Controls: DCF-23 Security Issues are Prioritized; DCF-183 Vulnerability Management; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Every finding whose Vipr severity differs from the scanner rating or from the CVSS band, higher or lower, has an owner and an SLA date. A failing result is one finding.
- Note: Both directions count. The scanner comparison needs SCANNER_TOOL (and SCANNER_SEVERITY_MAP for numeric codes); the CVSS comparison uses the finding's highest open CVSS score and needs no setting.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"any":[
    {"fact":"severityChanged","operator":"equal","value":true},
    {"fact":"severityDiffersFromCvss","operator":"equal","value":true}
  ]},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"hasOwner","operator":"equal","value":true},
  {"fact":"slaDate","operator":"exist","value":true}
]}
```

### 12. Vipr Open Findings Reconcile Across Tables

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: Every open finding is in the daily open-findings load, in the bulk findings table, and names a host. A failing result is one finding.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"inDailyLoad","operator":"equal","value":true},
  {"fact":"inFindingsTable","operator":"equal","value":true},
  {"fact":"assetResolved","operator":"equal","value":true}
]}
```

### 13. Vipr Findings Have A Known Severity

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: No finding carries a Vipr severity outside info, low, medium, high and critical.
- Note: Counts open findings whose Vipr severity is outside info, low, medium, high and critical.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"scanSummary"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"openUnknownFindingCount","operator":"equal","value":0}
]}
```

### 14. Vipr Records Are Unique, Mapped And Reconciled

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: No conflicting duplicates were rejected, every open finding names a host, and the daily open-findings load and the bulk findings table agree.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"scanSummary"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"rejectedCount","operator":"equal","value":0},
  {"fact":"findingsWithoutAssetCount","operator":"equal","value":0},
  {"fact":"openFindingsNotInDailyLoadCount","operator":"equal","value":0},
  {"fact":"dailyLoadOnlyFindingCount","operator":"equal","value":0}
]}
```

### 15. Vipr Every In-Scope Finding And Host Has Its Own Record

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: Every open finding of the item severities and every host that needs attention has its own record, and at least one finding record exists, so the finding and host tests evaluate them all instead of passing with every record excluded.
- Note: Scope is ITEM_SEVERITIES (critical and high by default). Fails when MAX_ITEM_RECORDS is 0 or too low, or when no finding of those severities is open. A finding or host test that shows Passed with every record excluded found no record matching its filter; openCriticalFindingCount and findingRecordCount on the summary say whether any existed.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"scanSummary"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"itemRecordsComplete","operator":"equal","value":true},
  {"fact":"findingRecordCount","operator":"greaterThan","value":0}
]}
```

### 16. Vipr Ignored Findings Have a Recorded Source

- Controls: None (diagnostic)
- Editor: Builder
- Description: Every ignored finding names the automation rule or person that ignored it. A failing result is one ignored finding and names it.
- Note: Diagnostic, not a compliance test: a failure means Vipr holds an ignore with no recorded source. The two tests below do not score those findings.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"ignoredFinding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"ignoreSourceRecorded","operator":"equal","value":true}
]}
```

### 17. Vipr Ignored Findings Have an Owner

- Controls: DCF-15 Name to confirm in tenant; DCF-17 Name to confirm in tenant; DCF-183 Vulnerability Management
- Editor: Builder
- Description: Every ignored finding with a recorded source has a remediation or security owner. A failing result is one ignored finding and names it.
- Note: Covers ignores made by automation rules and by people, open or closed findings.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"ignoredFinding"},
  {"fact":"ignoreSourceRecorded","operator":"equal","value":true},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"hasOwner","operator":"equal","value":true}
]}
```

### 18. Vipr Manual Ignores Have a Rationale

- Controls: DCF-15 Name to confirm in tenant; DCF-17 Name to confirm in tenant; DCF-183 Vulnerability Management
- Editor: Builder
- Description: Every finding ignored by a person has a written rationale. An automation rule is its own rationale. A failing result is one ignored finding and names it.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"ignoredFinding"},
  {"fact":"ignoredByPerson","operator":"equal","value":true},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"ignoredHasRationale","operator":"equal","value":true}
]}
```
