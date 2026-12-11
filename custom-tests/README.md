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

Drata reports Passed when every record is excluded, so a finding or host test shows Passed on an empty set. The summary carries `openCriticalFindingCount` and the other open counts by severity, `findingRecordCount`, `assetRecordCount` and `itemRecordsComplete`; the item-records-complete test fails when records are missing, capped or none exist.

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
| `ignoredManualCount` | number | I |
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

### 2. Vipr Critical Vulnerabilities Addressed

- Controls: DCF-18 Vulnerability Scans; DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: No open critical vulnerability is past its SLA date, and none has an undetermined SLA status. Ignored findings are not submitted.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"findingPartition"},
  {"fact":"severity","operator":"equal","value":"critical"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"openSlaBreachedCount","operator":"equal","value":0},
  {"fact":"openSlaUnknownCount","operator":"equal","value":0}
]}
```

### 3. Vipr High Vulnerabilities Addressed

- Controls: DCF-18 Vulnerability Scans; DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: No open high vulnerability is past its SLA date, and none has an undetermined SLA status. Ignored findings are not submitted.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"findingPartition"},
  {"fact":"severity","operator":"equal","value":"high"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"openSlaBreachedCount","operator":"equal","value":0},
  {"fact":"openSlaUnknownCount","operator":"equal","value":0}
]}
```

### 4. Vipr Medium and Low Vulnerabilities Within SLA

- Controls: DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Advanced
- Description: No open medium or low vulnerability is past its SLA date, and none has an undetermined SLA status. Ignored findings are not submitted.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"findingPartition"},
  {"fact":"severity","operator":"in","value":["medium","low"]},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"openSlaBreachedCount","operator":"equal","value":0},
  {"fact":"openSlaUnknownCount","operator":"equal","value":0}
]}
```

### 5. Vipr Critical and High Vulnerabilities Are Ticketed

- Controls: DCF-18 Vulnerability Scans; DCF-315 Management of Security Vulnerabilities
- Editor: Advanced
- Description: Every open critical and high vulnerability has a ticket, so it is tracked to resolution.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"findingPartition"},
  {"fact":"severity","operator":"in","value":["critical","high"]},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"openMissingTicketCount","operator":"equal","value":0},
  {"fact":"openTicketUnknownCount","operator":"equal","value":0}
]}
```

### 6. Vipr Assets Seen Recently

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

### 7. Vipr Open Findings Within SLA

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

### 8. Vipr Open Findings Are Ticketed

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

### 9. Vipr Open Findings Not Older Than 30 Days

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

### 10. Vipr Hosts Are Active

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

### 11. Vipr Open Findings Were Seen Recently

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

### 12. Vipr Critical Findings Are Remediated Within 30 Days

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

### 13. Vipr Hosts With Critical Findings Have No Breached SLAs

- Controls: DCF-23 Security Issues are Prioritized; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Every host that holds an open critical finding has no open finding past its SLA. A failing result is one host.
- Note: hostSlaBreachedCount counts breached open findings of every severity on the host.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"asset"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2},
  {"fact":"hostOpenCriticalCount","operator":"greaterThan","value":0}
]}
```

Condition:

```json
{"all":[
  {"fact":"hostSlaBreachedCount","operator":"equal","value":0}
]}
```

### 14. Vipr Severity Is Not Below The CVSS Band

- Controls: DCF-23 Security Issues are Prioritized; DCF-183 Vulnerability Management; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: No open finding is rated below the band of its highest open CVSS score. A failing result is one finding.
- Note: Bands: critical 9.0 and up, high 7.0 to 8.9, medium 4.0 to 6.9, low 0.1 to 3.9. Vipr may rate lower with asset context; exclude findings whose downgrade is accepted.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2},
  {"fact":"cvssScore","operator":"exist","value":true}
]}
```

Condition:

```json
{"all":[
  {"fact":"severityBelowCvss","operator":"equal","value":false}
]}
```

### 15. Vipr Severity Changes Have An Owner And An SLA

- Controls: DCF-23 Security Issues are Prioritized; DCF-183 Vulnerability Management; DCF-24 SLA for Security Bugs
- Editor: Builder
- Description: Every finding whose Vipr severity differs from the scanner's has an owner and an SLA date. A failing result is one finding.
- Note: Needs SCANNER_TOOL (and SCANNER_SEVERITY_MAP for numeric codes); with no scanner rating no finding is in scope.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"finding"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2},
  {"fact":"severityChanged","operator":"equal","value":true}
]}
```

Condition:

```json
{"all":[
  {"fact":"hasOwner","operator":"equal","value":true},
  {"fact":"slaDate","operator":"exist","value":true}
]}
```

### 16. Vipr Open Findings Reconcile Across Tables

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

### 17. Vipr Findings Have A Known Severity

- Controls: DCF-18 Vulnerability Scans; DCF-456 Vulnerabilities Identified and Resolved
- Editor: Builder
- Description: No finding carries a Vipr severity outside info, low, medium, high and critical.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"findingPartition"},
  {"fact":"severity","operator":"equal","value":"unknown"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"itemCount","operator":"equal","value":0}
]}
```

### 18. Vipr Records Are Unique, Mapped And Reconciled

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

### 19. Vipr Every In-Scope Finding And Host Has Its Own Record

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

### 20. Vipr Ignored Findings Have a Recorded Source

- Controls: None (diagnostic)
- Editor: Builder
- Description: Every ignored finding names the automation rule or person that ignored it.
- Note: Diagnostic, not a compliance test: a failure means Vipr holds an ignore with no recorded source. The two tests below do not count those findings.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"ignoreSummary"}
]}
```

Condition:

```json
{"all":[
  {"fact":"ignoredWithoutSourceCount","operator":"equal","value":0}
]}
```

### 21. Vipr Ignored Findings Have an Owner

- Controls: DCF-15 Name to confirm in tenant; DCF-17 Name to confirm in tenant; DCF-183 Vulnerability Management
- Editor: Builder
- Description: Every ignored finding with a recorded source has a remediation or security owner.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"ignoreSummary"}
]}
```

Condition:

```json
{"all":[
  {"fact":"ignoredWithoutOwnerCount","operator":"equal","value":0}
]}
```

### 22. Vipr Manual Ignores Have a Rationale

- Controls: DCF-15 Name to confirm in tenant; DCF-17 Name to confirm in tenant; DCF-183 Vulnerability Management
- Editor: Advanced
- Description: Every finding ignored by a person has a written rationale. An automation rule is its own rationale.
- Note: The list holds the first 1000 manual ignores; the count covers all of them.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"ignoreSummary"}
]}
```

Condition:

```json
{"all":[
  {"fact":"manualIgnores","operator":"none","value":{"all":[
    {"fact":"hasRationale","operator":"equal","value":false}
  ]}},
  {"fact":"manualIgnoreWithoutRationaleCount","operator":"equal","value":0}
]}
```
