# Vipr custom tests

Paste-ready tests for the Vipr custom connection, built in the Drata UI. Control mapping is a suggestion; confirm the control names in your tenant.

## Create a test

1. Monitoring > Create test. Enter the name and description below.
2. Category Custom. Provider: the connection name. Resource: the resource name.
3. Evaluation threshold: All results must pass.
4. Filtering criteria > Add > Inclusion. Paste the filter into the Advanced editor.
5. Condition group > Advanced editor. Paste the condition. Tests marked Builder can also be entered field by field; Advanced tests need the Advanced editor.
6. Save the draft, run it, publish, then map it to the controls.

The guided builder lists top-level facts only. Fields inside `findings[]` and `assets[]`, such as `isActive`, are not listed; test them in the Advanced editor with a nested rule (Drata keeps array items out of the guided builder by design).

Each record is one result; records outside the filter are not scored. `finding` and `asset` records are one finding or host each, so a failing result names it and its fields (`displayId`, `assetName`, `slaDate`). Partition and summary records give the totals and pass when nothing fails. Every filter except the summary test's skips records whose `generatedAt` is older than 2 days, which hides records of items that have since closed.

## Facts

Records: S scanSummary, I ignoreSummary, FP findingPartition, AP assetPartition, F finding, A asset.

| Fact | Type | Records |
|---|---|---|
| `assetCount` | number | S |
| `assetPartitionCount` | number | S |
| `assetRecordsOmittedCount` | number | S |
| `assets` | array | AP |
| `assetsSourceAsOf` | string | S |
| `closedFindingsExcludedCount` | number | S |
| `cveCount` | number | F |
| `displayName` | string | S, I, FP, AP, F, A |
| `findingCount` | number | S |
| `findingPartitionCount` | number | S |
| `findingRecordsOmittedCount` | number | S |
| `findings` | array | FP |
| `findingsSourceAsOf` | string | S |
| `generatedAt` | string | S, I, FP, AP, F, A |
| `id` | string | S, I, FP, AP, F, A |
| `ignoredByRuleCount` | number | I |
| `ignoredCount` | number | I |
| `ignoredFindingsExcludedCount` | number | S |
| `ignoredManualCount` | number | I |
| `ignoredWithoutOwnerCount` | number | I |
| `ignoredWithoutSourceCount` | number | I |
| `ignoreRules` | array | I |
| `inactiveAssetCount` | number | S, AP |
| `itemCount` | number | FP, AP |
| `manualIgnores` | array | I |
| `manualIgnoreWithoutRationaleCount` | number | I |
| `open` | boolean | F |
| `openFindingCount` | number | S, FP |
| `openMissingTicketCount` | number | S, FP |
| `openSlaBreachedCount` | number | S, FP |
| `openSlaUnknownCount` | number | S, FP |
| `openTicketUnknownCount` | number | S, FP |
| `partition` | number | FP, AP |
| `partitionCount` | number | FP, AP |
| `recordType` | string | S, I, FP, AP, F, A |
| `rejectedCount` | number | S |
| `severity` | string | FP, F |
| `severityChangedCount` | number | S |
| `sourceAgeDays` | number | S, I, FP, AP, F, A |
| `sourceAsOf` | string | S, I, FP, AP, F, A |
| `sourceFresh` | boolean | S, I, FP, AP, F, A |
| `staleAssetCount` | number | S, AP |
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
| `assetType` | string |
| `daysSinceSeen` | number |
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
- Description: Every asset in the Vipr inventory was seen within the stale window.
- Note: The stale window is SCAN_STALE_DAYS (default 7). Assets with no last-seen date are not counted.

Filtering criteria, Inclusion:

```json
{"all":[
  {"fact":"recordType","operator":"equal","value":"assetPartition"},
  {"fact":"generatedAt","operator":"withinLastDays","value":2}
]}
```

Condition:

```json
{"all":[
  {"fact":"staleAssetCount","operator":"equal","value":0}
]}
```

### 7. Vipr Open Findings Within SLA

- Controls: DCF-18 Vulnerability Scans; DCF-160 Service Level Agreements (SLAs) for Security; DCF-456 Vulnerabilities Identified and Resolved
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

### 10. Vipr Hosts Seen Recently

- Controls: DCF-18 Vulnerability Scans
- Editor: Builder
- Description: Every host that needs attention was seen within the stale window. A failing result is one host and names it.
- Note: Hosts are included when stale, inactive or holding an open finding in scope. The window is SCAN_STALE_DAYS.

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

### 11. Vipr Hosts Are Active

- Controls: DCF-18 Vulnerability Scans
- Editor: Builder
- Description: Every host that needs attention is marked active in Vipr. A failing result is one host and names it.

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
  {"fact":"isActive","operator":"equal","value":true}
]}
```

### 12. Vipr Ignored Findings Have a Recorded Source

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

### 13. Vipr Ignored Findings Have an Owner

- Controls: DCF-15 Name to confirm in tenant; DCF-17 Name to confirm in tenant; DCF-183 Name to confirm in tenant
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

### 14. Vipr Manual Ignores Have a Rationale

- Controls: DCF-15 Name to confirm in tenant; DCF-17 Name to confirm in tenant; DCF-183 Name to confirm in tenant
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
