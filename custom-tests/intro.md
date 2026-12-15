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
