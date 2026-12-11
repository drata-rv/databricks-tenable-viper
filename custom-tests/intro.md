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
