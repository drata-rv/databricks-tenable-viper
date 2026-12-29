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
