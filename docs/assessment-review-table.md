# Review dated inventory work in a private table

The dated queue JSON retains full nested evidence, but it is awkward to filter by
priority, due date or unresolved routing. `queue-table` reproduces the same retained
assessment before exporting one row per supplied finding and one row per asset
without supplied findings. It does not ingest an unchecked saved queue or alter
the assessment. Prepared with Codex assistance.

## Try the complete temporary workflow

From the repository root on POSIX with Python 3.11+, run:

```bash
python -m engine demo inventory
```

No dependency installation, cloud account or service is needed. The existing
exercise imports original synthetic osquery rows, retains and reproduces a finding,
removes the discovery database, regenerates the later-date queue and exports CSV.
All files are temporary. Selected output:

```json
{
  "status": "inventory_exercise_passed",
  "table_finding_rows": 1,
  "table_unassessed_asset_rows": 1,
  "dated_queue_changed_items": 1
}
```

The finding remains P0 at both dates, but becomes overdue. An asset without a
supplied finding remains unassessed, not clean. Dates are fixed fixture dates.

## Retain a table from reviewed files

First follow the [import, assess and reproduce walkthrough](inventory-commands.md).
Select the exact closed assessment digest through a separately trusted channel.
Keep the original osquery or S3 export and matching trusted model checkout.

```bash
python -m engine inventory queue-table /private/assessment.sqlite \
  --export /private/original-export.json \
  --expected-database-sha256 "$TRUSTED_ASSESSMENT_SHA256" \
  --as-of 2026-11-15 --output /private/new-review.csv
```

Use a date on or after the assessment's retained date. The output name must be new
under an existing trusted private parent. The file is mode 0600; existing regular
files, symlinks and aliases are not replaced. Exit 0 means the export completed,
including unresolved items. Stdout gives counts and the output digest, without
finding/asset IDs, team names or paths. Invalid inputs return 2 with a fixed message.

The command captures the source database once, checks its independent digest before
SQLite interpretation, and runs complete current-model assessment replay and dated
planning. Inventory coverage is read from that same private captured database.
Changing the public database path after capture cannot substitute later table data.
Changed originals, modified decisions, missing/incompatible model bindings and
earlier dates reject before publication. Originals and retained rows are unchanged.

## Read the columns

| Columns | Meaning |
| --- | --- |
| `row_kind`, `asset_id`, `finding_id` | `finding` rows retain exact identities for joining back to evidence. `unassessed_asset` rows have no finding, priority, risk score or team. Display escaping below may change cell text. |
| `claimed_scope`, `review_as_of`, `retained_as_of` | Supplied scope and independently selected review date beside the retained assessment date. |
| `current_priority`, `previous_priority`, `overdue`, `previous_overdue`, `date_changed` | Existing date-only comparison. A changed item can retain its priority while becoming overdue. |
| `opened_on`, `due_date`, `risk_score`, `risk_band`, `identity_confidence` | Existing planning and scoring outputs. Confidence is a supplied claim, not authenticated identity. |
| `routing_status`, `proposed_team_id`, `candidate_teams_json`, `matched_rules_json` | Resolved, unmatched or ambiguous tag-based routing, with all candidates/rules retained. Proposed routing is not team consent. |
| `risk_factors_json`, `priority_factors_json`, `proposed_actions_json` | Existing explanations and proposed review actions as compact JSON cells. No action is executed. |
| `database_sha256`, `original_export_sha256`, `inventory_batch_sha256` | Exact selected database, original export and reconciled inventory binding. Digests establish consistency, not source truth or freshness. |
| `limitations` | Explicit proposed-work or unassessed status. |

Findings sort by priority, due date and finding ID across all routing states.
Unassessed assets follow in asset-ID order. Multiple findings on one asset remain
separate rows. Hostnames, IP addresses, original observation payloads and finding
descriptions are omitted. IDs and proposed actions can still be sensitive; keep
real CSV files private and outside Git.

Control characters become visible `\uXXXX` escapes, keeping one physical line per
record. Formula-like text starting with `=`, `+`, `-` or `@` after whitespace, or
with a tab/newline/carriage return, receives a leading apostrophe. CSV quoting handles
commas and quotes. These are display transformations, not a reversible import or
an authenticated statement. Import columns as text and keep spreadsheet execution
disabled; spreadsheet applications do not all interpret CSV identically. Use the
retained assessment/JSON for exact original identities and machine decisions.

To inspect a selected row's evidence, follow [asset investigation](asset-investigation.md)
with its exact retained `asset_id` and `finding_id` and the same review date.
If the CSV cell uses a display escape, get the exact ID from the retained
inventory JSON rather than passing the escaped cell.

## Boundaries and validation

Output is bounded to 32 MiB of UTF-8 including header, with byte accounting before
each CSV write. Complete output is published exclusively using the existing private
temporary-file/link helper. This does not provide encryption, same-user isolation,
writer fencing, a live-database backup protocol or power-loss durability. Trust
ancestors, cooperative closed-file writers and the current Python/SQLite runtime.

Source claims, findings and ownership tags are not independently authenticated.
No collector, cloud resource, ticket, task acceptance or remediation is created.
The CSV is a display export and is not accepted as an approval or database input.
Next, define a separately reviewed task-acceptance handoff for proposed work.

```bash
python -m unittest tests.test_assessment_review_table tests.test_assessment_queue_export \
  tests.test_assessment_queue_receive tests.test_inventory_commands tests.test_workflow_catalog
```
