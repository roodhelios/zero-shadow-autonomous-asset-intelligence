# Zero Shadow

Local asset intelligence that traces supplied observations to explainable risk,
ownership proposals and dated remediation plans.

Check a retained response-history backup before choosing a persistent restore with
`python -m database.inventory_response_history verify-backup --help`. The
[closed-backup guide](docs/response-history.md#back-up-and-restore-a-closed-selected-history)
requires independently retained byte, identity, audience and head selections.
Verification leaves the backup unchanged and retains no restored destination.
For two competing task-response backups, run
`python -m database.inventory_task_history_compare demo`. The [comparison guide](docs/task-response-backup-comparison.md)
keeps both histories visible and supports complete recipient reproduction without
choosing a recovery winner.

Import saved osquery, EC2 or S3 JSON, correlate scoped identities, then retain and
reproduce evidence in SQLite. All bundled examples are synthetic. The project does
not scan networks, contact cloud accounts, send tickets or perform remediation.
Missing findings mean unassessed, not clean. Source and ownership claims remain
unverified unless a particular workflow explicitly checks an enrolled claim.

Try `python -m engine.demo_routing_review` for four temporary SQLite reviews:
new ambiguity, removed ambiguity, a changed team with the same status, and no
matching rule. The [routing walkthrough](docs/routing-preview.md) explains what
these proposal outcomes do and do not establish.

## Try a complete local workflow

Inspect an exercise before running it with `python -m engine explain inventory`.
For machine-readable inspection, add `--format json`. The command shows the exact
bundled module command, declared dependencies and workflow guide without importing
an exercise or checking installed readiness. See [catalog inspection](docs/local-workflows.md#inspect-a-bundled-exercise).

From the repository root, on POSIX with Python 3.11 or newer:

```bash
python -m engine demo inventory
```

No package installation, service, account or credential is needed. The exercise:

1. Imports the bundled [osquery export](examples/osquery-system-info-expanded.json).
2. Retains one supplied finding, risk explanation and ownership proposal in SQLite.
3. Removes the discovery database and reproduces the complete retained assessment.
4. Exports a later-date review CSV and one asset investigation page.
5. Rejects changed original export bytes and discards all temporary files.

Selected fields from the aggregate JSON output:

```json
{
  "status": "inventory_exercise_passed",
  "asset_count": 2,
  "finding_count": 1,
  "assessment_status": "assessment_reproduced",
  "model_status": "bound_current_model",
  "changed_export": "rejected",
  "table_finding_rows": 1,
  "table_unassessed_asset_rows": 1,
  "investigation_findings": 1,
  "investigation_observations": 1
}
```

Dates are fixed fixture dates. Native SQLite is used, with no database substitute.
Success means local consistency under the current model. It does not establish
live discovery, accepted ownership or completed remediation. A nonzero exit means
the exercise did not complete.

## Retain evidence you can review

```bash
python -m engine inventory
python -m engine inventory investigate --help
python -m engine inventory lookup --help
python -m engine inventory identity-review demo
python -m engine list
```

The [retained inventory quickstart](docs/inventory-commands.md) connects import,
assessment, verification and dated queues. To follow a queue row back to its source,
use the [asset investigation walkthrough](docs/asset-investigation.md). It creates
one private HTML page with an exact asset selection, original observation references,
complete supplied finding evidence, risk/routing explanations and dated proposed
work. It verifies the complete assessment first and labels unassessed assets explicitly.
No scripts, server or remote resources are needed to read the page.
From the review CSV, pass an exact `--finding-id` to open its supplied evidence
without losing the asset's other findings and observations.
The finding page also shows which teams and rules explain its routing status.

If you only know a retained hostname or source record, use [candidate lookup](docs/asset-lookup.md)
to find exact IDs after full assessment replay. It preserves all retained matches,
makes no automatic choice and does not change investigation's exact-ID requirement.
After selecting a candidate, pass one of its matched observation IDs to investigation
to open that evidence first while keeping the rest of the asset's records in view.
For osquery, the [identity review](docs/identity-review.md) links supplied FQDN and
UUID claims to original export rows, including multiple claims retained in one
asset. It provides a fixed offline demo and leaves correlation unchanged.
Use [identity responses](docs/identity-responses.md) to retain a supplied hypothesis
against complete original-row groups. Omitted groups stay awaiting response and
no hypothesis resolves identity or changes retained assets.
For optional Ed25519 key attribution, try
`python -m engine inventory enrolled-responses demo` after installing
`requirements-review.txt`. The [enrolled response guide](docs/enrolled-identity-responses.md)
shows a separately pinned reviewer policy for an exact assessment/export/review
revision. It verifies the selected key, not a human or physical host.
To retain the recipient's accepted revision, run
`python -m engine inventory accepted-responses demo`. The
[acceptance guide](docs/accepted-identity-responses.md) covers a private SQLite history,
independent predecessor selection and recovery using a separately retained head pin.
Acceptance leaves correlation and identity conclusions unchanged.
If retained store copies disagree, run `python -m engine inventory response-history demo`.
The [history comparison guide](docs/accepted-response-history-comparison.md) shows
every revision, common ancestry and divergent tails under two independent head pins.
It selects no winner and changes neither store.
To retain a proposed recovery choice and rationale, use
`python -m engine inventory recovery-proposal demo`. The
[recovery proposal guide](docs/accepted-response-recovery-proposal.md) binds both
complete histories and preserves both tails. Recipient replay checks the exact
proposal; it does not authenticate an operator or authorize store replacement.

Use the [routing preview](docs/routing-preview.md) to check a candidate ownership
directory against retained findings before adopting its rules, or reproduce a
received preview with independent input and report pins. To compare two proposed
directories against one assessment, use [routing-compare](docs/routing-preview.md#compare-two-proposals-on-the-same-findings)
and [export a minimized review table](docs/routing-preview.md#review-a-minimized-comparison-table).

Use the [review CSV](docs/assessment-review-table.md) to sort priorities and unresolved
routing across the inventory. Neither display accepts work or changes an asset.
To ask for a structured response to one exact finding, try
`python -m engine.demo_task_review`. The [task review guide](docs/task-review.md)
prepares a private proposal packet after full assessment replay, then reproduces a
separately pinned response against the same evidence. An unfinished template rejects.
Even a supplied `accept_proposal` response does not establish authenticated team
consent, accepted ownership or remediation. The original assessment stays unchanged.
The guide's `prepare-response` command creates a private, still-unreviewed response
after replaying the selected packet. It fills the binding without manual copying;
it does not fill a reviewer, make a decision or establish team consent.
For a separately enrolled team key, try `python -m database.inventory_task_authority demo`
with the optional review dependencies. A recipient can also use the read-only
`python -m database.inventory_task_authority check --help` command to reproduce
every field of a received attributed report against independently selected pins,
policy and clock, without writing a second report. The [task authority walkthrough](docs/task-authority.md)
binds an exact resolved-team packet and response to a recipient-selected key policy.
It adds key authorization, while leaving human consent, durable acceptance and
remediation unestablished.
To retain that review history locally, run
`python -m database.inventory_response_history demo`. The
[recipient history guide](docs/response-history.md) covers ordered private SQLite
records, independent predecessor selection and exact lost-receipt recovery.
Its [closed backup and restore commands](docs/response-history.md#back-up-and-restore-a-closed-selected-history)
preserve exact database bytes and the selected logical head at a new private path.
They leave existing stores unchanged and do not establish globally latest state.
Run `python -m database.inventory_response_history recovery-demo` for a complete
temporary loss/restore/verified-successor exercise, including the stale-backup limit.
This records review claims, not accepted ownership or remediation.
Keep actual evidence, reports, databases and private keys outside Git.

## Choose another saved-data workflow

| Goal | Start here | Retained evidence and limits |
| --- | --- | --- |
| Import and review saved osquery inventory | `python -m engine demo inventory` | [Commands](docs/inventory-commands.md), [dated queues](docs/assessment-queues.md), [asset investigation](docs/asset-investigation.md) |
| Review a complete S3 case with its originals and assessment | `python -m engine.s3_case_directory demo` | [Case directory and sortable table](docs/s3-case-directory.md), [capture-case selection](docs/s3-capture-case.md) |
| Inspect saved S3 identities, policy statements or access controls | `python -m engine demo s3-document` | [Identity import](docs/s3-inventory.md), [policy evidence](docs/s3-policy-evidence.md), [document inventory](docs/s3-policy-document.md), [control review](docs/s3-access-controls.md) |
| Compare saved EC2 observations and address claims | `python -m engine demo ec2-compare` | [Import](docs/ec2-import.md), [comparison](docs/ec2-discovery-comparison.md), [shared addresses](docs/ec2-shared-addresses.md), [network expectations](docs/ec2-network-expectations.md) |
| Track expected EC2 batches and ordered reviews | `python -m engine demo ec2-checkpoint` | [Observation timeline](docs/ec2-observation-timeline.md), [sequence checkpoints](docs/ec2-sequence-checkpoint.md), [history enrollment](docs/ec2-history-enrollment.md) |
| Restore closed evidence with replay inputs | `python -m engine demo assessment-archive` | [Assessment archive](docs/assessment-archive.md), [S3 archive](docs/s3-policy-archive.md), [EC2 history archive](docs/ec2-history-archive.md) |
| Authenticate enrolled EC2 task and collector claims | `python -m engine.discovery.ec2_task_issuance demo` | [Task issuance](docs/ec2-task-issuance.md), [collector attestation](docs/ec2-collector-attestation.md), [task-bound capture](docs/ec2-task-capture.md) |
| Retain local task consumption and recover selected state | `python -m database.ec2_task_acceptance demo` | [Acceptance](docs/ec2-task-acceptance.md), [recovery](docs/ec2-task-recovery.md), [journal](docs/ec2-task-journal.md), [enrolled journal](docs/ec2-enrolled-journal.md), [checkpoint handoff](docs/ec2-checkpoint-handoff.md), [package review](docs/ec2-checkpoint-package.md) |

`python -m engine list --format json` lists all 21 bundled catalog exercises and
optional dependency requirements. Other explicit module commands are documented
in their guides. Help and listing do not load optional signing packages. `demo`
accepts only fixed bundled names, with no external input paths.

Signing exercises require the optional review dependencies. Install these only
when choosing a signing workflow:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-review.txt
python -m engine demo ec2-operator
```

## Implementation status

| Area | Implemented locally | Unfinished or outside scope |
| --- | --- | --- |
| Discovery and correlation | Saved osquery/EC2 imports, S3 identity listings and scoped fixtures. Strong identifiers merge; IP alone does not. | Live collection, complete coverage and effective exposure verification. Some connector/infrastructure files are placeholders. |
| Risk and planning | Explainable scoring, tag-based ownership proposals, P0 to P3 plans, dated queues, review CSV and selected-asset HTML. | Accepted ownership, external tickets and automated remediation. |
| Evidence | Native SQLite retention, same-model replay, comparison, closed-file archives and selected checkpoints. Optional enrolled-key claim checks. | Historical model dispatch, live database backup, globally fresh checkpoints and writer fencing. |
| Workflows | Local command-line tools and thin manual Airflow wrappers. | Deployed Airflow persistence and production service validation. |

See the [architecture](docs/architecture.md), [threat model](docs/threat-model.md),
[risk policy](docs/remediation-model.md), [ownership queues](docs/ownership-queues.md)
and [design decisions](docs/design-decisions.md). The
[local workflow reference](docs/local-workflows.md) preserves detailed existing
commands. The [SQLite deployment exercise](docs/sqlite-deployment.md) checks local
process locking and rollback, not network filesystems or power-loss durability.

Run `python -m unittest discover -s tests`. Signing tests require the optional review
dependencies for full coverage. This is an ongoing implementation with assistant support.
