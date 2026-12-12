# Zero Shadow

Local asset intelligence that explains why a finding matters, who should review it,
and which evidence supports its remediation priority.

Import saved osquery or EC2 JSON, correlate scoped observations, explain risk and
ownership decisions, then retain and reproduce the evidence in SQLite. All examples
use synthetic data. The project does not scan networks, enumerate cloud accounts,
send tickets or perform remediation.

Saved S3 bucket listings can also produce a correlated identity inventory and a
retained assessment from separately supplied findings. Listing data alone does not
establish exposure or security findings.

## Try the complete retained-inventory exercise

From the repository root, on POSIX with Python 3.11 or newer:

```bash
python -m engine demo inventory
```

No package installation, account or credential is needed. The exercise imports the
bundled [osquery export](examples/osquery-system-info-expanded.json), assesses one
supplied finding, removes the discovery database, and reproduces the retained
assessment against the original export. It also rejects changed export bytes.
Native SQLite and temporary private files are used; generated files are discarded.

Selected fields from the JSON output:

```json
{
  "status": "inventory_exercise_passed",
  "asset_count": 2,
  "finding_count": 1,
  "assessment_status": "assessment_reproduced",
  "model_status": "bound_current_model",
  "changed_export": "rejected"
}
```

Dates are fixed fixture dates. Reproduction checks consistency under the current
model. It does not establish live discovery, source truth, accepted ownership or
completed remediation. A nonzero exit means the exercise did not complete.

The same exercise now exports a temporary review CSV: `table_finding_rows: 1` and
`table_unassessed_asset_rows: 1`. To retain a sortable table from your own reviewed
assessment, use `python -m engine inventory queue-table --help` and the
[table walkthrough](docs/assessment-review-table.md). It preserves finding lineage,
date-driven priority changes and unresolved routing, with explicit rows for assets
without supplied findings. The table proposes review work and applies no changes.

## Choose a local workflow

To authenticate an independently issued EC2 collection task before checking its
collector claim, run `python -m engine.discovery.ec2_task_issuance demo`. The
[issuer workflow](docs/ec2-task-issuance.md) uses separate purpose-specific policies
and explicit task selection. It keeps roster differences visible and does not consume
the task or establish AWS origin.
For state-changing recipient acceptance, run
`python -m database.ec2_task_acceptance demo`. The
[retained task-store workflow](docs/ec2-task-acceptance.md) commits the complete
verified review with one local task-consumption marker and recovers its receipt
after reopening. This requires retaining the same trusted SQLite store.

For a closed-store backup and selected-checkpoint restore, run
`python -m database.ec2_task_recovery demo`. The
[recovery guide](docs/ec2-task-recovery.md) preserves consumed task identities and
rejects older bytes against an independently pinned checkpoint. Writers must be
stopped; post-checkpoint acceptances and global rollback protection remain outside scope.

For a separate journal-first acceptance path, run
`python -m database.ec2_task_journal demo`. The
[journal and mirror guide](docs/ec2-task-journal.md) retains consumption before
updating a working store, rejects replay after working-store rollback and repairs
its missing receipt. The authoritative journal must remain trusted and retained;
this does not implement writer fencing or protect a rolled-back journal.

For a separate role-bound journal format, use
`python -m database.ec2_enrolled_journal --help`. The
[enrolled journal guide](docs/ec2-enrolled-journal.md) binds a persisted random ID
to an independently selected enrollment and rejects legacy version-1 consumers.
Copies retain that ID; global fencing and rollback protection remain unimplemented.
Run `python -m database.ec2_enrolled_recovery demo` to restore that journal's exact
selected identity and consumed state, then recover a stale mirror receipt. The same
guide documents independent checkpoint selection and why stale checkpoints remain
insufficient for the latest consumption state.
For signed delivery and recipient-selected recovery, run
`python -m database.ec2_checkpoint_handoff demo`. The
[checkpoint handoff guide](docs/ec2-checkpoint-handoff.md) authenticates an enrolled
publisher, advances a private recipient head under exact predecessor checks, and
restores only its selected complete state. Older signed offers reject after a
successor is accepted. Global freshness and writer fencing remain unfinished.
To carry that closed backup, checkpoint and signed offer together, run
`python -m database.ec2_checkpoint_package demo`. The
[private package guide](docs/ec2-checkpoint-package.md) shows creation, recipient
acceptance and recovery while keeping enrollment and publisher policy independently selected.
Before changing recipient state, use its `review` and `verify-review` commands to
retain and reproduce a private verification report from the complete package.
The [preaccept review steps](docs/ec2-checkpoint-package.md#review-a-package-before-changing-recipient-state)
show the selected publisher, offer sequence, consumed-task count and exact file
digests. Review never advances a recipient head or grants acceptance permission.

For a complete S3 case in one retained private directory, first run
`python -m engine.s3_case_directory demo`. The
[case-directory quickstart](docs/s3-case-directory.md) combines the eight selected
originals, complete case, native assessment and dated queues with one receipt.
It reproduces after the separate original paths and ownership file are removed.
The same demo now exports a sortable CSV with one finding row and one unassessed
asset row. Use `python -m engine.s3_case_directory table --help` to export directly
from a complete pinned case, without extracting the assessment or listing yourself.
The [case table steps](docs/s3-case-directory.md#export-a-sortable-case-review-table)
keep full-case verification, the retained queue date and the new table date explicit.
This is local evidence retention and proposed review work, not cloud discovery or remediation.

For a saved S3 bucket listing, run
`python -m engine discover-s3 examples/s3-list-buckets.json --scope synthetic --account 123456789012`.
Expect two correlated object-storage assets, original-row references and unknown
coverage. This is bucket identity inventory, not a public-access finding. See the
[S3 quickstart, retained assessment and replay guide](docs/s3-inventory.md).
To bind a separately saved policy-status response and explicit scoring review to
one bucket, run `python -m engine s3-policy demo`. This temporary exercise retains
and reproduces the exact generated finding in SQLite. Expect
`s3_policy_assessment_exercise_passed` and `assessment_input_verified: true`.
Effective exposure and source truth remain unverified. See the
[policy evidence quickstart](docs/s3-policy-evidence.md) for retained-file commands.

```bash
python -m engine list
python -m engine list --format json
python -m engine demo ec2-compare
python -m engine demo ec2-addresses
```

The catalog lists all 21 bundled temporary exercises and their dependencies, including
`python -m engine demo s3-policy` for the retained policy-evidence workflow. Help
and listing do not load optional signing packages. Existing `python -m engine.demo_*`
commands still work. `demo` accepts only the listed names and no external input paths.
For separately saved bucket and account Block Public Access settings, run
`python -m engine demo s3-access`. The [control review guide](docs/s3-access-controls.md)
explains combined claims, missing-data states and retained report verification.
It preserves the reviewed finding and does not establish live exposure or remediation.
To restore a policy-derived S3 assessment together with its exact originals, run
`python -m engine demo s3-archive`. The [S3 archive quickstart](docs/s3-policy-archive.md)
retains six replay inputs, removes the temporary originals and checks native SQLite
replay after restoration. Archived source is compared with trusted code, never executed.

For a saved bucket-policy JSON document, run `python -m engine demo s3-document`.
Expect three preserved statements, wildcard-principal Allow records `[1, 2]`, and
one Deny record `[3]`. Conditions and denies stay visible without removing Allow
statements from the review queue. This inventories policy text; it does not evaluate
IAM authorization or generate a finding. See the [saved policy document quickstart](docs/s3-policy-document.md)
for private retention, original-byte pins and complete report replay.

To review policy text, status and controls together, run `python -m engine demo s3-case`.
It binds all eight originals through one independently pinned selection, checks the
same bucket/account and capture window, and reproduces the unchanged finding in
SQLite. The [combined case quickstart](docs/s3-capture-case.md) also retains private
fixture files and a complete report. Differing views remain visible for manual review;
the command does not choose ground truth or infer effective public access.

The same [combined case guide](docs/s3-capture-case.md#retain-the-reviewed-assessment-in-sqlite)
now shows `python -m engine s3-case assess` to retain a native SQLite assessment
directly from the selected eight originals and a pinned ownership directory.
Case verification can check that independently pinned database and its exact
finding inputs. This plans local review work; it performs no remediation.

Use `python -m engine s3-case queues` and `verify-queues` for dated work queues
that reproduce the complete selected case and pinned assessment first. The
[dated queue example](docs/s3-capture-case.md#export-dated-queues-from-the-complete-case)
needs the eight originals and retained assessment, without the original ownership
directory or discovery database. The temporary S3 case demo exercises this path too.

To retain your own reviewed files rather than run a temporary exercise:

```bash
python -m engine inventory
python -m engine inventory import --help
```

The inventory command lists import, export, assessment, verification and dated queue
tools. Follow the [retained inventory quickstart](docs/inventory-commands.md) for a
complete fixture run that leaves private evidence available for review. Each tool
keeps its original scope, input, date, pin and new-output requirements.

| Goal | Temporary exercise | Retained-file instructions |
| --- | --- | --- |
| Retain and reproduce an osquery assessment | `demo inventory` | [Inventory and assessment commands](docs/local-workflows.md#retain-a-reviewed-inventory-assessment) |
| Export later-date queues directly from a retained assessment | `demo inventory` | [Verified dated queues](docs/assessment-queues.md) |
| Restore an assessment with its replay inputs | `demo assessment-archive` | [Assessment archive](docs/assessment-archive.md) |
| Restore an S3 policy assessment with listing, policy and review context | `demo s3-archive` | [S3 policy archive](docs/s3-policy-archive.md) |
| Compare saved EC2 batches | `demo ec2-compare` | [Discovery comparison](docs/ec2-discovery-comparison.md) |
| Explain changed interface address claims | `demo ec2-addresses` | [Address differences and limits](docs/ec2-discovery-comparison.md#review-interface-address-differences) |
| Locate distinct instance IDs claiming the same address | `python -m engine.discovery.ec2_address_review demo` | [Shared-claim review and original rows](docs/ec2-shared-addresses.md) |
| Retain supplied address roles, interface IDs and VPC context | `python -m engine.discovery.ec2_address_review context-demo` | [Version-2 context and unknown-field limits](docs/ec2-shared-addresses.md#retain-address-roles-and-supplied-interface-context) |
| Compare saved instance and interface claims with a separately reviewed roster | `python -m engine.discovery.ec2_network_expectations demo` | [Pinned network expectations and missing collection rows](docs/ec2-network-expectations.md) |
| Authenticate an enrolled collector key's exact export/roster and capture claims | `python -m engine.discovery.ec2_collector_attestation demo` | [Collector attestation and key-policy limits](docs/ec2-collector-attestation.md) |
| Review expected and missing EC2 batches | `demo ec2-checkpoint` | [Sequence checkpoint](docs/ec2-sequence-checkpoint.md) |
| Retain, restore and select ordered EC2 reviews | `demo ec2-history-archive` | [History archive](docs/ec2-history-archive.md), [enrollment](docs/ec2-history-enrollment.md) |
| Verify separately enrolled operator consent | `demo ec2-operator` | [Operator acceptance](docs/ec2-operator-acceptance.md) |

To bind a saved collector claim to one independently selected recipient task, run
`python -m engine.discovery.ec2_task_capture demo`. The
[task-bound capture guide](docs/ec2-task-capture.md) checks the exact roster and a
recipient-selected capture window, then rejects reuse for another task. Repeated
verification of the same task is still allowed; no live collection occurs.

Signing exercises require the optional `requirements-review.txt` dependencies.
Install those in a virtual environment only if choosing a signing workflow:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-review.txt
python -m engine demo ec2-operator
```

Use the [local workflow reference](docs/local-workflows.md) for all existing detailed
commands, expected results, retained output paths and trust boundaries. Keep real
retained evidence and private keys outside Git. Closed database copies require
cooperative writers and the private POSIX filesystem conditions documented there.

## Implementation status and navigation

For a plain finding file, start with the [complete remediation planning command](docs/remediation-model.md#retain-a-complete-local-plan).
It validates every JSON Lines record before emitting results and retains a new
private output without replacing an earlier review. It plans actions for review;
it never applies a change to an asset.

| Area | Current behavior |
| --- | --- |
| Discovery and correlation | Saved local osquery/EC2 imports (including selected interface IPv4/IPv6 fields), S3 bucket identity listings and scoped fixtures. Strong identifiers merge; IP alone does not. S3 coverage and exposure remain unknown. |
| Decisions | Explainable scoring, tag-based ownership, P0 to P3 planning and explicit unassigned outcomes. Supplied claims are not independently verified. |
| Evidence | Local SQLite retention, same-model replay, comparison, closed-file backup/archive and pinned checkpoints. Optional enrolled-key approvals and operator consent. |
| Unfinished | Live discovery, historical model dispatch, live database backup, deployed Airflow persistence and independently distributed latest checkpoints. Some connector/infrastructure files remain placeholders. |

Start with the [architecture](docs/architecture.md), [threat model](docs/threat-model.md),
[risk and remediation policy](docs/remediation-model.md), [ownership queues](docs/ownership-queues.md)
and [design decisions](docs/design-decisions.md). The
[SQLite deployment exercise](docs/sqlite-deployment.md) checks local process locking
and rollback; it does not validate a network filesystem or power-loss durability.

Run the standard-library test suite with `python -m unittest discover -s tests`.
Signing tests require the optional dependencies for full coverage. This is an
ongoing implementation with assistant support.
