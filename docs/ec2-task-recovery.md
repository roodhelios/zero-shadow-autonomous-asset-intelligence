# Recover a closed task store against a selected checkpoint

The [task acceptance store](ec2-task-acceptance.md) retains consumed task identities.
Restoring an arbitrary older copy can lose those markers and accept a task again.
This workflow copies a closed store only after checking an independently pinned
checkpoint covering its exact database bytes and complete ordered acceptance state.
It publishes a new private path and never overwrites a live store.

This is a controlled, stopped-writer recovery workflow. Checkpoint creation is not
coupled to each acceptance, and the tool cannot determine which checkpoint is latest.
It does not establish continuous or global one-time use across restored stores.

## Temporary native exercise

From the repository root, use Python 3.11+ on POSIX and install the existing optional
`requirements-review.txt` dependencies for the signed fixture:

```bash
python -m database.ec2_task_recovery demo
```

Selected output:

```json
{
  "status": "ec2_task_recovery_exercise_passed",
  "acceptance_count": 1,
  "original_store_removed": true,
  "exact_bytes_restored": true,
  "stored_receipt_recovered": true,
  "repeated_task_rejected": true,
  "older_store_rejected": true,
  "stored_reviews_reverified": false,
  "global_one_time_use_established": false
}
```

The exercise accepts one synthetic task with native issuer/collector Ed25519,
creates a checkpoint and backup, removes the original temporary database, restores
its exact bytes and recovers the earlier receipt. Reaccepting the same task rejects.
An empty older store fails against the selected newer checkpoint. All files and keys
are temporary. No AWS API, collector, network scan, ticket or remediation runs.

## Create a controlled recovery point

1. Stop every process that can accept tasks or access this store. Keep writers stopped
   through checkpoint and backup creation. Sidecar absence alone does not prove that
   another process has closed its connection.
2. Ensure SQLite has closed cleanly with no `-journal`, `-wal` or `-shm` companion.
   Do not delete a journal to pass the check. Investigate and recover it separately.
3. Use owned mode-0700 directories with trusted ancestors for live state, checkpoint
   and backup files. Keep the checkpoint and its SHA-256 independently from the backup.

```bash
python -m database.ec2_task_recovery checkpoint /private/recipient/tasks.sqlite \
  --store-label recipient-a --output /private/checkpoints/tasks-001.json
```

The mode-0600 checkpoint contains a selected store label, exact database hash/size,
acceptance count and a digest over every ordered stored row. Stdout returns only
counts, fixed flags and the checkpoint digest. Independently retain that digest as
`CHECKPOINT_PIN`. The label distinguishes your selections; it does not authenticate
a recipient or create a unique store generation.

```bash
python -m database.ec2_task_recovery backup /private/recipient/tasks.sqlite \
  /private/checkpoints/tasks-001.json --store-label recipient-a \
  --expected-checkpoint-sha256 "$CHECKPOINT_PIN" \
  --output /private/backups/tasks-001.sqlite
```

Both commands validate the native task-store schema, application/version/page
profile, SQLite integrity and every stored review digest/canonical JSON. Copying
requires exact agreement with the independently selected checkpoint before publication.
The source is captured once; a later source-path change cannot substitute other bytes.
Backup bytes remain identical to the captured source.

After any further acceptance, this checkpoint no longer covers the current store.
Create and independently retain a new recovery point while writers are stopped.
If acceptance happened after the newest safe backup, restoring that backup would
lose consumed identities. Do not resume acceptance from it as if no tasks were lost.
An independent authoritative consumption log or fenced acceptance/checkpoint protocol
is still needed to resolve that gap.

## Restore to a new path

Fence all old writers and stop acceptance before recovery. Select the latest recovery
point you independently trust and its original pin, not a checkpoint supplied only
alongside an untrusted backup:

```bash
python -m database.ec2_task_recovery restore /private/backups/tasks-001.sqlite \
  /private/checkpoints/tasks-001.json --store-label recipient-a \
  --expected-checkpoint-sha256 "$CHECKPOINT_PIN" \
  --output /private/recovered/tasks.sqlite
```

The destination must be new, with no SQLite sidecars. Existing files/sidecars are
preserved. Restore repeats full integrity/receipt checks and requires exact bytes,
count and ordered state. `ec2_task_store_restored` returns only fixed scope flags,
counts and digests. Recover a selected receipt using the existing `read` command
before explicitly selecting this store for cooperating acceptors. Do not leave old
acceptors writing to another copy of the database.

The independently pinned checkpoint rejects older or substituted stores, including
stores with the same row count but different consumed identities. If the operator
selects an old checkpoint together with its matching old database, both can still
pass. The tests demonstrate this limit. This workflow neither advances an external
checkpoint automatically nor authenticates its freshness.

## Scope and validation

Copies require owned, single-link mode-0600 regular files, no symlink leaves or
sidecars, and a stable bounded read. Limits match the existing store: 64 MiB,
10,000 tasks and 16 MiB per review. Checkpoint JSON is bounded to 4096 bytes and
duplicate/unknown fields reject. Publication uses a private temporary file, fsync
and an exclusive link. It is not a multi-file transaction or power-loss certification.

Stored review consistency is checked, but issuer/collector signatures and current
policy are not reverified during copying. Retain original exports, policies and
claims for fresh read-only verification. The database includes private identities
and complete earlier reviews. A digest is not encryption or reviewer attribution.
SQLite inspection is not a hostile-input sandbox; trust local files and code.

```bash
python -m unittest tests.test_ec2_task_recovery tests.test_ec2_task_acceptance tests.test_ec2_task_issuance -v
```

Tests use native SQLite and ephemeral signatures with sockets forbidden in recovery
cases. They cover exact restore/receipt recovery, replay rejection, selected-checkpoint
rollback/substitution, post-checkpoint changes, corrupt receipts/schema, independent
pins before parsing, private paths, source/destination sidecars and publication failure.
See SQLite's [copy and journal guidance](https://sqlite.org/howtocorrupt.html#_backup_or_restore_while_a_transaction_is_active).

The separate [journal-first workflow](ec2-task-journal.md) now retains consumption
before updating a working mirror and supports explicit receipt repair after a
completed-journal process exit. It requires one fixed retained journal for all
cooperating acceptors. Independent writer fencing, journal rollback protection and
recovery from lost authoritative state remain unfinished.
Prepared with assistant support.
