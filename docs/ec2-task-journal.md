# Retain consumption before updating a working store

A selected-checkpoint restore cannot retain task consumption that occurred after
the checkpoint. This separate workflow uses one authoritative retained journal
and a distinct working receipt mirror. It verifies the complete issuer/collector
evidence and commits consumption in the journal using the existing native consumer,
then copies the retained receipt to the mirror. It performs no AWS or network action.

## Temporary exercise

From the repository root, with Python 3.11 or newer on POSIX and the existing
optional signing dependencies:

```bash
python -m database.ec2_task_journal demo
```

Expect `journaled_task_acceptance_exercise_passed`,
`working_store_rollback_replay_rejected: true` and `mirror_receipt_recovered: true`.
The exercise uses native SQLite and ephemeral Ed25519 keys. It restores an older
working store, observes duplicate rejection against the retained journal, then
repairs the exact receipt. Temporary data are removed. Journal rollback protection,
writer fencing, global one-time use and AWS source verification remain false.

## Select the two roles explicitly

Create two fresh stores in private owned directories with the existing initializer:

```bash
python -m database.ec2_task_acceptance init /private/journal/tasks.sqlite
python -m database.ec2_task_acceptance init /private/working/tasks.sqlite
```

Use absolute paths with owned mode-0700 parents and single-link mode-0600 regular
files. The native format/profile/schema and 64 MiB/10,000-task bounds are reused.
The two role paths must exist and refer to different files; aliases reject.
The format does not enroll a role or authenticate a journal identity. Select roles
through trusted configuration and do not exchange the journal and mirror arguments.

All cooperating acceptors must use the same retained journal. Fence old acceptors
before changing the workflow or recovering a mirror. Calling the old single-store
acceptance command against a working copy bypasses this coordination. This module
does not stop old processes or enforce which journal another process selects.
Never create a replacement empty journal merely to bypass a duplicate rejection.

## Accept using the existing signed originals

Select the exact original pins, task identity, audience and clock through the
[issuer/acceptance procedure](ec2-task-acceptance.md). The new command uses the
same seven original files and explicit options, preceded by both store paths:

```bash
python -m database.ec2_task_journal accept \
  /private/journal/tasks.sqlite /private/working/tasks.sqlite \
  export.json roster.json request.json issuance.json issuer-policy.json claim.json collector-policy.json \
  --scope authorized --account 123456789012 --region us-east-1 --audience recipient-a \
  --expected-task-id selected-task-id --at 2026-12-04T12:00:00Z \
  --expected-request-sha256 "$REQUEST_PIN" --expected-issuance-sha256 "$ISSUANCE_PIN" \
  --expected-issuer-policy-sha256 "$ISSUER_POLICY_PIN" \
  --expected-claim-sha256 "$CLAIM_PIN" --expected-collector-policy-sha256 "$COLLECTOR_POLICY_PIN"
```

The account, clock, labels and filenames above are examples; use separately reviewed
values for permitted data. Success is `journaled_task_capture_accepted`. Both stores
retain the complete earlier verified review. No raw task/identity is printed.

The journal commit is the consumption boundary. Mirror failure or process exit
after that commit does not undo it. An error returning 2 is not proof that nothing
was consumed. Preserve both stores and inspect the selected journal receipt through
the existing private `ec2_task_acceptance read` command. Do not automatically retry
acceptance or delete the journal. Repeated acceptance under the retained journal
rejects, even if a stale working mirror no longer has the receipt.

## Repair one selected mirror receipt

After reviewing the journal receipt, use its exact composite identity:

```bash
python -m database.ec2_task_journal sync \
  /private/journal/tasks.sqlite /private/working/tasks.sqlite \
  --scope authorized --account 123456789012 --region us-east-1 \
  --audience recipient-a --expected-task-id selected-task-id
```

Expect `journal_task_receipt_synchronized`. A missing receipt is inserted in one
mirror transaction. An identical existing row is idempotent; a different existing
row rejects without overwrite. This is receipt repair, not another acceptance or
permission to collect data. Journal schema and stored-review digest/canonical JSON
are checked, but historical signatures/current policies are not reverified.
Retain originals for a separate fresh read-only evidence review.

The two databases are not one atomic transaction. A mirror can lag the authoritative
journal; repair does not require changing journal consumption. Concurrent cooperating
processes sharing that journal have one winner within its native unique identity
transaction, even with separate mirrors. Tests also stop a child immediately after
the completed journal method, before mirror work. They do not certify arbitrary
mid-write crashes, power loss, network filesystems or hostile concurrent file swaps.

If the authoritative journal is rolled back, replaced, copied independently or
lost, this boundary can fail. A regression explicitly restores both older databases
and shows reacceptance. There is no independent journal freshness source, role
enrollment, automatic fencing or global exclusivity. These stores are private
host-owned state, not encrypted or authenticated archives or hostile-input sandboxes.

```bash
python -m unittest tests.test_ec2_task_journal tests.test_ec2_task_acceptance \
  tests.test_ec2_task_recovery tests.test_ec2_task_issuance -v
```

Next: enroll and fence an authoritative journal identity, with an independently
protected consumption checkpoint and defined authoritative-journal recovery.

Prepared with assistant support.
