# Deliver an enrolled recovery checkpoint

An independently selected checkpoint can reproduce a backup, but the existing
recovery command does not authenticate who supplied that selection or retain which
selection a recipient last accepted. This separate workflow signs the exact enrolled
checkpoint and advances a private recipient head before recovery. Prepared with
Codex assistance. It makes no network or AWS calls.

On POSIX with Python 3.11 or newer and the existing optional signing dependency:

```bash
python -m pip install -r requirements-review.txt
python -m database.ec2_checkpoint_handoff demo
```

Selected result:

```json
{
  "status": "checkpoint_handoff_exercise_passed",
  "accepted_sequence": 2,
  "old_signed_handoff_rejected": true,
  "stale_backup_rejected": true,
  "exact_bytes_restored": true,
  "duplicate_task_rejected": true,
  "global_freshness_verified": false
}
```

The temporary exercise accepts an empty enrolled journal checkpoint, consumes one
fully verified synthetic task, then accepts its successor checkpoint. The old
signed offer and old backup reject against the new head. Restoring the current
backup preserves exact bytes and the consumed task cannot be accepted again.
Native keys, databases and outputs are temporary.

## Sign and accept a checkpoint

First follow the [enrolled journal recovery guide](ec2-enrolled-journal.md) to
quiesce every writer, retain enrollment and create a complete version-2 checkpoint
and backup. Do not sign a live database. Independently enroll a checkpoint publisher
using the same bounded policy shape as [history approval](ec2-history-approval.md),
but set `purpose` to exactly `zero-shadow-enrolled-checkpoint-handoff-v1` and
`audience` to the journal enrollment's audience. The active enrolled key is
authorized to publish checkpoint selections for that audience. Journal enrollment
is selected independently, not learned from a received offer.

Keep the 32-byte raw Ed25519 seed in a private owned mode-0600 single-link file
outside Git. This workflow does not provision or rotate real keys. Select the
policy, enrollment and checkpoint byte pins independently. For the first offer,
use sequence 1 and 64 zero characters for `PREDECESSOR_PIN`:

```bash
python -m database.ec2_checkpoint_handoff sign "$CLOSED_BACKUP" "$ENROLLMENT" \
  --checkpoint "$CHECKPOINT" --expected-checkpoint-sha256 "$CHECKPOINT_PIN" \
  --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --policy "$PUBLISHER_POLICY" --expected-policy-sha256 "$POLICY_PIN" \
  --audience "$AUDIENCE" --at "$REVIEW_AT" --key-id "$KEY_ID" \
  --seed-file "$PRIVATE_SEED" --sequence 1 --predecessor-sha256 "$PREDECESSOR_PIN" \
  --issued-at "$ISSUED_AT" --expires-at "$EXPIRES_AT" --output "$NEW_HANDOFF"
```

The signer reproduces the complete checkpoint from the closed database before
signing. The recipient checks the separate signature purpose, active policy grant,
audience, journal/enrollment, validity window, exact checkpoint bytes and complete
backup state before publication:

```bash
python -m database.ec2_checkpoint_handoff accept "$RECEIVED_BACKUP" "$ENROLLMENT" \
  --checkpoint "$CHECKPOINT" --handoff "$NEW_HANDOFF" \
  --expected-handoff-sha256 "$HANDOFF_PIN" --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --policy "$PUBLISHER_POLICY" --expected-policy-sha256 "$POLICY_PIN" \
  --audience "$AUDIENCE" --at "$REVIEW_AT" --bootstrap --output "$NEW_ACCEPTED_HEAD"
```

New outputs require absolute private paths in existing owned mode-0700 directories.
The recipient head is mode 0600. Retain its returned `accepted_sha256`
through a separately trusted channel. For a successor, the publisher signs the
next sequence and exact prior accepted-head digest. Replace `--bootstrap` with
`--expected-accepted-sha256 "$ACCEPTED_HEAD_PIN"` and use the existing head path
as `--output`. Existing heads are never overwritten in bootstrap mode.

A permanent private advisory lock covers predecessor selection and atomic head
replacement. Two native processes competing for the same old pin have one local
winner. Current identical retries are idempotent while signatures and policies
remain valid. After an output or fsync failure, preserve state and inspect the
selected head before retrying. Never delete the lock while writers may use it.

## Recover from the accepted selection

```bash
python -m database.ec2_checkpoint_handoff restore "$RECEIVED_BACKUP" "$ENROLLMENT" \
  --expected-enrollment-sha256 "$ENROLLMENT_PIN" --head "$ACCEPTED_HEAD" \
  --expected-accepted-sha256 "$ACCEPTED_HEAD_PIN" --output "$NEW_RECOVERED_JOURNAL"
```

Recovery holds the same head lock and uses its embedded exact checkpoint. It
reproduces the closed backup, never overwrites a journal or sidecar, and preserves
enrollment and complete consumed state. Historical checkpoint signatures and current
policy are not reverified during restore: authority comes from the independently
retained pin of a head verified at acceptance. Keep that pin independent.

## Trust limits

This authenticates an enrolled publisher's selected state and rejects older offers
relative to one retained recipient head. It does not prove collection truth, human
approval, the globally newest checkpoint or append-only continuity between complete
database snapshots. A trusted publisher can authorize an older snapshot in a new
offer. A restored head together with its old trusted pin can select old state again;
tests preserve this limitation explicitly. Policy enrollment, revocation freshness,
trusted clocks and independent pin distribution remain external.

Copies keep the same journal ID. Recovery does not fence old writers or stop another
copy. Writers must remain stopped through capture and recovery. No operational
writer lease, distributed service, power-loss or hostile-filesystem guarantee is
made. Legacy enrollment, recovery and history-checkpoint interfaces are unchanged.
Next: independently protected pin distribution and an explicit writer-transfer
protocol before claiming a unique active recipient.

```bash
python -m unittest tests.test_ec2_checkpoint_handoff tests.test_ec2_enrolled_recovery tests.test_ec2_enrolled_journal tests.test_ec2_recipient_checkpoint -v
```
