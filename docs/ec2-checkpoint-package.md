# Carry one complete recovery handoff

The signed handoff workflow needs the closed backup, checkpoint and signed offer
to travel together. `ec2_checkpoint_package` retains those exact three files in one
private directory. Enrollment and publisher policy stay outside the package and
must be selected independently. Prepared with Codex assistance.

From the repository root on POSIX, with Python 3.11 or newer and the existing
`requirements-review.txt` signing dependency:

```bash
python -m database.ec2_checkpoint_package demo
```

The temporary native exercise consumes one synthetic task, packages its signed
checkpoint, removes the separate journal/checkpoint originals, accepts the package
and restores exact bytes. Reaccepting the consumed task rejects. Selected output:

```json
{
  "status": "checkpoint_package_exercise_passed",
  "separate_originals_removed": true,
  "exact_bytes_restored": true,
  "duplicate_task_rejected": true,
  "preaccept_review_reproduced": true,
  "review_advanced_recipient_head": false,
  "enrollment_and_policy_included": false,
  "global_writer_fencing": false
}
```

## Create, accept and restore

First follow the [signed checkpoint guide](ec2-checkpoint-handoff.md) to stop all
writers, capture a closed enrolled journal, produce its checkpoint and sign the
exact offer. Choose policy, enrollment and handoff byte pins through a trusted
channel. A received directory does not enroll its own publisher.

```bash
python -m database.ec2_checkpoint_package create "$CLOSED_BACKUP" "$ENROLLMENT" \
  --checkpoint "$CHECKPOINT" --handoff "$HANDOFF" \
  --expected-handoff-sha256 "$HANDOFF_PIN" --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --policy "$PUBLISHER_POLICY" --expected-policy-sha256 "$POLICY_PIN" \
  --audience "$AUDIENCE" --at "$REVIEW_AT" --output "$NEW_PACKAGE_DIRECTORY"

# Retain a verified report before deciding whether to advance recipient state.
python -m database.ec2_checkpoint_package review "$RECEIVED_PACKAGE" "$ENROLLMENT" \
  --expected-handoff-sha256 "$HANDOFF_PIN" --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --policy "$PUBLISHER_POLICY" --expected-policy-sha256 "$POLICY_PIN" \
  --audience "$AUDIENCE" --at "$REVIEW_AT" --output "$NEW_PRIVATE_REVIEW"
# Independently retain the returned report_sha256 as REVIEW_PIN.
python -m database.ec2_checkpoint_package verify-review "$RECEIVED_PACKAGE" "$ENROLLMENT" \
  --expected-handoff-sha256 "$HANDOFF_PIN" --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --policy "$PUBLISHER_POLICY" --expected-policy-sha256 "$POLICY_PIN" \
  --audience "$AUDIENCE" --at "$REVIEW_AT" --report "$NEW_PRIVATE_REVIEW" \
  --expected-report-sha256 "$REVIEW_PIN"

python -m database.ec2_checkpoint_package accept "$RECEIVED_PACKAGE" "$ENROLLMENT" \
  --expected-handoff-sha256 "$HANDOFF_PIN" --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --policy "$PUBLISHER_POLICY" --expected-policy-sha256 "$POLICY_PIN" \
  --audience "$AUDIENCE" --at "$REVIEW_AT" --head "$ACCEPTED_HEAD" --bootstrap

python -m database.ec2_checkpoint_package restore "$RECEIVED_PACKAGE" "$ENROLLMENT" \
  --expected-handoff-sha256 "$HANDOFF_PIN" --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --policy "$PUBLISHER_POLICY" --expected-policy-sha256 "$POLICY_PIN" \
  --audience "$AUDIENCE" --at "$REVIEW_AT" --head "$ACCEPTED_HEAD" \
  --expected-accepted-sha256 "$ACCEPTED_HEAD_PIN" --output "$NEW_RECOVERED_JOURNAL"
```

Use absolute paths beneath existing owned mode-0700 directories. Creation requires
a new directory; it contains only `journal.sqlite`, `checkpoint.json` and
`handoff.json`, each mode 0600 and single-link. No archive extraction, supplied
filenames, code execution, AWS connection or key loading is involved. Extra files,
symlinks, wider modes and changed bytes reject. The existing 64 MiB database and
4 KiB checkpoint/offer limits apply.

Acceptance verifies the active signed offer before opening SQLite, captures the
closed database once, reproduces its entire checkpoint and passes that captured
snapshot through the unchanged head-update transaction. Retain `accepted_sha256`
independently. For a successor, replace `--bootstrap` with
`--expected-accepted-sha256 "$ACCEPTED_HEAD_PIN"`. Existing sequence, predecessor,
advisory-lock and idempotency rules still apply.

Package restore additionally requires the exact offer/checkpoint already selected
by the independently pinned head. Unlike the lower-level historical restore command,
it revalidates the publisher grant and offer at the explicitly selected review
instant. An expired or revoked offer cannot use this package command under that
selection. The lower-level recovery interface is unchanged. Do not invent a
historical review instant to imply current authority.

## Review a package before changing recipient state

`review` authenticates the selected publisher offer before SQLite access, captures
the supplied database once and reproduces the complete enrolled checkpoint using
that private snapshot. It writes one new mode-0600 canonical JSON report. No head
path is accepted, no recipient lock is acquired, and no acceptance or restore occurs.
The original package, enrollment, policy and any existing recipient head are preserved.
This fills the earlier gap where the file interface offered acceptance or restore
without a separately retained verification report. Prepared with Codex assistance.

The report records selected enrollment/policy digests, audience and review instant,
publisher key ID, signed validity interval, offer sequence and predecessor, consumed
acceptance count, and exact sizes/digests for all three package files. It includes
no stored task/review bodies, private seed or raw database contents. It still contains
private context and identifiers, so keep it outside Git and public logs. Stdout
returns the report digest, sequence, count and explicit verification limits only.

For the temporary demo, selected review fields are:

```json
{
  "status": "checkpoint_package_review_created",
  "handoff_sequence": 1,
  "acceptance_count": 1,
  "package_state_reproduced": true,
  "active_publisher_reverified": true,
  "recipient_head_checked": false,
  "acceptance_authorized": false,
  "global_freshness_verified": false
}
```

`verify-review` checks the independent report byte pin before opening package files,
then repeats native package verification with the same independently selected trust
files, audience and review instant. It compares every canonical report byte, rather
than trusting selected received JSON fields. Changed context, counts, package bytes,
verification claims, extra/missing fields or noncanonical JSON reject, even if a
different report pin was supplied. Received report files are bounded to 8 KiB and
must be private single-link regular files. No received report JSON is interpreted.

This is a reproducible verification report, not a human approval or an acceptance
capability. It does not check the current head, bootstrap/successor eligibility or
whether the publisher's offer is globally latest. A signed historical offer can be
valid at the selected instant and still be stale relative to recipient state.
`accept` rechecks current package bytes, policy, validity, sequence and predecessor
under its existing recipient-head rules; it never accepts a review report as authority.
Stored reviews are not reverified against their original source inputs. Report
reproduction is point-in-time and does not protect mutable files after verification.

The existing `demo` now reviews and reproduces its complete package after removing
separate originals, confirms that no recipient head was created, then performs the
unchanged acceptance, exact recovery and consumed-task rejection walkthrough.

## Limits and failure recovery

Directory publication is exclusive, not atomic. Ordinary copy failures clean only
this attempt's files. A killed process can leave a partial directory; keep it for
inspection and use a new destination rather than deleting another writer's data.
Acceptance/head publication can fail after state replacement. Preserve state and
inspect the selected head before retrying. No power-loss guarantee is made.

Packages contain private stored reviews. They are not anonymous or encrypted. Keep
them outside Git and public logs. This workflow verifies selected signed state, not
source truth, global freshness, independent pin delivery, latest consumption or
unique active writers. A trusted publisher can still authorize an older snapshot
in a new offer. Copies retain their journal ID; all old writers must remain stopped.
Next: protected pin distribution and writer transfer before operational fencing claims.

```bash
python -m unittest tests.test_ec2_checkpoint_package tests.test_ec2_checkpoint_handoff tests.test_ec2_enrolled_recovery tests.test_ec2_enrolled_journal tests.test_ec2_recipient_checkpoint -v
```
