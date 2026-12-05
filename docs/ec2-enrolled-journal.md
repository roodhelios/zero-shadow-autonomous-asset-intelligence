# Select an enrolled authoritative task journal

The version-1 task store has no persisted role identity. This separate version-2
journal stores a random ID and requires an independently pinned enrollment for
acceptance and mirror repair. A different journal or a version-1 mirror cannot
silently take its role. Legacy version-1 consumers reject the new schema/profile.
This is format fencing, not global process fencing or protection from copied state.
Prepared with Codex assistance.

On POSIX with Python 3.11+ and the existing optional signing dependencies, initialize
a new absolute private journal path and a separate version-1 working mirror:

```bash
python -m database.ec2_enrolled_journal init /private/journal/tasks.sqlite
python -m database.ec2_task_acceptance init /private/working/tasks.sqlite
python -m database.ec2_enrolled_journal enroll /private/journal/tasks.sqlite \
  --output /private/journal/enrollment.json --scope authorized \
  --account 123456789012 --region us-east-1 --audience recipient-a
```

Parents must be owned mode 0700; stores and enrollment mode 0600. Initialization
never overwrites paths or sidecars. Enrollment contains the random journal ID,
role purpose, scope, account, region and audience. Independently retain its exact
bytes and returned `enrollment_sha256`. Do not trust an enrollment merely because
it arrives beside a database. Re-enrolling a nonempty store under a different
receipt context rejects. No in-place upgrade or history rewrite occurs.

Use `accept` with the same seven originals and explicit task settings as the
[journal-first workflow](ec2-task-journal.md), replacing its command prefix with:

```bash
python -m database.ec2_enrolled_journal accept \
  /private/journal/tasks.sqlite /private/working/tasks.sqlite \
  /private/journal/enrollment.json \
  export.json roster.json request.json issuance.json issuer-policy.json claim.json collector-policy.json \
  --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --scope authorized --account 123456789012 --region us-east-1 --audience recipient-a \
  --expected-task-id "$TASK_ID" --at "$REVIEW_AT" \
  --expected-request-sha256 "$REQUEST_PIN" --expected-issuance-sha256 "$ISSUANCE_PIN" \
  --expected-issuer-policy-sha256 "$ISSUER_POLICY_PIN" \
  --expected-claim-sha256 "$CLAIM_PIN" --expected-collector-policy-sha256 "$COLLECTOR_POLICY_PIN"
```

The example account, labels and filenames are synthetic. Select permitted originals
and actual independent pins through the existing issuer/collector procedure. The
enrollment pin and context are checked before full native issuer/collector review.
The stored ID/profile are checked inside the same immediate SQLite transaction as
duplicate detection and consumption. The journal commits before mirror repair.
An error can therefore follow successful consumption. Preserve the journal and
explicitly repair the selected receipt instead of undoing or blindly retrying.

Use `sync JOURNAL MIRROR ENROLLMENT --expected-enrollment-sha256 PIN` with the same
five identity options (`scope`, `account`, `region`, `audience`, `expected-task-id`).
It checks the persisted journal ID and copies one canonical stored receipt into a
version-1 mirror. Identical rows are idempotent; conflicts reject. It does not
reverify historical signatures or current issuer/collector policy.

Native tests cover full signed consumption, separate-process races, mirror repair,
bad role/ID/pin/context and legacy-format rejection:

```bash
python -m unittest tests.test_ec2_enrolled_journal -v
```

All cooperating acceptors must select the same retained journal and enrollment.
Copying a journal also copies its ID. A regression clones an empty journal and
accepts independently in both copies. Replacing the database and independent pin,
or restoring both to older state, can also defeat the boundary. No writer lease,
process termination, global exclusivity, newest-policy service, AWS provenance or
remediation is established. Retain originals and stop old writers before migration.
Private host-owned SQLite is not an authenticated archive or hostile-file sandbox.

Next: an identity-bound independently retained checkpoint and explicit recovery into
a new path, with writers stopped and stale-checkpoint limits visible.
