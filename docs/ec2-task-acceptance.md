# Accept a verified EC2 task once in a retained local store

The [issued-task review](ec2-task-issuance.md) intentionally permits repeated read-only
verification. This workflow adds a separate state-changing acceptance command. It
verifies the complete issuer and collector evidence first, then records one accepted
capture per selected task identity in a recipient-controlled SQLite database.

On POSIX with Python 3.11+ and `requirements-review.txt` installed, run from the root:

```bash
python -m database.ec2_task_acceptance demo
```

Expect `durable_task_acceptance_exercise_passed`, `accepted_count: 1`,
`repeated_task_rejected: true`, `collector_substituted_task_rejected: true` and
`receipt_recovered: true`. The demo generates ephemeral issuer/collector keys and
uses native SQLite and saved synthetic EC2 bytes. The original roster mismatch stays
in the stored review; acceptance records evidence for review, not a compliant roster.
Temporary files are removed. No AWS call, scan, ticket or remediation is performed.

## Retain an acceptance store

Create a private directory in a trusted location. It must be owned, mode 0700 and
have trusted ancestors. Initialize a new path explicitly:

```bash
python -m database.ec2_task_acceptance init /private/recipient/tasks.sqlite
```

The store is mode 0600, single-link, format/version checked and dedicated to this
workflow. Existing paths are preserved. Acceptance never creates a missing store
implicitly. Keep this store across process restarts and use the same selected store
for all cooperating acceptors in this recipient context.

Prepare the same seven original files and five independent pins as the issued-task
review. Select the expected task ID and scope/account/region/audience independently.
`AT` is a supplied trusted whole-second UTC review instant, not measured collection
or commit time. Example paths and variables refer to your permitted private files:

```bash
python -m database.ec2_task_acceptance accept /private/recipient/tasks.sqlite \
  /private/export.json /private/roster.json /private/task.json \
  /private/issuance.json /private/issuer-policy.json \
  /private/collector-claim.json /private/collector-policy.json \
  --expected-request-sha256 "$TASK_PIN" --expected-issuance-sha256 "$ISSUANCE_PIN" \
  --expected-issuer-policy-sha256 "$ISSUER_POLICY_PIN" \
  --expected-claim-sha256 "$CLAIM_PIN" --expected-collector-policy-sha256 "$COLLECTOR_POLICY_PIN" \
  --expected-task-id selected-task --scope owned --account "$ACCOUNT" --region "$REGION" \
  --audience selected-recipient --at "$AT"
```

Expect `ec2_task_capture_accepted` and a `review_sha256`. The complete verified
review is retained in the same committed row as the consumption marker. Stdout
omits task IDs, source data and signatures. A second valid capture for the same
`(scope, account, region, audience, task_id)` rejects, including different request
bytes or reissued signatures. Issuer-key or policy changes do not reset that identity.
Different legitimate task identities can be accepted independently.

## Recover the retained receipt

If a process exits after commit but before its success response, the task remains
consumed. Do not delete state or assume a missing response means failure. Recover
its complete receipt with the same explicit context:

```bash
python -m database.ec2_task_acceptance read /private/recipient/tasks.sqlite \
  --expected-task-id selected-task --scope owned --account "$ACCOUNT" --region "$REGION" \
  --audience selected-recipient --output /private/new-acceptance-receipt.json
```

The new mode-0600 JSON contains the selected task context, supplied acceptance
clock, review digest and complete earlier issuer/collector/network review. Existing
outputs are preserved. Reading checks stored byte consistency; it does not reverify
signatures or apply current policy. The receipt explicitly says
`stored_review_not_reverified: true`. Keep current originals and policies for a
fresh read-only verification when needed.

A failure returns 2 and states that success was not confirmed. Inspect the private
store and receipt before retrying. A commit can succeed even if the caller never
receives its response. No independent report file is required to commit acceptance.

## Transaction evidence and limits

Acceptance uses `BEGIN IMMEDIATE`, a composite primary key, rollback on failure and
SQLite DELETE journaling with `synchronous=FULL`. Native tests run two spawned
processes against the same store and require exactly one winner. Another process
exits immediately after committing without sending success; its receipt is recovered
and replay rejects. A simulated pre-commit failure rolls back, permitting a later
successful acceptance. These are local test results, not a power-loss or filesystem
reliability certification.

The store is capped at 10,000 tasks and 64 MiB, with at most 16 MiB per stored review.
No automatic pruning, task-ID reuse, live store replacement or cross-machine
coordination is provided. A separate [stopped-writer recovery workflow](ec2-task-recovery.md)
now checks exact backup bytes against an independently selected checkpoint.
Retain all consumed identities. Deleting,
replacing, copying or rolling back the database can defeat global one-time use.
Trust local storage and cooperating writers; this is not protection against a
malicious same-user process or a hostile SQLite file. Keep database files and any
journal private. Do not copy an active database as a replay-protection backup.

Existing signature/task/time/export limits and original roster differences remain.
No AWS origin, honest collector, measured capture time, policy freshness, effective
exposure, completed remediation or global replay protection is established.
Next: couple committed consumption to independent recovery state with writer fencing
before claiming protection for post-checkpoint tasks across restored stores.
Prepared with assistant support and ephemeral synthetic keys.
