# Authenticate who issued a saved EC2 task

A collector signature proves an enrolled collector signed a task digest. It does not
prove that an authorized issuer selected that task. This workflow adds an independent,
purpose-specific Ed25519 issuer signature and requires the operator's selected task
ID, context, clock and original-file pins before reproducing the collector review.
The previous task-capture format and commands keep their behavior.

On POSIX with Python 3.11+ and `requirements-review.txt` installed, run from the root:

```bash
python -m engine.discovery.ec2_task_issuance demo
```

Expect `issued_task_capture_exercise_passed`, both `task_signature_verified` and
`collector_signature_verified` true, and `collector_substituted_task_rejected` true.
The exercise generates two temporary in-memory keys, signs the original task and
collector claim, then rejects a different task with a valid new collector signature.
The fixture's roster mismatch remains visible. No seed is committed or printed.
`aws_source_verified` and `one_time_use_enforced` stay false. No AWS call is made.

## Select issuer and collector authority independently

The task uses the [existing strict task schema](ec2-task-capture.md). Select its exact
bytes, expected task ID, roster hash, account, region, recipient and short time window
through your authorized process. A task is valid for at most fifteen minutes.

The issuer public policy uses the collector policy structure but must grant purpose
`zero-shadow-ec2-task-issuance-v1`. The collector policy separately grants
`zero-shadow-ec2-task-capture-v1`. Enrollment and ownership of both policies remain
external trust requirements. Do not accept policy pins from an untrusted sender as
proof of authority. Distinct keys are used in the demo; policy administrators decide
whether separate real principals and custody are required.

The issuance envelope has exactly `schema_version: 1`, `purpose`, `key_id`,
`request_sha256` and `signature_b64`. It signs the canonical non-signature fields
under a separate purpose domain. The task hash binds all task context and timing.
The full task window must fit the issuer key's window and authority lifetime limit.
Active issuer keys can issue/verify, retired keys can only verify and revoked keys
reject under the selected policy. Latest-policy and revocation distribution are not
implemented.

## Issue and review private retained files

The following variables must contain independently selected SHA-256 pins and an
appropriate trusted whole-second UTC `AT` value. Paths are examples for files you
are authorized to handle, not bundled credentials:

```bash
python -m engine.discovery.ec2_task_issuance issue \
  /private/task.json /private/issuer-policy.json \
  --expected-request-sha256 "$TASK_PIN" --expected-issuer-policy-sha256 "$ISSUER_POLICY_PIN" \
  --expected-task-id selected-task --key-id selected-issuer --seed-file /private/issuer.seed \
  --scope owned --account "$ACCOUNT" --region "$REGION" --audience selected-recipient \
  --at "$AT" --output /private/new-issuance.json
```

The seed file contains exactly 32 raw Ed25519 seed bytes. It must be an owned,
single-link regular file with mode 0600. Symlinks are rejected. Keep it outside the
repository. The new mode-0600 output contains only the public issuance envelope.
Keep the returned output pin independently. The collector can create its existing
task-bound capture claim without holding the issuer key.

```bash
python -m engine.discovery.ec2_task_issuance verify \
  /private/export.json /private/roster.json /private/task.json \
  /private/new-issuance.json /private/issuer-policy.json \
  /private/collector-claim.json /private/collector-policy.json \
  --expected-request-sha256 "$TASK_PIN" --expected-issuance-sha256 "$ISSUANCE_PIN" \
  --expected-issuer-policy-sha256 "$ISSUER_POLICY_PIN" \
  --expected-claim-sha256 "$CLAIM_PIN" --expected-collector-policy-sha256 "$COLLECTOR_POLICY_PIN" \
  --expected-task-id selected-task --scope owned --account "$ACCOUNT" --region "$REGION" \
  --audience selected-recipient --at "$AT" --output /private/new-issued-capture-review.json
```

All five outer pins precede task, policy and signature parsing. Issuer verification
precedes collector verification and original-log projection. The existing exact
export/roster hashes and capture-inside-task window still apply. The private report
contains issuer attribution and the complete collector/network review. Stdout omits
raw task IDs, source bytes, keys and signatures. Existing destinations are preserved;
failures return 2 with a fixed diagnostic.

Validation limits are 4 KiB for each task/envelope/claim, 64 KiB for each policy,
4 MiB for the saved export, 256 KiB for the roster and 16 MiB for the report. Regular
no-follow file reads retain the existing 4 MiB I/O ceiling before tighter validation.
Trust output ancestors and cooperative local writers.

This authenticates selected key claims, not the real identity or honesty of a person,
AWS origin, truthful capture time, latest task selection, collection completeness or
remediation. A valid issuer can authorize several tasks. Repeated verification remains
allowed. Next: explicit durable task consumption with transaction and concurrency
evidence before claiming one-time acceptance. Prepared with assistant support.

To consume a selected task in one retained recipient-local store, continue with
[durable acceptance](ec2-task-acceptance.md). The separate acceptance command
reverifies all evidence before committing state. Read-only verification remains repeatable.
