# Attribute a task response to an enrolled team key

A supplied `accept_proposal` label is not team authorization. This workflow checks
an Ed25519 key under an independently selected grant for one exact task packet,
team and recipient. It then reproduces the entire underlying assessment and the
completed response. The result adds scoped key authorization, not human identity,
team consent, accepted ownership, a ticket or remediation.

## Run the complete local exercise

From the checkout on POSIX with Python 3.11+, install the existing optional review
dependency in a private environment and run:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-review.txt
python -m database.inventory_task_authority demo
```

The exercise retains a synthetic osquery assessment in native SQLite, removes the
discovery database, prepares one resolved-team proposal and completed response,
then signs and verifies through the retained-file CLI using a random temporary key.
It rejects a revoked key. The seed and all temporary files are removed, and the
assessment bytes remain unchanged. No network, collector, cloud account or service
is used. Help works without loading PyNaCl. Selected output:

```json
{
  "status": "task_authority_exercise_passed",
  "supplied_decision": "accept_proposal",
  "enrolled_team_key_verified": true,
  "revoked_key": "rejected",
  "assessment_unchanged": true,
  "team_consent_verified": false,
  "accepted_ownership": false,
  "remediation_performed": false
}
```

## Select an exact team and key grant

First follow [task review](task-review.md) to prepare the packet and complete a
response. Unfinished templates still reject. This authority path requires a
resolved proposed team; unmatched or ambiguous routing remains in the basic
supplied-response workflow. Select the team, complete packet digest, public key
and recipient through an independent review process. An enrollment has this shape:

```json
{
  "schema_version": 1,
  "purpose": "zero-shadow-task-response-authority-v1",
  "packet_sha256": "REVIEWED_PACKET_SHA256",
  "team_id": "cloud-platform",
  "key_policy": {
    "schema_version": 1,
    "purpose": "zero-shadow-task-response-authority-v1",
    "audience": "inventory-recipient",
    "max_validity_seconds": 3600,
    "keys": [{
      "key_id": "team-reviewer",
      "public_key_b64": "SEPARATELY_VERIFIED_ED25519_PUBLIC_KEY",
      "state": "active",
      "not_before": "2026-12-27T00:00:00Z",
      "not_after": "2026-12-28T00:00:00Z"
    }]
  }
}
```

This template is invalid until its digest, actual team, public key, audience and
validity are reviewed and replaced. Fixture dates do not establish current time.
The recipient must trust the enrollment and its exact SHA-256 independently of
the sender. An adjacent sender-supplied file and digest are not enrollment.
The tool does not provision keys, prove a person's team role or distribute trust.

Team, key and audience IDs use 3 to 64 lowercase letters, digits, dots, underscores
or hyphens, starting with a letter or digit. The response's `reviewer_ref` must equal
the selected key ID, and its team must equal the grant and reproduced proposal.
All three completed decisions (`accept_proposal`, `decline_proposal` and
`needs_information`) can be attributed for that resolved proposal. None introduces
an assignment state.

The exact enrollment is bound into the signed message, with a separate task-purpose
domain. An identity-response or EC2 approval cannot be substituted. All 1 to 32
policy keys are validated; duplicate IDs/public keys and malformed entries reject.
Signing requires an active key and matching private seed. Verification rejects a
revoked key. Every policy edit changes the enrollment digest and requires a new
attestation; this is not automatic policy rollover. The selected clock must fall
inside the key and attestation intervals. Start is inclusive, expiry exclusive;
the attestation must fit the policy maximum, which cannot exceed seven days.

## Sign and verify private retained files

Keep evidence and keys outside Git. The signing seed is an existing raw 32-byte
Ed25519 seed in an owned mode-0600 regular file with one hard link. Use your private
provisioning process; this command does not create a production identity. After
setting independently reviewed pins, finding ID and current UTC times:

```bash
python -m database.inventory_task_authority sign assessment.sqlite \
  --export original.json --packet task-packet.json --response task-response.json \
  --enrollment task-authority.json --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --expected-database-sha256 "$DATABASE_PIN" --expected-packet-sha256 "$PACKET_PIN" \
  --expected-response-sha256 "$RESPONSE_PIN" --finding "$FINDING_ID" --as-of "$REVIEW_DATE" \
  --audience inventory-recipient --at "$CURRENT_UTC" --key-id team-reviewer \
  --seed-file team.seed --issued-at "$ISSUED_UTC" --expires-at "$EXPIRES_UTC" \
  --output task-attestation.json

python -m database.inventory_task_authority verify assessment.sqlite \
  --export original.json --packet task-packet.json --response task-response.json \
  --enrollment task-authority.json --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --expected-database-sha256 "$DATABASE_PIN" --expected-packet-sha256 "$PACKET_PIN" \
  --expected-response-sha256 "$RESPONSE_PIN" --finding "$FINDING_ID" --as-of "$REVIEW_DATE" \
  --audience inventory-recipient --at "$CURRENT_UTC" --attestation task-attestation.json \
  --expected-attestation-sha256 "$ATTESTATION_PIN" --output attributed-task-response.json
```

The assessment review date selects the dated proposal; the UTC clock checks key and
signature validity. They are different inputs. Select the attestation digest after
reviewing the signing output through your trusted process.

Enrollment, packet, response and attestation pins precede their parsing during
verification. Signature/context verification precedes assessment replay. A valid
signature cannot bypass complete packet, original-export, model, routing, finding,
review-date or response checks. Changed response bytes cannot be repaired by merely
updating their digest. Signing also reproduces the complete proposal before emitting
a signature. Nothing updates the assessment, a response journal or assignment.

Both outputs are new mode-0600 files, with no overwrite option. The private verified
report retains the completed response, supplied note, team/key references, selected
clock, intervals and all document pins. Treat it as sensitive. Stdout contains only
status, output digest, a verified-key flag for verification and false identity,
consent, ownership and remediation flags. Exit 0 means the operation completed;
exit 2 uses a fixed diagnostic without private paths, notes or key material.

## Limits and next work

Enrollment is at most 64 KiB, attestation 4 KiB, response 16 KiB, packet 4 MiB and
verified output 64 KiB. Original-export/closed-database checks retain their existing
bounds. Files require bounded no-follow regular reads. Close writers before review;
trust parent directories, runtime and cooperative storage. Neither a hash nor a
signature proves the input observations are true.

The verified key is authorized only under the independently selected grant. Human
identity, legal/organizational authority, actual team consent, trusted time, globally
current revocation and the latest response are not established. A response can be
verified repeatedly within validity. Durable recipient-local accepted revision
history, one-time use, dispatch and actual ownership transitions are not implemented
here. Next: retain verified responses with an independent predecessor/head selection
and recovery path before introducing any acceptance-state transition.

Prepared with Codex assistance. Validation uses synthetic evidence, native SQLite,
PyNaCl and ephemeral random keys. No private seed, live target or production identity
is committed.

```bash
python -m unittest tests.test_inventory_task_authority tests.test_inventory_task_review -v
```

## Reproduce a received attributed report

A digest match alone does not establish that a received report reflects the
selected evidence. Use the read-only `check` command with the same evidence,
selection and clock arguments used for verification:

```bash
python -m database.inventory_task_authority check assessment.sqlite \
  --export original.json --packet task-packet.json --response task-response.json \
  --enrollment task-authority.json --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --expected-database-sha256 "$DATABASE_PIN" --expected-packet-sha256 "$PACKET_PIN" \
  --expected-response-sha256 "$RESPONSE_PIN" --finding "$FINDING_ID" --as-of "$REVIEW_DATE" \
  --audience inventory-recipient --at "$CURRENT_UTC" --attestation task-attestation.json \
  --expected-attestation-sha256 "$ATTESTATION_PIN" \
  --report attributed-task-response.json --expected-report-sha256 "$REVIEWED_REPORT_PIN"
```

For example, from the retained-file command above, change the subcommand `verify`
to `check`, keep the database, export, packet, response, enrollment, attestation,
all independent pins, audience, finding, `--as-of` and `--at`, and use the two report
arguments above. No seed or output destination is accepted. Retain the report pin
through an independent review channel, not an adjacent untrusted digest file.

Expect `retained_task_authority_review_reproduced`, the report digest, a true
enrolled-key flag and false human identity, consent, ownership and remediation
flags. The command pins the received report before parsing, rechecks the enrolled
signature and selected validity, reproduces the original assessment and response,
then compares every report field. Repinned edited flags, notes, fields or selected
clock values reject. Stdout excludes notes, paths, key IDs and finding identifiers.
No files or database rows are written. Errors return 2 with the existing fixed
diagnostic. All original size, no-follow read and storage assumptions still apply.

This is exact reproduction at the independently selected clock. A different clock
requires a newly generated report, even while the signature remains valid. It does
not establish present freshness, latest policy, trusted time, one-time use or a
recipient-local history. Those remain separate unfinished milestones. Prepared
with Codex assistance and synthetic native SQLite/Ed25519 tests.

A separate [recipient-local review journal](response-history.md) now retains fully
reproduced reports with an independently selected predecessor and exact retry
recovery. This base check remains read-only, and neither workflow accepts ownership
or establishes latest global policy, human consent or task consumption.
