# Attribute an exact identity response to an enrolled key

The existing response workflow retains hypotheses with supplied reviewer labels.
Those labels do not authenticate a reviewer. This separate workflow verifies an
Ed25519 signature under an independently selected policy for one exact assessment,
original export and reproduced identity review. Every supplied response must name
that enrolled key. A verified key still does not identify a human or resolve a host.

## Try the complete local exercise

Use Python 3.11 or newer on POSIX. From the root, install the existing optional
signing dependency into a private environment, then run:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-review.txt
python -m engine inventory enrolled-responses demo
```

The command uses native SQLite and PyNaCl Ed25519 with an ephemeral random key.
It retains the bundled synthetic assessment, prepares one original-row hypothesis,
selects a scoped enrollment, signs, verifies through the retained-file CLI and
rejects a revoked key under a newly selected policy. Assessment bytes stay unchanged.
Temporary databases, seed and outputs are removed. Selected summary fields:

```json
{"status":"enrolled_identity_response_exercise_passed","responded_group_count":1,"enrolled_key_verified":true,"revoked_key":"rejected","reviewer_identity_verified":false,"correlation_changed":false}
```

No network, cloud account, osquery execution or remediation action is used. Help
works without importing the optional signing dependency.

## Prepare a separately trusted scoped enrollment

First follow [identity responses](identity-responses.md) to reproduce the complete
assessment and prepare response JSON. The response contains the three revision pins
below. Select them independently from reviewed originals, rather than trusting a
response sender's requested scope. A trusted recipient operator prepares this JSON:

```json
{
  "schema_version": 1,
  "purpose": "zero-shadow-identity-response-authority-v1",
  "database_sha256": "REPLACE_WITH_INDEPENDENT_ASSESSMENT_SHA256",
  "original_export_sha256": "REPLACE_WITH_INDEPENDENT_EXPORT_SHA256",
  "identity_review_sha256": "REPLACE_WITH_REPRODUCED_IDENTITY_REVIEW_SHA256",
  "key_policy": {
    "schema_version": 1,
    "purpose": "zero-shadow-identity-response-authority-v1",
    "audience": "inventory-review",
    "max_validity_seconds": 3600,
    "keys": [{
      "key_id": "reviewer-one",
      "public_key_b64": "REPLACE_WITH_SEPARATELY_VERIFIED_PUBLIC_KEY",
      "state": "active",
      "not_before": "2026-12-15T00:00:00Z",
      "not_after": "2026-12-16T00:00:00Z"
    }]
  }
}
```

This is an intentionally invalid template until the public key and pins are replaced.
The purpose is domain separated from EC2 approvals. The entire enrollment is pinned
by SHA256, including recipient, scope, all keys and validity. Use a trusted path to
deliver that pin and confirm the reviewer's public key. A sender-provided policy and
its adjacent digest do not establish trust. This tool does not automate enrollment,
key distribution, globally current revocation or policy revision tracking.

Keys use lowercase IDs of 3 to 64 characters. Each supplied `reviewer_ref` must equal
the selected key ID. One signature attributes all supplied hypotheses in that
response file. Split reviewers need separate response files; omitted groups retain
`awaiting_response`. Empty response lists cannot be signed. The key policy permits
1 to 32 unique keys, active signing, active or retired verification, and no revoked
key use. All entries are validated. The attestation's interval must fit both the
key's interval and policy maximum (at most seven days). Verification uses an explicit
trusted clock, with an inclusive start and exclusive expiry.

## Sign and verify retained files

Keep the seed, closed assessment, export, responses, enrollment and outputs outside
Git in a private trusted workspace. A seed is raw 32-byte Ed25519 seed material in
an owned mode 0600 regular file with one hard link. This CLI does not provision keys.
Use the enrolled key's existing private provisioning process. The demo's temporary
key is only for the local exercise and is never printed.

After independently setting the pins and current UTC clock in your shell:

```bash
python -m engine inventory enrolled-responses sign assessment.sqlite \
  --export original.json --responses responses.json --enrollment enrollment.json \
  --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --expected-response-sha256 "$RESPONSE_PIN" --audience inventory-review \
  --at "$REVIEW_TIME" --key-id reviewer-one --seed-file reviewer.seed \
  --issued-at "$REVIEW_TIME" --expires-at "$EXPIRY_TIME" --output attestation.json

python -m engine inventory enrolled-responses verify assessment.sqlite \
  --export original.json --responses responses.json --enrollment enrollment.json \
  --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --expected-response-sha256 "$RESPONSE_PIN" --audience inventory-review \
  --at "$REVIEW_TIME" --attestation attestation.json --output attributed-review.json
```

Signing validates the complete assessment and response before emitting a signature.
Verification authenticates the selected context and signature before replaying all
assessment evidence. A new response digest alone cannot repair a signature after
response edits. A signed claim cannot bypass complete current-model reproduction.
No report is published on failure. New outputs use mode 0600 and exclusive creation;
existing files and symlinks are not replaced. Stdout contains aggregate counts and
output pins; errors omit private paths, notes and backend details. Exit 0 means the
operation completed; exit 2 means rejection or an input/output error.

Enrollment is bounded to 64 KiB, attestation to 4 KiB, responses to 1 MiB and the
complete output to 12 MiB. Existing original-export and closed-assessment bounds
still apply. No truncation is allowed. Input files are bounded regular no-follow
reads. Trust the parent directories and close database writers before review.

The private report retains the full original response review, including host labels,
original row references and notes. Treat it as sensitive. Its nested report preserves
`reviewer_identity_verified: false`; the outer `enrolled_key_verified: true` adds only
scoped key attribution. Neither layer corroborates source truth, accepts ownership,
resolves identity, changes risk/correlation or authorizes remediation. Responses can
be replayed during validity. No globally latest-revision guarantee is established. For recipient-local accepted
revision state, use the separate [acceptance workflow](accepted-identity-responses.md).
It does not turn key attribution into a host-identity conclusion. Prepared with
assistant support.
