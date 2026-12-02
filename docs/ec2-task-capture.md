# Bind a saved capture claim to a selected task

The existing collector attestation binds export, roster, account, region and recipient,
but does not identify a particular recipient task. This separate claim purpose signs
an independently selected task digest alongside the exact export/roster bytes.
Existing attestations and policies keep their behavior.

With Python 3.11+, POSIX and `requirements-review.txt` installed, run from the root:

```bash
python -m engine.discovery.ec2_task_capture demo
```

Expect `task_bound_capture_exercise_passed`, `selected_task_bound: true`,
`different_task_rejected: true` and `collector_signature_verified: true`.
`one_time_use_enforced` and `aws_source_verified` remain false. The bundled roster
mismatch remains visible. The exercise uses a fresh ephemeral Ed25519 key and fixed
synthetic claims. It performs no AWS call, discovery, scan or remediation.

## Independently select the task and authority

A task has exactly `schema_version: 1`, `task_id`, `scope`, `account`, `region`,
`audience`, `issued_at`, `expires_at` and `expectations_sha256`. The task ID and
audience use the existing lowercase identifier contract. Select the exact roster
hash and whole-task byte pin through a trusted independent process. A task delivered
by an untrusted sender does not become authorized merely because its hash matches.

Use whole-second UTC times ending in `Z`. Task validity is at most fifteen minutes;
`issued_at <= recipient at < expires_at`. The complete claimed capture/expiry interval
must fit the task window, the selected key window and the authority's maximum lifetime.
The claimed capture must not be in the recipient's future. This constrains claims;
it does not measure when collection actually occurred.

The outer public policy keeps the collector policy schema. Its authority must explicitly
grant purpose `zero-shadow-ec2-task-capture-v1`. A history-approval or ordinary
collector-attestation grant cannot authorize this purpose. Establish key ownership
and permitted context independently; keep the policy pin separate from the claim.
Active keys can sign/verify, retired keys can verify, and revoked keys reject.

The Python `create_claim` API takes export, roster, task and public policy bytes,
independent task/policy pins, selected scope/account/region/audience, key ID, private
32-byte seed, claimed capture/expiry times and trusted `at`. See `exercise()` for a
complete synthetic example. Private-key loading and task/key enrollment remain caller
responsibilities. No real private key is committed or printed.

## Verify retained inputs

```bash
python -m engine.discovery.ec2_task_capture verify \
  /private/export.json /private/roster.json /private/task.json \
  /private/claim.json /private/public-policy.json \
  --expected-request-sha256 TRUSTED_TASK_SHA256 \
  --expected-claim-sha256 TRUSTED_CLAIM_SHA256 \
  --expected-policy-sha256 TRUSTED_POLICY_SHA256 \
  --scope owned --account SELECTED_ACCOUNT --region SELECTED_REGION \
  --audience SELECTED_RECIPIENT --at TRUSTED_UTC_INSTANT \
  --output /private/new-task-review.json
```

Placeholders are intentionally invalid. All three independent outer pins precede
parsing. Signature, task context and time checks precede parsing original/roster
contents, whose exact signed hashes must match before network-review reproduction.
Task/claim/policy validation limits are 4 KiB/4 KiB/64 KiB. Existing regular no-follow
reads have a 4 MiB I/O ceiling; tighter per-file limits apply before parsing. Export,
roster and report bounds remain the existing 4 MiB, 256 KiB and 16 MiB.

The new mode-0600 report retains task identity, claimed capture time and complete
network differences. Stdout omits those private identifiers, signatures, seeds and
source bytes. Errors return 2 with a fixed diagnostic; previous outputs are preserved.
Trust output ancestors and cooperative writers. Exit 0 can include roster differences.

A valid key can lie about collection or sign several claims for the same task. There
is no nonce store, replay consumption, task delivery authentication, latest-policy
service or rollback-resistant distribution. Repeated verification is allowed. Source
truth and collection completeness stay unverified. Next: independently authenticated
task issuance and explicit operator selection before any stateful acceptance.
Prepared with assistant support and deterministic synthetic signature tests.

For independently enrolled issuer authentication and explicit task-ID selection,
continue with the [task issuance workflow](ec2-task-issuance.md). That workflow
authenticates task delivery claims but still does not consume a task or prove AWS origin.
