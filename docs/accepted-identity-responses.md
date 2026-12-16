# Retain an accepted identity-response revision

An enrolled signature attributes exact response bytes. It does not say which
revision a recipient selected. This workflow retains that selection in a private
SQLite history after complete signature, policy, response and assessment replay.
It accepts a response revision for local review, not host identity, ownership,
remediation or a change to correlation. Prepared with Codex assistance.

## Run the local exercise

From the root with Python 3.11 or newer on POSIX:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-review.txt
python -m engine inventory accepted-responses demo
```

The exercise uses bundled synthetic osquery input, native SQLite and an ephemeral
PyNaCl Ed25519 key. It creates an assessment, signs a response under an independently
selected scoped enrollment, accepts the revision, reads it using its head pin and
rejects a stale predecessor. Assessment bytes stay unchanged. Temporary files and
the random key are discarded. There is no network or live collection.

Selected output fields:

```json
{"status":"identity_response_acceptance_exercise_passed","accepted_revisions":1,"stale_predecessor":"rejected","native_sqlite":true,"native_ed25519":true,"stored_review_not_reverified":true,"correlation_changed":false,"automatic_action":false}
```

## Accept retained originals

First follow the [enrolled response guide](enrolled-identity-responses.md) to prepare
an assessment, original export, responses, scoped enrollment and attestation. Keep
these outside Git. Use an owned mode 0700 directory with trusted parent directories.
Select the enrollment and response pins independently, and supply a trusted current
UTC clock. Adjacent sender-provided pins do not establish trust.

```bash
python -m engine inventory accepted-responses init /private/review/accepted.sqlite

python -m engine inventory accepted-responses accept /private/review/accepted.sqlite assessment.sqlite \
  --first --export original.json --responses responses.json \
  --enrollment enrollment.json --attestation attestation.json \
  --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --expected-response-sha256 "$RESPONSE_PIN" \
  --audience inventory-review --at "$REVIEW_TIME"
```

`/private/review` is a placeholder for your existing private directory. Initialization
creates a new mode 0600 database exclusively. Existing paths and symlinks are rejected.
Acceptance fully verifies the exact selected inputs before opening that store. The
assessment, original export, reproduced identity review and audience define one
history scope. Another scope requires another store. No arbitrary acceptance label
or reviewer note substitutes for the enrolled signature and full evidence replay.

Successful stdout contains revision, review digest and `head_sha256`, not private
host labels or notes. Retain that head through your trusted local process. For a
later signed response in the same scope, replace `--first` with:

```bash
--expected-previous-sha256 "$PREVIOUS_HEAD"
```

SQLite `BEGIN IMMEDIATE` serializes writers. The predecessor must equal the complete
validated current history head. Two writers selecting one predecessor cannot both
append. Each entry binds its revision, predecessor, exact scope, selected acceptance
clock and full verified-review digest with a domain-separated SHA256 hash. Every
read or append replays the bounded chain. An identical verified review cannot consume
another revision, even with another selected acceptance clock. Changed response or
attestation bytes require fresh native verification. This is an application append
workflow, not a database-owner tamper prevention mechanism.

## Recover an acceptance without accepting twice

After a successful commit, the database is authoritative even if stdout was lost.
Do not automatically retry acceptance. Use the independently retained head to read:

```bash
python -m engine inventory accepted-responses read /private/review/accepted.sqlite \
  --expected-head-sha256 "$ACCEPTED_HEAD" --output accepted-revision.json
```

The private JSON contains the selected acceptance and full historical review,
including supplied host labels and notes. Existing output files are not overwritten.
A successful read verifies stored structure and hash links against the selected
head. It does not rerun key verification, consult a revocation service or establish
current validity. `stored_review_not_reverified` is true. To evaluate current
policy or expiry, run the original enrolled-response verification with independently
selected current policy and clock. Reading historical acceptance is not permission
to act on it. If you lost the independent head, recover it from a trusted record;
this tool cannot identify the globally correct head from conflicting store copies.

## Limits and next work

The store requires an owned mode 0600 regular file with one hard link, a mode 0700
parent and the exact application schema. It uses SQLite DELETE journals, FULL
synchronous writes, 4096-byte pages and a five-second lock timeout. The file is
bounded to 64 MiB and 128 revisions; full reviews are bounded to 12 MiB each. Capacity
can be reached before 128 entries. Failures roll back the transaction, with no silent
truncation. Exit 0 means completion; exit 2 means rejection or an input/output error.
Errors omit backend details and private values. Original input bounds still apply.

The chain is unsigned recipient-local state. Anyone controlling the database can
rewrite it and compute another head. A separately trusted head detects divergence
relative to that head, including an older copy, but cannot prove globally latest
state. Copying, deleting or restoring stores can create forks. Filesystem and parent
path trust remain prerequisites. There is no global revision registry, human identity
verification, source truth, automatic correlation or remediation. To inspect competing
copies without choosing a winner, use the [history comparison workflow](accepted-response-history-comparison.md).
Recovery and selection automation remain unimplemented.
