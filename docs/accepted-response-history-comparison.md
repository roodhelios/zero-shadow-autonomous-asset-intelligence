# Compare accepted-response history copies

Copying or restoring a recipient-local acceptance store can produce competing
histories. A single head check cannot explain where two otherwise valid copies
diverged. This workflow validates each complete history against its independently
retained head, requires the same assessment/export/identity-review/audience scope,
and reports every revision reference and their common prefix. It never replaces a
store, merges revisions or selects a winner. Prepared with Codex assistance.

## Run a complete local example

From the root, with Python 3.11 or newer on POSIX:

```bash
python -m pip install -r requirements-review.txt
python -m engine inventory response-history demo
```

The exercise creates an assessment and a genuinely signed response, accepts it in
native SQLite, and makes two temporary store copies. Each copy accepts a different
new response under native PyNaCl Ed25519 verification. The real compare CLI finds
one common revision followed by two divergent tails and leaves both stores
byte-for-byte unchanged. All data is synthetic; keys and files are discarded.

Selected output fields:

```json
{"status":"identity_response_history_comparison_exercise_passed","relationship":"diverged","common_prefix_count":1,"left_revision_count":2,"right_revision_count":2,"native_sqlite":true,"native_ed25519_acceptance":true,"stored_reviews_not_reverified":true,"winner_selected":false,"stores_changed":false}
```

## Compare two private retained stores

Follow the [acceptance guide](accepted-identity-responses.md) first. Obtain each
head from its independently trusted record, not a claim inside an untrusted store
or a sender's adjacent digest. Keep both owned mode 0600 stores and their trusted
mode 0700 parent directories outside Git.

```bash
python -m engine inventory response-history compare \
  --left /private/review/left.sqlite --expected-left-head-sha256 "$LEFT_HEAD" \
  --right /private/review/right.sqlite --expected-right-head-sha256 "$RIGHT_HEAD" \
  --output history-comparison.json
```

Paths are placeholders for your existing private files. No signing seed, current
policy, network service or original assessment is required for this historical
comparison. It does not claim to rerun signature verification. Each read uses
SQLite query-only mode and a transaction snapshot. The two snapshots are independent;
they do not establish one shared transaction or globally simultaneous latest state.

Each full chain, canonical payload, review digest, sequence, predecessor, scope and
existing schema/file bound is checked. Both selected heads must match and neither
store can be empty. A different review scope rejects rather than inventing a common
identity. No partial report is published when either history fails.

| Relationship | Meaning for these supplied chains |
| --- | --- |
| `same_history` | Every entry hash matches, including both selected heads. |
| `left_is_prefix` | All left entries are the beginning of the right chain. |
| `right_is_prefix` | All right entries are the beginning of the left chain. |
| `diverged` | Both have entries after their common prefix, or no first entry matches. |

`common_prefix_count` is a count, not a timestamp or approval ranking.
`common_ancestor_sha256` is the last shared entry or null when no entry matches.
Complete ordered `left_entries` and `right_entries` retain revision numbers, entry
hashes and exact historical review hashes. No revision is silently dropped. The
scope is represented by a digest. Raw audience, reviewer IDs, host labels, response
notes and full historical reviews are omitted. Digests and structure can still be
sensitive, so keep the output private.

A longer prefix or later selected acceptance clock is not authority to replace
another store. The report does not choose which hypothesis is correct, identify a
human or host, resolve correlation, establish current revocation or authorize any
action. Use the existing accepted-revision read command to inspect a selected full
historical review privately. Use enrolled-response verification with independently
selected current policy and clock when current key validity is needed.

## Limits and next work

The existing exact-schema, 64 MiB and 128-revision per-store limits remain in force.
The complete comparison is bounded to 256 KiB, with exclusive mode 0600 publication
and no truncation or overwrite. Symlink and non-private store paths reject. Stdout
contains relationship, common-prefix count and output pin, with no private paths.
Errors omit private backend details. Exit 0 means completed comparison, including a
reported divergence; exit 2 means rejection or an input/output error. Help and
comparison work without optional signing dependencies. The demo needs them to
create actual signed acceptance inputs.

This unsigned report explains the two selected local histories only. It is not an
independent authority, globally fresh checkpoint or received-report verification
protocol. A database owner can rewrite history and compute another head. Trust the
independent head records and filesystem. No recovery write, automatic selection or
merge exists. Use the separate [recovery proposal workflow](accepted-response-recovery-proposal.md)
to retain and reproduce an explicit supplied choice and rationale beside this exact
comparison. It preserves both histories and does not authorize a recovery write.
