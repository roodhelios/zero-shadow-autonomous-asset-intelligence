# Compare competing task-response backups before recovery

A single backup check does not show whether another copy is an older prefix or a
competing branch. This workflow compares two closed copies of the same task-response
journal under independently selected byte and logical-head pins. It keeps both tails,
creates a private comparison and lets a recipient reproduce every field. It never
chooses, replaces, merges or restores a store. Prepared with Codex assistance.

This is the journal from [task-response history](response-history.md), not the
separate [identity-response acceptance comparison](accepted-response-history-comparison.md).
The formats and commands remain distinct.

## Run the complete temporary exercise

Use Python 3.11 or newer on POSIX, from the repository root. Only the demo requires
the optional native signing dependency:

```bash
python -m pip install -r requirements-review.txt
python -m database.inventory_task_history_compare demo
```

The exercise signs and verifies an initial team response and two different
successors with native Ed25519, retains them in native SQLite branches, then runs
the actual comparison and recipient commands. Expected selected fields:

```json
{
  "status": "task_response_backup_comparison_exercise_passed",
  "relationship": "diverged",
  "left_event_count": 2,
  "right_event_count": 2,
  "common_prefix_count": 1,
  "complete_comparison_reproduced": true,
  "repinned_omitted_tail_rejected": true,
  "native_sqlite": true,
  "native_ed25519": true,
  "winner_selected": false,
  "recovery_authorized": false,
  "stores_changed": false
}
```

Both branches and the assessment remain byte-for-byte unchanged. All generated
artifacts and keys are temporary. No cloud, network target or external service is used.

## Compare independently selected closed copies

Pause writers and close both owned mode-0600 single-link journal files normally.
Keep their trusted parent directories private. Obtain each exact backup digest and
logical head, the shared journal ID and audience through your independent retention
process. Do not derive trust from a sender's comparison or adjacent digest file.
Existing [backup verification and closure prerequisites](response-history.md#back-up-and-restore-a-closed-selected-history)
apply, including rejection of SQLite sidecars. Do not delete recovery files to force a check.

```bash
python -m database.inventory_task_history_compare compare \
  --left /private/left.sqlite --expected-left-backup-sha256 "$LEFT_BYTES" \
  --expected-left-head-sha256 "$LEFT_HEAD" \
  --right /private/right.sqlite --expected-right-backup-sha256 "$RIGHT_BYTES" \
  --expected-right-head-sha256 "$RIGHT_HEAD" \
  --expected-journal-id "$JOURNAL_ID" --audience "$AUDIENCE" \
  --output /private/new-comparison.json
```

Variables and paths stand for independently reviewed selections. Comparison and
recipient verification need only the standard library. Creation exclusively writes
a new mode-0600 report; existing files and symlinks are preserved. Stdout omits
journal IDs, audience labels, event/report pins and paths. It returns counts,
relationship, limits flags and the new comparison's digest. The private report
contains linkable context, file/head/event/report digests and every event reference.
Keep it outside Git.

| Relationship | Complete supplied histories |
| --- | --- |
| `same_history` | All event references match, including two empty histories |
| `left_is_prefix` | Every left event matches the beginning of a longer right history |
| `right_is_prefix` | Every right event matches the beginning of a longer left history |
| `diverged` | Histories have different tails after their common prefix |

The common ancestor is the last shared event, or the journal's initial context
digest when no event is shared. Raw SQLite bytes may differ while logical history
matches. Prefix ancestry does not establish freshness or authorize restoration.
No longest-chain or timestamp rule selects a winner. Different journal IDs or
audiences reject rather than compare.

## Reproduce a received comparison

Retain the comparison digest independently. Repeat the exact original selections,
replace `compare` with `verify`, remove `--output` and add:

```bash
  --comparison /private/received-comparison.json \
  --expected-comparison-sha256 "$COMPARISON_PIN"
```

The recipient checks the received pin before parsing it or opening either original,
then reproduces the whole report. Omitted tails, changed flags, wrong types or
counts reject even when the edited comparison is repinned. Verification writes no
persistent artifact. Exit 0 means complete creation/reproduction even for divergence
or empty histories; exit 2 rejects unavailable, invalid or incompatible evidence
without partial output or private diagnostics.

Each original is captured once through the existing bounded backup validator,
pinned before SQLite parsing and fully checked in a private temporary copy. Both
copies must match the selected identity, audience and logical head. They are
independent captures, not a simultaneous snapshot. Existing 80 MiB and 1,000-event
per-store bounds remain; the comparison limit is 512 KiB. Extra schema, broken
chains, changed report bytes, unsafe files and sidecars reject. Trusted ancestors,
closed cooperative writers and the host runtime remain required. No hostile-database
sandbox, writer fencing or power-loss guarantee is added.

This rechecks stored report hashes and history boundaries, not historical signatures,
current key policy, expiry, revocation or the report's underlying assessment inputs.
Owners can rewrite unsigned databases. Independently selected pins remain essential;
no globally latest state, human consent, recovery authority, accepted ownership or
remediation is established. Next: separately enrolled recovery authority and exact
fenced replacement preconditions while preserving both complete tails.
