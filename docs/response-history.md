# Retain a recipient-local task response review history

The task authority check reproduces an attributed response but does not remember
which exact reviews a recipient retained. This separate private SQLite journal
records fully reproduced reports in order. It is review history, not an assignment,
accepted ownership, task consumption, human consent or remediation state.
Prepared with Codex assistance and synthetic local fixtures.

## Try the complete temporary workflow

Use Python 3.11+ on POSIX and the existing optional review dependency:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-review.txt
python -m database.inventory_response_history demo
```

Expect `response_history_exercise_passed`, `event_count: 1`,
`exact_retry_recovered: true` and `complete_history_reproduced: true`. The exercise
creates a native SQLite assessment and random ephemeral Ed25519 key, signs and
reproduces a response, initializes a separate journal through its file command,
then records through the task-authority file command. Repeating the same original
predecessor selection recovers the committed receipt without adding another row.
The assessment bytes stay unchanged. All files are temporary; accepted ownership
and remediation stay false. No service, cloud account, external target or live key
is involved. The fixture's selected clock is explicit, not a claim about today's policy.

## Initialize and select a journal independently

Keep the journal outside Git in a trusted private directory:

```bash
python -m database.inventory_response_history initialize /private/responses.sqlite \
  --audience inventory-recipient
```

Retain the returned random `journal_id` and empty `head_sha256` through an
independent trusted selection process. Do not trust an adjacent sender-supplied
identity/head file as proof of the intended journal or latest state. Initialization
creates a new owned mode-0600 file exclusively and never replaces an existing file.
Its audience must match the enrolled report's independently selected audience.
Copies retain the same identity; a random ID does not authenticate storage or prove
that only one copy exists.

## Record the fully reproduced report

First follow [task authority](task-authority.md) to select exact originals, policy,
attestation, report and their pins. With the same assessment date and selected UTC
clock used to create that report, run:

```bash
python -m database.inventory_task_authority record assessment.sqlite \
  --export original.json --packet task-packet.json --response task-response.json \
  --enrollment task-authority.json --expected-enrollment-sha256 "$ENROLLMENT_PIN" \
  --expected-database-sha256 "$DATABASE_PIN" --expected-packet-sha256 "$PACKET_PIN" \
  --expected-response-sha256 "$RESPONSE_PIN" --finding "$FINDING_ID" --as-of "$REVIEW_DATE" \
  --audience inventory-recipient --at "$SELECTED_UTC" --attestation task-attestation.json \
  --expected-attestation-sha256 "$ATTESTATION_PIN" \
  --report attributed-task-response.json --expected-report-sha256 "$REPORT_PIN" \
  --journal /private/responses.sqlite --expected-journal-id "$JOURNAL_ID" \
  --expected-head-sha256 "$PREDECESSOR_HEAD"
```

Every report field, original assessment/response and enrolled signature must
reproduce before opening the journal. A changed body, revoked selected policy or
expired selected clock fails before history access. Within a native SQLite write
transaction, the full existing ordered history and journal identity are checked,
then the exact predecessor must match before adding one row. Distinct concurrent
reports under the same predecessor have one local winner. A conflict requires
reviewing the retained state, not automatically adopting an unknown head.

Retain the returned `head_sha256` after commit. Subsequent reports require that
head as predecessor. Stdout contains journal ID, head, event count and explicit
limitations, not report notes, finding IDs, key IDs or paths. The database retains
full report bytes, which can contain sensitive source and reviewer claims. Keep
it private. A later review appends history; it does not supersede a prior response
as authoritative or accept its proposal. Exact report bytes define retry identity.

## Recover a lost receipt and inspect a selected history

If commit succeeded but receipt delivery failed, repeat the exact `record` command
with the same report, all originals, policy, clock and original predecessor. If
that exact report is the last event with the selected predecessor, the command
reverifies it and returns the existing head with `exact_retry_recovered: true`.
It adds no row. A report earlier in history, unrelated advancement or altered
selection rejects. This repairs lost acknowledgement; it does not restore a lost
database or infer a new trusted head. Preserve backups and independent pins.

To reproduce the complete logical history against a separately retained head:

```bash
python -m database.inventory_response_history inspect /private/responses.sqlite \
  --audience inventory-recipient --expected-journal-id "$JOURNAL_ID" \
  --expected-head-sha256 "$RETAINED_HEAD"
```

This reads all ordered rows in one snapshot, checking exact schema/identity,
sequence, predecessor links and report/event digests. A removed tail or changed
report rejects relative to the selected head. An older valid copy still passes
an older pin. Historical signatures and source evidence are not reverified by
inspection (`historical_signatures_reverified: false`); recording a new event
rechecks only its selected report. Global latest state stays unverified.

## Back up and restore a closed selected history

For competing copies, use the [task-response backup comparison](task-response-backup-comparison.md).
It checks both independent byte/head selections and preserves both tails without
selecting a winner. The identity-response acceptance comparator uses another format.

To check an existing closed backup without keeping a restored destination:

```bash
python -m database.inventory_response_history verify-backup /private/backup.sqlite \
  --audience AUDIENCE --expected-journal-id JOURNAL_ID \
  --expected-head-sha256 HEAD_PIN --expected-backup-sha256 BACKUP_PIN
```

Select all four values independently. Expect `response_history_backup_verified`,
`artifacts_retained: false` and `backup_latest_verified: false`. The command uses
the existing restore validator on an exact captured private temporary copy, then
removes it. It checks the byte pin before SQLite parsing and reproduces the complete
selected logical history. The backup remains unchanged; no persistent restored
path is created. Wrong byte/head pins, identity, audience, sidecars or invalid
private-file state reject with exit 2 and no success output. Existing restore
limits and cooperative closed-writer assumptions still apply. This does not
authenticate historical signatures, prove a globally latest checkpoint or authorize
recovery. Prepared with Codex assistance.

To exercise actual file loss and recovery with temporary synthetic data first:

```bash
python -m database.inventory_response_history recovery-demo
```

Expect `response_history_recovery_exercise_passed`, `original_journal_removed: true`,
`exact_bytes_restored: true`, `backup_event_count: 1` and `restored_event_count: 2`.
The native SQLite/Ed25519 exercise calls the backup CLI, deletes the original journal,
rejects a wrong backup pin, restores exact bytes at a new path and signs/verifies
a new synthetic response before recording it through the normal record CLI.
It then proves the unchanged older backup fails the newer head but still passes
its older pin. That final success is why an old selected pin cannot establish freshness.
The original assessment stays unchanged. Keys and all artifacts are temporary;
stdout omits journal IDs, heads and reviewer claims. Historical signature replay,
global latest state, accepted ownership and remediation remain false. The fixed
fixture clocks describe synthetic claims, not current authority state. Prepared
with Codex assistance. Keep separate actual backups and independently retained pins.

Close all writers first. Select the journal ID, audience and logical head independently:

```bash
python -m database.inventory_response_history backup /private/responses.sqlite \
  --audience inventory-recipient --expected-journal-id "$JOURNAL_ID" \
  --expected-head-sha256 "$RETAINED_HEAD" --output /private/new-backup.sqlite
```

Retain the returned `backup_sha256` separately from the file. To restore into a new
path, without replacing either an existing journal or the selected backup:

```bash
python -m database.inventory_response_history restore /private/new-backup.sqlite \
  --expected-backup-sha256 "$BACKUP_PIN" --audience inventory-recipient \
  --expected-journal-id "$JOURNAL_ID" --expected-head-sha256 "$RETAINED_HEAD" \
  --output /private/restored-responses.sqlite
```

Both commands copy bounded exact closed database bytes into a private temporary
file and reproduce its complete schema, identity, audience and logical history
before exclusive publication. Restore checks the independent byte pin before
opening the staged database. Existing destinations reject. The source is unchanged;
the new file is mode 0600 and retains the same journal ID. Successful receipts omit
paths and report contents. Failures use the existing fixed diagnostic and exit 2.

After restore, `inspect` and normal independently verified `record` commands work
against the selected head. This is a copy, not a new identity or exclusive writer.
Copies can diverge. An older backup still passes its older head; selecting an older
pin does not establish latest state. `backup_latest_verified` and historical
signature reverification remain false. Keep complete database copies private: they
are neither sanitized reports nor encrypted backups. This is not live-writer backup,
automatic replacement/reconciliation, source authentication, independently enrolled
checkpoint delivery, power-loss durability or operational acceptance. Trust private
parent directories, the SQLite parser/runtime and cooperative local processes.
Prepared with Codex assistance and native SQLite fixture validation.

## Bounds and storage assumptions

The journal accepts at most 1,000 reports of at most 64 KiB each, in a database
bounded to 80 MiB. Exact ordinary table definitions are required; extra views,
triggers or application tables reject. Reads require an owned private single-link
regular file. Final symlinks and pre-existing WAL/SHM/journal sidecars reject;
close other writers before selection and retry transient contention after they
close. SQLite serializes accepted updates, but no fairness or global coordinator
is claimed. The assessment database and journal are separate formats/stores.

Transactions use rollback journaling and FULL synchronous mode. This is not a
power-loss, hostile-filesystem or backup guarantee. Trust parent directories,
SQLite/runtime and cooperative local processes. Copies, stale pin distribution,
compromised policy selection and untrusted clocks remain outside local replay.
No external revocation service is queried. Removal of secrets would not revoke
credentials or erase history. No custom cryptographic algorithm is introduced.

Validation:

```bash
python -m unittest tests.test_inventory_response_history \
  tests.test_inventory_task_authority tests.test_inventory_task_review -v
```

Next: design independently enrolled checkpoint delivery and separately reviewed
recovery selection before introducing operational acceptance or cross-recipient state.
