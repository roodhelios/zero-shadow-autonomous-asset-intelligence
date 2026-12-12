# Retain a complete S3 case together

Run `python -m engine.s3_case_directory demo` from the root with Python 3.11+
on POSIX. No package installation, account, credential or cloud service is needed.
Expect `s3_case_directory_exercise_passed`, 13 retained files, one assigned queue
item and `separate_original_paths_removed: true`. The temporary exercise uses
native SQLite and the existing synthetic eight-input case. It removes the separate
inputs and ownership file before complete recipient reproduction.

## Retain files for review

The [combined-case guide](s3-capture-case.md) explains the eight originals and
selection contract. To try a persistent synthetic case without repeating each
report/assessment/queue command manually:

```bash
review_root=$(mktemp -d)
python -m engine s3-case fixture --directory "$review_root/inputs"
selection_pin=$(sha256sum "$review_root/inputs/selection.json" | cut -d ' ' -f 1)
owners_pin=$(sha256sum examples/ownership-directory.json | cut -d ' ' -f 1)
python -m engine.s3_case_directory retain "$review_root/inputs/selection.json" \
  --expected-selection-sha256 "$selection_pin" \
  --directory-path examples/ownership-directory.json --expected-directory-sha256 "$owners_pin" \
  --scope synthetic --as-of 2026-11-24 --assessed-at 2026-11-24T01:00:00Z \
  --queue-as-of 2026-11-30 --output "$review_root/complete-case"
```

The dates are fixture claims. For owned or authorized data, independently review
the scope, capture selection, ownership directory and pins before using that scope.
The native assessment date/time and later queue date stay explicit. A selected
case without a policy finding cannot produce this first assessment.

Keep the returned `receipt_sha256` independently as `RECEIPT_SHA256`, then run:

```bash
python -m engine.s3_case_directory verify "$review_root/complete-case" \
  --expected-receipt-sha256 "$RECEIPT_SHA256" --scope synthetic --queue-as-of 2026-11-30
```

The recipient needs only the retained directory and independently selected receipt
pin, scope and queue date. Separate discovery/ownership/original paths are no longer
required. Every selected original, complete case, exact native finding input and
dated queue field reproduces. The receipt pins every artifact; a repinned edited
queue still fails native reproduction. Existing individual commands remain available.

## Export a sortable case review table

A reviewer can now move from the complete retained case to the existing CSV review
format without extracting its database or original listing. Prepared with Codex
assistance. From the same checkout and private parent used above:

```bash
python -m engine.s3_case_directory table "$review_root/complete-case" \
  --expected-receipt-sha256 "$RECEIPT_SHA256" --scope synthetic \
  --queue-as-of 2026-11-30 --as-of 2026-12-01 --output "$review_root/review.csv"
```

`--queue-as-of` must match the queue retained in the pinned case. `--as-of` selects
this table's review date, on or after that queue date. Neither changes the saved
assessment or case. The example exports one `finding` row and one `unassessed_asset`
row. Stdout reports `s3_case_directory_table_exported`, both row counts, the selected
receipt digest and the CSV digest. It omits asset/finding IDs, team names and paths.
The temporary `demo` now reports `table_finding_rows: 1` and
`table_unassessed_asset_rows: 1` after deleting the separate original paths.

The command checks the independent receipt pin before interpreting its JSON,
captures and checks all thirteen artifacts, and reproduces the complete case,
exact assessment input and saved dated queues. It then regenerates the table from
the same privately captured assessment and listing. Changing a public case path
after capture cannot substitute data for the table. Repinning an edited queue
still requires native reproduction; the command never trusts a CSV as evidence.

The output must be a new file outside the closed case directory under a trusted
private parent. It is mode 0600 and bounded to 32 MiB. Existing files and symlinks
are preserved; invalid case bytes, pins, dates, sidecars and replay failures return
exit 2 with a fixed message and no CSV. Do not place the CSV inside the case, which
would invalidate its exact artifact set. See the [table column and display guide](assessment-review-table.md#read-the-columns)
for priority, routing, lineage and formula/control escaping. Treat columns as text
and keep spreadsheet execution disabled. This is a display export, not an approval,
accepted ownership, evidence of effective exposure or completed remediation.

```bash
python -m unittest discover -s tests -p 'test_s3_case_table.py'
```

## Contents and limits

The fixed 13 files are the eight original JSON inputs, `selection.json`, `case.json`,
`assessment.sqlite`, `queues.json` and `receipt.json`. There are no source-code files,
archive-supplied paths or executable payloads. The directory is mode 0700 and files
are mode 0600. Existing destinations are preserved. All artifacts reproduce in
private staging before publication; ordinary failures clean newly linked files.
Directory publication is not atomic. Interruption or power loss can leave a partial
directory, which must not be treated as a complete case without verification.

All existing input/report bounds apply: selection 8 KiB, ownership input/case report
256 KiB, assessment 16 MiB and queues 32 MiB. The receipt is bounded to 16 KiB.
Unexpected files, database sidecars, final file symlinks and changed bytes reject.
Use trusted private ancestors, closed inputs and cooperative writers. Verification
captures artifacts before native replay and does not change the retained directory.

The receipt is unsigned, unencrypted and current-model only. Pins require a trusted
channel; matching bytes do not authenticate capture time, collection completeness,
ownership or effective S3 exposure. Keep authorized operational evidence outside
Git. No AWS request, asset change, ticket, accepted ownership or remediation occurs.
Prepared with assistant support. Next: independently enrolled capture context and
freshness without treating a signature as proof of collection truth.
