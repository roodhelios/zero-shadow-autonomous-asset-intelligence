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
