# Restore a complete saved S3 policy assessment

The existing assessment database retains inventory and decisions, but not its saved
policy response or review context. This separate archive keeps those exact inputs
together and verifies the generated finding against native SQLite replay before
creating or restoring anything. It supports policy-derived S3 model-version-2
assessments. Existing osquery archives are unchanged.

From the root on POSIX with Python 3.11 or newer, no package installation:

```bash
python -m engine demo s3-archive
```

Expected fields: `status: s3_policy_archive_exercise_passed`, `asset_count: 2`,
`finding_count: 1`, `restored_files: 6`, `original_files_removed: true` and
`exact_bytes_restored: true`. The exercise uses temporary synthetic data, deletes
its original files, restores all six exact files, then runs the ordinary policy
verifier on the restored SQLite assessment. No AWS services or credentials are used.

## Retain your reviewed fixture run

First complete the [policy evidence recipe](s3-policy-evidence.md#retain-and-assess-the-fixtures).
Continue with its private directory and four selected pins:

```bash
python -m engine s3-archive create "$s3_review_parent/assessment.sqlite" \
  --listing examples/s3-list-buckets.json --policy examples/s3-policy-status.json \
  --context examples/s3-policy-review.json --report "$s3_review_parent/review/review.json" \
  --expected-listing-sha256 "$s3_listing_pin" --expected-policy-sha256 "$s3_policy_pin" \
  --expected-context-sha256 "$s3_context_pin" --expected-report-sha256 "$s3_report_pin" \
  --scope synthetic --output "$s3_review_parent/archive.json"
s3_archive_pin=$(sha256sum "$s3_review_parent/archive.json" | cut -d ' ' -f 1)
python -m engine s3-archive verify "$s3_review_parent/archive.json" \
  --scope synthetic --expected-sha256 "$s3_archive_pin"
python -m engine s3-archive restore "$s3_review_parent/archive.json" \
  --scope synthetic --expected-sha256 "$s3_archive_pin" --output "$s3_review_parent/restored"
```

Creation returns `s3_policy_archive_stored`; verify/restore return
`s3_policy_archive_verified` and `s3_policy_archive_restored`, respectively, with
`assessment_input_verified: true`. Retain the archive pin through an independent
trusted channel. Hashing a received untrusted file does not authenticate it.

Restoration needs only the archive, that pin, the independently selected scope and
a matching trusted current checkout. Its new directory contains `assessment.sqlite`,
`listing.json`, `policy.json`, `context.json`, `review.json` and `findings.jsonl`.
These can enter the existing policy verifier with their selected hashes. The archive
also retains an allowlisted source snapshot, but never extracts or executes it.
A fresh-process regression checks that the trusted snapshot's file set is sufficient.

## Boundaries

Every embedded entry has exact bytes, byte count and digest. The complete archive
pin is checked before parsing. Header/model/scope, exact entry names and every
source byte must match trusted current code. Replay checks the full report, derived
findings and assessment decisions, so re-hashing an inconsistent entry is insufficient.
There is no received path selection, source-code dispatch or historical model replay.

Inputs and outputs use the existing bounded POSIX no-follow/private-file helpers.
Archives are at most 32 MiB and mode 0600; restore directories are mode 0700 with
mode-0600 files. Closed databases require no WAL/journal/SHM sidecars. Existing outputs
are preserved. Ordinary publication errors clean newly created files. Multi-file
restore is not directory-atomic; interruption/power loss can leave partial output.
Trusted private ancestors, cooperative writers and separate archive access control
are required. Archives contain sensitive raw inputs and are not encrypted.

Unsigned replay establishes consistency, not authentic collector identity, capture
time, complete collection, effective public access, accepted ownership or remediation.
Separate Block Public Access reports, arbitrary supplied S3 findings and empty
nonpublic finding sets are outside this format. Independent capture authentication
and latest-checkpoint delivery remain unfinished.

Run `python -m unittest discover -s tests -p test_s3_policy_archive.py`.
Prepared with assistant support and synthetic inputs.
