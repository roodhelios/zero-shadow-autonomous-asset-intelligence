# Review saved S3 views together

The saved document, policy-status and Block Public Access tools answer different
questions. Reviewing each separately does not establish that their capture claims
refer to one window. The existing document fixture is dated November 30 while the
status/control fixture is dated November 24; both individual reviews legitimately
pass. This combined workflow requires one independently selected identity/window
and keeps the complete original views without changing their findings.

Python 3.11+ on POSIX, no dependencies, accounts or AWS calls:

```bash
python -m engine demo s3-case
```

Selected actual demo output:

```json
{
  "status": "s3_capture_case_exercise_passed",
  "asset_count": 2,
  "finding_count": 1,
  "statement_count": 3,
  "view_pair": "candidates_with_public_status",
  "assessment_input_verified": true,
  "cross_window_document": "rejected",
  "findings_suppressed": 0,
  "semantic_consistency_verified": false,
  "effective_exposure_verified": false
}
```

The demo calls actual fixture/create/verify parsers, imports the listing into native
SQLite, retains the unchanged policy-derived finding and verifies that assessment.
It then rejects a separately re-pinned out-of-window document. Files are temporary.
The fixture command copies the existing synthetic examples and explicitly changes
only the copied document context to November 24 at 00:01:30Z. It does not alter the
bundled files or imply that any real collection occurred.

## Retain a complete fixture case

From the repository root, use this Bash recipe:

```bash
review_root=$(mktemp -d)
python -m engine s3-case fixture --directory "$review_root/inputs"
selection="$review_root/inputs/selection.json"
selection_pin=$(sha256sum "$selection" | cut -d ' ' -f 1)
python -m engine s3-case create "$selection" --scope synthetic \
  --expected-selection-sha256 "$selection_pin" --output "$review_root/case.json"
report_pin=$(sha256sum "$review_root/case.json" | cut -d ' ' -f 1)
python -m engine s3-case verify "$selection" "$review_root/case.json" --scope synthetic \
  --expected-selection-sha256 "$selection_pin" --expected-report-sha256 "$report_pin"
```

Expect `s3_capture_case_fixture_created`, `s3_capture_case_created` and
`s3_capture_case_reproduced`. The new input directory is 0700; all nine input files
and the retained report are 0600. Existing paths are never replaced. The case verifier
reproduces the complete case; the optional assessment path below also checks its
selected native database. Remove this fixture when finished with
`rm -r -- "$review_root"`. Keep real originals and reports outside Git.

## Retain the reviewed assessment in SQLite

The `assess` command makes the native assessment path available for retained cases,
without writing a custom Python driver. First run the fixture/create recipe above.
Independently select and pin your ownership directory, then run:

```bash
owners=examples/ownership-directory.json
owners_pin=$(sha256sum "$owners" | cut -d ' ' -f 1)
python -m engine s3-case assess "$selection" --scope synthetic \
  --expected-selection-sha256 "$selection_pin" --directory "$owners" \
  --expected-directory-sha256 "$owners_pin" --as-of 2026-11-24 \
  --assessed-at 2026-11-24T01:00:00Z --output "$review_root/assessment.sqlite"
assessment_pin=$(sha256sum "$review_root/assessment.sqlite" | cut -d ' ' -f 1)
python -m engine s3-case verify "$selection" "$review_root/case.json" --scope synthetic \
  --expected-selection-sha256 "$selection_pin" --expected-report-sha256 "$report_pin" \
  --assessment "$review_root/assessment.sqlite" --expected-assessment-sha256 "$assessment_pin"
```

Expect `s3_capture_case_assessment_stored`, two assets and one unchanged finding,
then `s3_capture_case_reproduced` with `assessment_input_verified: true`. The new
database is mode 0600. All eight originals are checked before assessment. A temporary
discovery import uses the selected window start as its claimed observation time.
The explicit assessment timestamp must not precede the window end. Native assessment
retention and current-model replay both pass before exclusive database publication.
Existing outputs are preserved. This path was added with assistant support.

The database retains native inventory/assessment inputs, ownership decisions and
plans; it is not an archive of the eight originals or the combined case report.
Keep those files and their independent pins. Verification snapshots the closed
database, checks its independent pin before SQLite reads, reproduces its current
model and requires its exact findings to match the reproduced case. Database
sidecars reject. The ownership input is bounded to 256 KiB and the database to
16 MiB. The database pin selects exact recorded ownership/date inputs; it does not
authenticate an owner or establish source truth. A case with no supplied policy
finding cannot create this first assessment. Differing document/control views
remain in the case report and do not suppress or manufacture findings. No changes
are applied to an asset, and no tickets or AWS requests are sent.

## Select authorized saved inputs

For your own private case, supply these exact eight filenames beside selection.json:

| Selection key | Fixed filename | Existing contract |
| --- | --- | --- |
| `listing` | `s3-list-buckets.json` | [Saved listing](s3-inventory.md) |
| `policy` | `s3-policy-status.json` | [Policy status](s3-policy-evidence.md) |
| `context` | `s3-policy-review.json` | Policy capture identity and explicit scoring facts |
| `bucket_controls` | `s3-bucket-controls.json` | [Bucket controls](s3-access-controls.md) |
| `account_controls` | `s3-account-controls.json` | Account controls or explicit unknown response |
| `control_context` | `s3-control-context.json` | Control identity, capture times and local bounds |
| `document` | `s3-policy-document.json` | [Direct policy JSON](s3-policy-document.md), not an encoded CLI envelope |
| `document_context` | `s3-document-context.json` | Document capture identity and time |

The exact selection fields are `schema_version: 1`, `scope`, `window_start`,
`window_end`, `maximum_skew_seconds` and `input_sha256`. The last field maps exactly
the eight keys above to lowercase SHA-256 strings. Filenames are code constants;
the selection cannot supply paths. Obtain the selection's pin independently, not
from an untrusted sender's matching set of files. The fixture is a runnable shape,
not an authority for your scope, window, timestamps, scoring or data provenance.

Use `owned` or `authorized` only for data you may review. All originals must match
their selection pins before either component review parses them. Each input keeps
its existing byte limit. Selection is bounded to 8 KiB; reports to 256 KiB. Final
symlinks, FIFOs and nonregular inputs reject. Trust private ancestors and cooperative
writers. Ordinary failed fixture publication cleans new known files; directory
publication is not atomic and interruption can leave partial output.

The account and bucket must agree across views. Status, document and both control
capture claims must all be inside the inclusive selected window and within its
maximum skew, independently of the control context's own bounds. Window duration
is at most one day; skew is an integer from 0 to 86,400 seconds. Timestamps require
full date/time, seconds, an explicit numeric offset or Z, and at most six fractional
digits. Comparisons use exact datetime differences. This validates supplied time
claims; it does not synchronize or authenticate clocks.

## Export dated queues from the complete case

After `assess`, keep the eight originals, selection pin and assessment pin. A
queue export now checks all selected views and the exact retained finding input
before calling the existing dated planner against a private captured database:

```sh
python3 -m engine.discovery.s3_capture_case queues private/selection.json \
  --scope synthetic --expected-selection-sha256 "$SELECTION_SHA256" \
  --assessment private/assessment.sqlite --expected-assessment-sha256 "$ASSESSMENT_SHA256" \
  --as-of 2026-11-30 --output private/queues.json
python3 -m engine.discovery.s3_capture_case verify-queues private/selection.json \
  private/queues.json --expected-report-sha256 "$QUEUE_SHA256" \
  --scope synthetic --expected-selection-sha256 "$SELECTION_SHA256" \
  --assessment private/assessment.sqlite --expected-assessment-sha256 "$ASSESSMENT_SHA256" \
  --as-of 2026-11-30
```

Use the exported `report_sha256` as `QUEUE_SHA256` through an independent trusted
channel. `python3 -S -m engine demo s3-case` exercises both commands with temporary
synthetic inputs: one assigned item, zero changed priorities and successful replay.
No original ownership-directory or discovery-database path is needed after assessment.

The private, exclusively created report includes the complete case, its assessment
verification and native dated queues. It is bounded to 32 MiB. Replay compares every
field under the current model; a repinned edit is insufficient. The assessment is
bounded to 16 MiB, captured once after pin validation, and rejected with SQLite
sidecars. Dates must be canonical and cannot precede the retained baseline. Trust
private ancestors and cooperative writers. Claims remain unauthenticated, and
queue assignment does not mean accepted ownership, an opened ticket or remediation.

## Keep differing views visible

The report retains both complete component reports. `view_pair` describes the
presence/absence of syntactic wildcard-principal Allow candidates beside the saved
public/nonpublic status. When those views differ, `manual_attention` retains the
candidate statement positions. This is not a confirmed contradiction, policy
simulation or effective-access finding. Conditions, denies, unknown control fields
and all previously reviewed scoring facts remain untouched. A nonpublic status
with wildcard candidates does not generate a new finding; a public status without
candidates does not suppress the existing finding.

AWS describes [policy status](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html)
separately from [public-access controls](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PublicAccessBlockConfiguration.html).
For example, BlockPublicPolicy affects policy writes and does not neutralize an
existing bucket policy. Neither that control nor this syntactic inventory supplies
an independent effective-access decision. ACLs, organization/access-point controls,
propagation, collection truth and current state remain outside this review.

Reproduction checks exact originals, selection bytes and every report field under
the current model. It is unsigned and supports no historical model dispatch or
global freshness guarantee. No IAM execution, score change, remediation or service
call occurs. Next: independently authenticate capture-context enrollment and policy
freshness without claiming a signature proves collection truth. Prepared with assistant support.
