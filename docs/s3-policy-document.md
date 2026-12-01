# Review a saved S3 bucket policy

The existing `s3-policy` workflow consumes a saved `PolicyStatus.IsPublic` response.
It does not inspect a policy document. `s3-document` adds a separate statement
inventory, bound to one bucket in an exact saved listing and supplied capture context.
It needs Python 3.11 or newer on POSIX. No dependencies, AWS client, credentials,
network, policy changes or paid resources are used.

```bash
python -m engine demo s3-document
```

Selected output:

```json
{
  "status": "s3_policy_document_exercise_passed",
  "statement_count": 3,
  "wildcard_principal_allow_records": [1, 2],
  "deny_records": [3],
  "manual_review_records": [2, 3],
  "changed_report": "rejected",
  "authorization_evaluated": false,
  "effective_exposure_verified": false
}
```

The exercise calls the actual create and verify parsers, retains a private report,
replays the complete result and rejects a changed report even with its new hash.
Temporary files are removed. Fixtures are synthetic; dates are fixed claims.

## Retain a review

Run this Bash recipe from the repository root. `mktemp` creates a private temporary
directory. Keep real evidence outside Git and inspect the selected input hashes
through an independent trusted channel before relying on another party's files.
Computing all hashes beside untrusted inputs does not authenticate their origin.

```bash
review_dir=$(mktemp -d)
listing=examples/s3-list-buckets.json
document=examples/s3-policy-document.json
context=examples/s3-document-context.json
listing_pin=$(sha256sum "$listing" | cut -d ' ' -f 1)
document_pin=$(sha256sum "$document" | cut -d ' ' -f 1)
context_pin=$(sha256sum "$context" | cut -d ' ' -f 1)
common=("$listing" "$document" "$context" --scope synthetic
  --expected-listing-sha256 "$listing_pin"
  --expected-document-sha256 "$document_pin"
  --expected-context-sha256 "$context_pin")
python -m engine s3-document create "${common[@]}" --output "$review_dir/review.json"
report_pin=$(sha256sum "$review_dir/review.json" | cut -d ' ' -f 1)
python -m engine s3-document verify "${common[@]}" --report "$review_dir/review.json" \
  --expected-report-sha256 "$report_pin"
python -m json.tool "$review_dir/review.json"
```

Creation reports `s3_policy_document_created`; replay reports
`s3_policy_document_reproduced` with three statements. The retained report is mode
0600 and an existing output is never replaced. Remove the temporary directory when
finished with `rm -r -- "$review_dir"`. CLI summaries omit policy text; the report
contains the supplied statements and may be sensitive. Do not commit real evidence.

Inputs are bounded no-follow regular files: listing 4 MiB, direct document 20 KiB,
context 4 KiB. Reports are bounded to 128 KiB. Context has exactly the fields shown
in [the fixture](../examples/s3-document-context.json); scope and account are supplied,
the capture instant must be timezone-aware, and the bucket must occur in the listing.
The document is the direct JSON policy, not the `get-bucket-policy` CLI envelope
whose `Policy` member is an encoded JSON string. Decode that envelope separately
and pin the resulting bytes if that is your input format. No such conversion is
silently performed here.

## How to read the report

Statements retain their original parsed content and one-based `statement_record`
position. A single Statement object and an array of 1 to 128 statements are accepted.
The exact original document bytes, listing bytes, context bytes and current model
are hash-bound. `listing_reference` identifies the original bucket array row.
Formatting changes to an original invalidate the retained binding. Verification
recomputes the entire report under current code, not just a selected summary.

The queue selects literal `Effect: Allow` with `Principal: "*"` or an `AWS` principal
containing the exact `"*"` string. It keeps candidates even when a Condition or Deny
is present. A narrow principal does not mean the policy is safe. Resource relations
describe text: selected bucket ARN, an expression under its object prefix, a different
literal, `*`, or a pattern requiring manual review. These labels do not establish
action applicability, wildcard expansion, object existence or access.

Each statement requires a literal Allow/Deny and exactly one of each
Principal/NotPrincipal, Action/NotAction and Resource/NotResource pair. Strings and
arrays are bounded; duplicate JSON keys and nonfinite values reject. Negated elements,
conditions, resource variables/patterns and unknown statement fields remain in the
manual queue with their original content. A condition must be a nonempty object;
its operators, keys and values are not semantically validated. IAM validity and
policy-language completeness are not asserted, including for accepted documents.
The supported top-level fields are Statement, optional Version and optional Id.

No policy simulation is attempted. Request context, explicit deny precedence,
identity/session/organization policies, Block Public Access, ACLs, access points,
service-specific semantics, capture truth and collection completeness remain outside
this review. No IsPublic value, effective exposure, score or remediation conclusion
is inferred. Existing status/access/assessment interfaces remain separate. Trusted
local code, private ancestor directories and cooperative writers are required;
there is no historical model dispatch, signature authentication or power-loss guarantee.

## Design evidence and next work

AWS documents [single and array Statement forms](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_statement.html),
[wildcard principals](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html),
[request-dependent conditions](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html)
and [mutually exclusive element pairs](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html).
These references support the structural inventory. This tool is not IAM Access
Analyzer and does not reproduce its public-policy classification.

The useful distinction is a review candidate versus an authorization decision.
The separate [combined capture case](s3-capture-case.md) now binds document, status
and access-control views under explicit capture windows while retaining manual
attention states. It does not select one view as authoritative. Next: independently
authenticate the capture context without treating signatures as proof of collection
truth. This implementation and its fixtures were prepared with assistant support.
