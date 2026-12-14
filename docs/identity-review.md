# Review supplied host identity claims

A hostname lookup can return one retained asset even when two osquery rows supply
that FQDN with different UUIDs. Existing correlation joins shared FQDN claims.
The new read-only review exposes those claims and their original rows without
changing asset IDs or invalidating existing assessment model bindings.

## Run the complete example

On POSIX, from the repository root with Python 3.11 or newer:

```bash
python -m engine inventory identity-review demo
```

No dependencies, services, credentials or network access are needed. The fixed
[synthetic export](../examples/osquery-system-info-identity-review.json) contains
four rows: an assessed checkout host, two shared-FQDN claims with different UUIDs,
and a short hostname. The exercise imports native SQLite evidence, retains one
finding, removes the discovery database, then verifies and exports the review.
All temporary evidence is discarded. Selected aggregate output:

```json
{
  "status": "identity_review_exercise_passed",
  "linked_row_count": 4,
  "fqdn_group_count": 2,
  "multiple_uuid_group_count": 1,
  "short_hostname_not_compared_count": 1,
  "assessment_status": "assessment_reproduced",
  "model_status": "bound_current_model",
  "changed_export": "rejected",
  "correlation_changed": false,
  "source_identity_verified": false
}
```

The shared group has one retained asset ID and references original rows 2 and 3.
This demonstrates the current model's behavior, not two verified physical hosts.

## Review retained evidence

Follow the [inventory quickstart](inventory-commands.md) to import and assess an
owned, authorized or synthetic osquery export. Keep the closed assessment and exact
original export outside Git. Select its SHA256 from your independently retained
handoff, then write to a new output path:

```bash
python -m engine inventory identity-review create /private/assessment.sqlite \
  --export /private/original-system-info.json \
  --expected-database-sha256 "$ASSESSMENT_SHA256" \
  --output /private/identity-review.json
```

The pin is checked before SQL. The complete assessment, including other assets'
findings and plans, must reproduce under the bound current model before grouping.
Only osquery system_info receipts are supported. S3 evidence fails explicitly.
Stdout contains counts and the output digest. The JSON file contains sensitive
hostnames, UUID claims, retained asset/observation IDs and source row references.
It is created with mode 0600, refuses existing files and symlinks, and is limited
to 8 MiB without truncation. The existing 4 MiB/10,000-row source and 16 MiB closed
database limits also apply. Active WAL/journal evidence is rejected. These are
cooperative closed local evidence tools, not a hostile-database sandbox or backup.

## Read the result

`fqdn_groups` uses the importer's normalized supplied hostname. Each group includes
all linked observations, distinct UUID count, retained asset IDs and one of:

- `multiple_uuid_claims`: review why different supplied UUIDs share this FQDN.
- `single_uuid_claim`: one supplied UUID in this export, not an identity guarantee.

`not_compared` retains every single-label hostname with
`short_hostname_not_compared`. Such labels are not classified as safe or clean.
Every input row must link exactly once to a verified retained observation.
`original_row` is a one-based JSON array position. `parsed_row_sha256` hashes the
parsed row rendered as sorted-key, compact, ASCII JSON. It is not a byte offset or
an authentication signature. Raw spelling and case remain in the original export.

Reinstallation, UUID rotation and shared labels can explain multiple claims. The
review cannot distinguish those explanations from incorrect supplied data. It does
not split assets, authenticate a collector, establish physical identity, add
findings, accept ownership, change risk scores or perform remediation. Use the
[exact-ID investigation page](asset-investigation.md) to inspect retained evidence
and reconcile claims with an authorized source before changing a future model.
This reader leaves both existing osquery and S3 assessment contracts unchanged.

To retain an explicit supplied response to these exact groups, use the
[response workflow](identity-responses.md). It preserves every original claim and
keeps omitted groups awaiting response without changing correlation.
