# Retain a response to exact original identity claims

The [identity review](identity-review.md) exposes multiple supplied UUIDs sharing a
normalized FQDN, including when correlation retains them in one asset. This separate
workflow records a supplied reviewer hypothesis against the complete original-row
group. It does not change correlation or declare the identity question resolved.

## Run the complete example

From the root on POSIX with Python 3.11 or newer:

```bash
python -m engine inventory identity-responses demo
```

No installation, account or network service is needed. Native SQLite retains the
fixed four-row synthetic inventory and one supplied finding. After removing the
discovery database, the exercise records a synthetic request for recollection,
reproduces the complete response report and rejects a partial original-row group.
Selected output:

```json
{
  "status": "identity_response_exercise_passed",
  "responded_group_count": 1,
  "omitted_group_state": "awaiting_response",
  "partial_group": "rejected",
  "native_sqlite": true,
  "correlation_changed": false,
  "reviewer_identity_verified": false,
  "automatic_action": false
}
```

## Prepare, annotate and reproduce

Start with the [retained inventory quickstart](inventory-commands.md), your closed
osquery assessment and exact saved export. Select the assessment pin independently
from the handoff. Keep all evidence and review notes outside Git in private paths:

```bash
python -m engine inventory identity-responses prepare /private/assessment.sqlite \
  --export /private/system-info.json --expected-database-sha256 "$ASSESSMENT_SHA256" \
  --output /private/responses-template.json
```

The template binds the complete current identity review, original export bytes and
database bytes. It lists every multiple-UUID FQDN group and its complete ordered
`original_rows`. That review digest is canonical compact sorted-key ASCII JSON,
not the digest of a separately pretty-printed identity report.

Edit a private copy. Keep its binding fields and each selected group's hostname and
ordered row list unchanged. Supply an opaque `reviewer_ref` of 3 to 64 ASCII label
characters, a nonblank `note` up to 2,048 characters and one disposition:

| Disposition | Meaning |
| --- | --- |
| `unresolved` | Reviewer has no supported explanation yet |
| `possible_uuid_rotation` | Supplied hypothesis, not a verified reinstall or rotation |
| `possible_shared_label` | Supplied hypothesis, not proof of separate physical hosts |
| `request_recollection` | Request new authorized source evidence before proposing a change |

No disposition accepts ownership, resolves the condition or proves a physical host.
An untouched blank template is not a completed response. Remove any response entry
you have not reviewed: its original group remains `awaiting_response` in the report.
Partial row lists, duplicate groups and unknown/resolved dispositions reject.

Independently select the exact edited response file's SHA256, then retain a new report:

```bash
python -m engine inventory identity-responses create /private/assessment.sqlite \
  --export /private/system-info.json --expected-database-sha256 "$ASSESSMENT_SHA256" \
  --responses /private/responses.json --expected-response-sha256 "$RESPONSE_SHA256" \
  --output /private/response-review.json
```

Expect `identity_response_review_created` with responded/awaiting counts and a report
pin. The report retains the whole identity review, including singleton FQDN and
short-hostname states. A recipient repeats the command with `verify` and the
independently retained `--expected-report-sha256 "$REPORT_SHA256"`. It reconstructs
all source decisions and compares every report byte. A repinned edited report does
not reproduce. There is no historical model dispatch or automatic migration.

The response input is capped at 1 MiB and report at 12 MiB. Existing osquery/database
bounds and closed-file requirements remain. Outputs are new exclusive mode-0600
files; size failures never truncate, and symlink input/output replacements reject.
CLI output omits hostnames, reviewer labels and notes. Keep the private report and
responses confidential: this is not anonymity or secret detection for free text.

Reviewer labels and explanations are unauthenticated supplied claims. The workflow
opens no external corroboration, performs no source recollection, and changes no
asset IDs, findings, risk, ownership or remediation. Both existing osquery and S3
assessment model contracts remain unchanged; this diagnostic supports osquery only.

Next: independently enroll a reviewer key and bind authorized responses to exact
review revisions before making any stronger attribution claim.

For scoped key attribution, use the separate [enrolled response workflow](enrolled-identity-responses.md).
The unsigned response format and its unresolved identity states remain unchanged.
