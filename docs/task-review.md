# Review one proposed task without accepting ownership

The retained queue proposes teams and actions. It does not show that a team has
accepted work. This local workflow selects one exact finding after reproducing the
complete assessment, then checks a separately supplied review response against it.
It does not update the assessment or introduce an assignment state.

Try the standard-library exercise on Python 3.11+ and POSIX:

```bash
python -m engine.demo_task_review
```

Selected output:

```json
{
  "status": "task_review_exercise_passed",
  "supplied_decision": "needs_information",
  "total_finding_count": 1,
  "unreviewed_template": "rejected",
  "changed_original": "rejected",
  "assessment_unchanged": true,
  "team_consent_verified": false,
  "accepted_ownership": false,
  "remediation_performed": false
}
```

The exercise imports a synthetic saved osquery export, retains an assessment in
native SQLite, removes the discovery database, prepares a packet and reproduces a
labelled information request. It rejects the unfinished template and changed
original bytes. Files are temporary. No collector, service, ticket or cloud account
is contacted. Prepared with Codex assistance.

## Prepare an exact proposal for review

First complete the [retained inventory quickstart](inventory-commands.md). Select
a finding ID from your [private review CSV](assessment-review-table.md), or use
[asset investigation](asset-investigation.md) to inspect the supplied evidence.
Close/checkpoint the assessment database and retain its SHA-256 independently.
Choose a new output beneath an owned private directory:

```bash
python -m database.inventory_task_review prepare /private/assessment.sqlite \
  --export /private/original-osquery.json \
  --expected-database-sha256 REVIEWED_DATABASE_SHA256 \
  --as-of 2026-11-15 --finding EXACT_FINDING_ID \
  --output /private/task-packet.json
```

Use a review date on or after the retained assessment date. The example date is
fixed fixture context, not a recommendation to use an old date for actual work.
Placeholders reject. The new mode-0600 JSON contains the selected dated queue item,
its asset/finding/risk/routing/action references, total finding count, a digest of
the complete dated queue, original-export/database digests and an unfinished
`response_template`. All findings are reproduced before selection. Missing IDs and
unassessed assets cannot become tasks implicitly. The database stays unchanged.
Keep the packet private because supplied proposal details can be sensitive.

Retain the returned `packet_sha256` through your review process. To create a separate
private response without copying a nested object or editing its binding by hand:

```bash
python -m database.inventory_task_review prepare-response /private/assessment.sqlite \
  --export /private/original-osquery.json \
  --expected-database-sha256 REVIEWED_DATABASE_SHA256 \
  --as-of 2026-11-15 --finding EXACT_FINDING_ID \
  --packet /private/task-packet.json --expected-packet-sha256 REVIEWED_PACKET_SHA256 \
  --output /private/unfinished-response.json
```

The packet pin precedes parsing. The complete assessment and selected packet must
reproduce before a new mode-0600 response is written. Its packet digest, finding
and proposed team are filled from that reproduced selection. Decision stays
`not_reviewed`, with empty reviewer and note fields; verification still rejects it.
Success is `task_review_response_template_prepared` with `review_completed: false`.
The returned template digest identifies unfinished bytes, not a completed review.
No database, consent, assignment or journal changes. Existing output is preserved.
Prepared with Codex assistance.

Review the actual proposal before editing a private copy. Supply a bounded operational
`reviewer_ref`, select one decision below and write a nonblank note of at most
1024 characters. Preserve the version, review type, finding ID and proposed team.
Use no credentials or unnecessary personal information. `not_reviewed` and the
empty defaults deliberately cannot be verified as completed responses.

| Supplied decision | Meaning |
| --- | --- |
| `needs_information` | The reviewer requests more information about this exact proposal. |
| `decline_proposal` | The reviewer states that the proposal should not be adopted. |
| `accept_proposal` | The reviewer states acceptance of the selected resolved-team proposal. Unmatched or ambiguous routing rejects this value. |

These are supplied reviewer statements. In particular, `accept_proposal` is not
authenticated team consent or accepted ownership. A reviewer reference is not a
credential. This distinction remains explicit in every successful result.

## Reproduce the response against current evidence

Select the edited response's exact SHA-256 after review, then provide both pins:

```bash
python -m database.inventory_task_review verify-response /private/assessment.sqlite \
  --export /private/original-osquery.json \
  --expected-database-sha256 REVIEWED_DATABASE_SHA256 \
  --as-of 2026-11-15 --finding EXACT_FINDING_ID \
  --packet /private/task-packet.json --expected-packet-sha256 REVIEWED_PACKET_SHA256 \
  --response /private/task-response.json --expected-response-sha256 REVIEWED_RESPONSE_SHA256
```

Both file pins are checked before JSON parsing and assessment replay. The complete
packet must reproduce under the explicitly selected database, original export,
review date, finding and current model. Editing the packet and updating its pin
does not bypass reproduction. Extra/missing fields, duplicate JSON keys, nonfinite
JSON, changed teams and malformed references reject. Reviewer references use 3 to
64 letters, digits, dots, underscores or hyphens, starting with a letter or digit.

Success is `task_review_response_reproduced` with the supplied decision, both
digests and false consent/ownership/remediation flags. Stdout omits reviewer
references, notes, finding/asset IDs and file paths. Exit 0 means reproduction;
exit 2 gives a fixed diagnostic without exposing private details. Existing output
files are never replaced. Verification writes no response journal or assignment,
and modifies no database. Retain packet and response files privately yourself.

## Limits and next work

The packet is bounded to 4 MiB and the response to 16 KiB. Existing bounded
no-follow regular-file reads and closed SQLite snapshot checks apply. Trust parent
directories, local runtime and cooperative writers. Later changes can invalidate
the selected bytes. This is current-model replay, not historical execution proof,
trusted time, a sandbox or a hostile-writer guarantee.

An omitted response remains unreviewed. This basic workflow establishes no team
identity, role authorization, freshness, signature enrollment or durable acceptance
history. For a separate scoped key check, use [task authority](task-authority.md).
That workflow reproduces the same evidence under an independently selected team/key
grant and explicit validity window. It still does not authenticate a human, establish
team consent or retain accepted ownership. Durable revision history remains next
before any dispatch or ownership-state change.

```bash
python -m unittest tests.test_inventory_task_review -v
```
