# Preview a change to ownership routing

A retained assessment records the ownership proposals made with the directory
in force at the time. Before replacing a rule, check which existing findings
would get a different proposal with the candidate directory. The preview first
reproduces the assessment against its original saved export. It holds the reviewed
tags fixed and compares the resolution from each directory.

## Try four reproduced outcomes

Run `python -m engine.demo_routing_review` with the standard library on POSIX.
It retains one synthetic osquery assessment, then compares four separate
directory pairs against it. Expect `routing_review_exercise_passed`, four
reproduced reports and four rejected edits with new matching digests.
The same-status case changes teams without changing the resolved status.
No-matching-rule stays unresolved; a tied strongest rule stays ambiguous.
These are separate comparisons, not a combined chronological history.
The exercise then retains two distinct asset findings in a second assessment.
One proposal changes the first asset's team; another introduces ambiguity for
the second asset. The ordinary table has row references `[1, 2]`, while
`--ambiguity-first` yields `[2, 1]`. References continue to point into the
same reproduced report, so ranking never changes evidence identity.
Temporary evidence is discarded and no owner is accepted. Prepared with
assistant support.

## Try it locally

Run these commands from the repository root on POSIX with Python 3.11 or later.
They create synthetic evidence in a private temporary directory. The pins below
come from files this example just created or selected. For received evidence,
use values retained through an independent trusted channel.

```bash
work=$(mktemp -d)
original=examples/osquery-system-info-expanded.json
python -m engine inventory import "$original" --scope synthetic \
  --observed-at 2026-10-23T00:00:00Z --output "$work/discovery.sqlite"
python -m engine inventory assess "$work/discovery.sqlite" \
  examples/inventory-findings.jsonl --directory examples/ownership-directory.json \
  --export "$original" --as-of 2026-10-23 --assessed-at 2026-10-23T01:00:00Z \
  --output "$work/assessment.sqlite"
python - "$work/candidate.json" <<'PYTHON'
import json
from pathlib import Path
import sys

directory = json.loads(Path("examples/ownership-directory.json").read_text())
for rule in directory["rules"]:
    if rule["rule_id"] == "production-cloud-platform":
        rule["team_id"] = "application-security"
Path(sys.argv[1]).write_text(json.dumps(directory), encoding="utf-8")
PYTHON
digest() {
  python -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"
}
python -m engine inventory routing-preview "$work/assessment.sqlite" \
  --export "$original" --candidate "$work/candidate.json" \
  --expected-database-sha256 "$(digest "$work/assessment.sqlite")" \
  --expected-export-sha256 "$(digest "$original")" \
  --expected-candidate-sha256 "$(digest "$work/candidate.json")" \
  --output "$work/preview.json"
```

Expect `routing_preview_written`, one changed finding, zero unchanged findings and
the SHA-256 of the private report. Open `"$work/preview.json"` locally. Its one
change proposes moving `synthetic-checkout-review` from `cloud-platform` to
`application-security`. The second inventory asset has no supplied finding, so
it is outside both counts. Keep the temporary directory for the replay below.

## Read the difference

The report records the pinned input digests, the assessment replay result, the
retained review date and before/after resolutions for changed findings. A change
can be a different team, a match becoming ambiguous or unmatched, or changed
winning rules or candidate teams. Display names alone do not change a resolution.
The original assessment and candidate remain unchanged. Risk and priorities
are not recalculated. The preview never accepts ownership or dispatches work.

The assessment must be a closed SQLite file without active WAL or journal sidecars.
Use trusted parent directories and a new output path. Inputs are local and
bounded. The output is published at mode 0600 without replacing any existing
file. Stdout reports counts and a digest only. The private JSON contains finding,
asset, rule and team identifiers, so keep it outside Git. Exact byte pins and
current model replay do not authenticate the caller's tags or the candidate policy.

## Verify a received preview

Keep the trusted input pins and the expected report digest separately from the
received files. The receiver needs the exact three inputs and the report. In this
synthetic walkthrough only, use the digests of the files created above:

```bash
python -m engine inventory verify-routing-preview "$work/preview.json" "$work/assessment.sqlite" \
  --export "$original" --candidate "$work/candidate.json" \
  --expected-database-sha256 "$(digest "$work/assessment.sqlite")" \
  --expected-export-sha256 "$(digest "$original")" \
  --expected-candidate-sha256 "$(digest "$work/candidate.json")" \
  --expected-report-sha256 "$(digest "$work/preview.json")"
```

Expect `routing_preview_reproduced` with the same changed and unchanged counts.
Replay compares the complete generated JSON bytes against the received file. A
reformatted copy or edited result fails, even with a new report pin. The file
must be a regular file, not a symlink, and be no larger than 32 MiB. Verification
does not write an output or change any input. The pin and replay do not establish
who produced the report. Keep the temporary directory if you want to compare proposals below.

## Compare two proposals on the same findings

Comparing two separate previews requires joining findings and interpreting
missing rows. Use `routing-compare` to evaluate both policies in one replay.
The report includes the retained resolution alongside each differing pair.

In the same terminal, create a left proposal that adds a competing rule for the
synthetic checkout finding. The previous candidate file is the right proposal:

```bash
python - "$work/left.json" <<'PYTHON'
import json
from pathlib import Path
import sys

directory = json.loads(Path("examples/ownership-directory.json").read_text())
rule = next(rule for rule in directory["rules"] if rule["rule_id"] == "production-cloud-platform")
directory["rules"].append(dict(rule, rule_id="proposed-tie", team_id="application-security"))
Path(sys.argv[1]).write_text(json.dumps(directory), encoding="utf-8")
PYTHON
python -m engine inventory routing-compare "$work/assessment.sqlite" \
  --export "$original" --left "$work/left.json" --right "$work/candidate.json" \
  --expected-database-sha256 "$(digest "$work/assessment.sqlite")" \
  --expected-export-sha256 "$(digest "$original")" \
  --expected-left-sha256 "$(digest "$work/left.json")" \
  --expected-right-sha256 "$(digest "$work/candidate.json")" \
  --output "$work/compare.json"
```

Expect `routing_comparison_written` with one differing finding, no matching
findings and `{"ambiguous_to_resolved": 1}` in the transition counts. The right
proposal selects Application Security; the left proposal leaves the finding
ambiguous. The retained proposal is still Cloud Platform. Labels like
`resolved_to_resolved` can also appear if the team or matching rules differ.
A finding is counted as matching when its two complete resolutions agree,
even when the candidate files have different bytes.

Use independently retained SHA-256 values for real inputs. The new private
output cannot overwrite existing evidence. Stdout omits identifiers and paths.
This comparison does not choose either proposal, recalculate risk, or update
accepted ownership. The report is private and should stay outside Git. Remove
the synthetic temporary directory after the recipient example below.

### Replay the comparison as a recipient

Use the independently retained report digest and the same ordered left and right
inputs, with their trusted pins. In the synthetic terminal above:

```bash
python -m engine inventory verify-routing-compare "$work/compare.json" "$work/assessment.sqlite" \
  --export "$original" --left "$work/left.json" --right "$work/candidate.json" \
  --expected-database-sha256 "$(digest "$work/assessment.sqlite")" \
  --expected-export-sha256 "$(digest "$original")" \
  --expected-left-sha256 "$(digest "$work/left.json")" \
  --expected-right-sha256 "$(digest "$work/candidate.json")" \
  --expected-report-sha256 "$(digest "$work/compare.json")"
```

Expect `routing_comparison_reproduced` with the original counts and digest.
The recipient regenerates the entire report and compares exact bytes, with no
output writes. Reformatting, reversing left and right, or editing a count
cannot reproduce the report. Use a regular private report file, up to 32 MiB.
Replay establishes current-model consistency, not source or reviewer identity
or accepted ownership.

### Review a minimized comparison table

Add `--table-output "$work/compare.csv"` to the recipient command above before
removing the temporary directory. The new private file is written only after
exact report replay. For the synthetic case:

```csv
comparison_row,retained_status,left_status,right_status,selected_team_changed,matched_rules_changed,candidate_teams_changed
1,resolved,ambiguous,resolved,true,true,true
```

The first column is the one-based position in the private report's
`differences` list. It is not an asset or finding ID. The CSV shows status
and whether values changed without exposing team, rule, asset or finding names.
For a handoff focused on ambiguity, add `--ambiguity-first` alongside
`--table-output`. Treating the left directory as the earlier proposal, the
order is newly ambiguous on the right, ambiguous on both sides, ambiguity
removed on the right, then all other differences. Rows in each group keep
their original order. The `comparison_row` still locates the original row in
the reproduced report; it is not the CSV line number. This is a review order,
not a severity score. It does not include matching rows or accept a proposal.

A header-only table means the two proposals agreed on all reproduced findings.
Stdout reports `routing_comparison_table_written` and the exact table digest.
Output needs a new private path. The table itself is not an approval or a
replacement for the full report.

Prepared with assistant support.
