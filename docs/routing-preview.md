# Preview a change to ownership routing

A retained assessment records the ownership proposals made with the directory
in force at the time. Before replacing a rule, check which existing findings
would get a different proposal with the candidate directory. The preview first
reproduces the assessment against its original saved export. It holds the reviewed
tags fixed and compares the resolution from each directory.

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
who produced the report. Remove the temporary directory from the walkthrough
after review.

Prepared with assistant support.
