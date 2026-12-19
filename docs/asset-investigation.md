# Trace one retained asset

The review CSV is useful for sorting work. It does not contain the original asset
observations or complete finding evidence. `inventory investigate` joins those
records with retained plans and dated proposed work in one private HTML page.
It verifies the complete assessment against the original saved export and current
model before selecting an exact asset ID. It never selects by hostname or row order.

## Run a complete local example

From the repository root on POSIX with Python 3.11 or newer, no packages, accounts
or services are needed. These dates, identifiers and claims are synthetic:

```bash
review_dir=$(mktemp -d)
python -m engine inventory import examples/osquery-system-info-expanded.json \
  --scope synthetic --observed-at 2026-10-23T00:00:00Z \
  --output "$review_dir/discovery.sqlite"
python -m engine inventory assess "$review_dir/discovery.sqlite" \
  examples/inventory-findings.jsonl --directory examples/ownership-directory.json \
  --export examples/osquery-system-info-expanded.json \
  --as-of 2026-10-23 --assessed-at 2026-10-23T01:00:00Z \
  --output "$review_dir/assessed.sqlite"
assessment_pin=$(python - "$review_dir/assessed.sqlite" <<'PY'
import hashlib, sys
from pathlib import Path
print(hashlib.sha256(Path(sys.argv[1]).read_bytes()).hexdigest())
PY
)
python -m engine inventory investigate "$review_dir/assessed.sqlite" \
  --export examples/osquery-system-info-expanded.json \
  --expected-database-sha256 "$assessment_pin" \
  --asset-id asset-752c9c1b37e66798 --as-of 2026-11-15 \
  --output "$review_dir/checkout.html"
```

Expect `asset_investigation_exported`, `finding_count: 1`, `observation_count: 1`
and `unassessed: false`. The command prints counts and an output digest, not asset
identifiers, source payloads or private paths. Open the local `checkout.html` in a
browser yourself. No web server, scripts, external styles, remote images or outbound links
are included. Expand the evidence sections to inspect the exact retained records.

The page shows the selected identity, its osquery source row, the supplied
`synthetic-checkout-review` finding, score 75, P0 and proposed `cloud-platform`
routing. The retained October 23 plan was not overdue. At the November 15 review,
it is overdue and proposes escalation. This is a date-driven planning change,
not new discovery or proof of accepted work. Risk and routing explanations remain
visible with the original evidence. Other assets are omitted from this page.

For your own authorized inputs, independently retain the database pin when the
assessment is selected. Computing a pin from an untrusted file does not authenticate
it. Obtain the exact asset ID from the verified inventory or review CSV, select the
review date explicitly and use a new output name. Saved S3 identity assessments use
the same command with their original listing bytes. This command does not verify a
complete S3 capture-case directory or infer effective public access. Use the
[case-table workflow](s3-case-directory.md#export-a-sortable-case-review-table)
when the complete combined case is your selected evidence boundary.

The temporary `python -m engine demo inventory` exercise also creates and checks an
investigation before discarding its private files. Its aggregate output includes
`investigation_findings: 1` and `investigation_observations: 1`.

If only a retained hostname is known, [candidate lookup](asset-lookup.md) returns
candidate exact IDs after full assessment replay. Inspect their evidence and still
pass an explicit `--asset-id` to investigation. Lookup makes no automatic choice.
For a source-record match, copy the chosen candidate's `asset_id` and one of its
`matched_observation_ids`. Add `--observation-id "$observation_id"` to the command
above, use the chosen asset ID and write to a new file. The selected observation
opens by default and the Source observations section links directly to it. The
other observations, findings and dated plans remain in the same report. Passing
a raw source-record ID or an observation from a different asset fails before
publishing a page. The stdout summary still contains only aggregate metadata.

To follow a finding from the [dated review table](assessment-review-table.md),
use its retained asset and finding IDs, with the same review date, original and
trusted assessment pin. For the synthetic checkout example, add
`--finding-id synthetic-checkout-review` and choose a new output name. The
page links to that finding and opens its supplied evidence, while retaining the
other findings, original observations and dated work. A finding belonging to a
different asset is refused. Choose one focus per report: `--finding-id` or
`--observation-id`. Neither focus changes priorities or makes a decision.

In each finding, the visible routing explanation names the retained candidate
teams and matched rule IDs. An ambiguous result lists the tied candidates
without proposing a team. An unmatched result lists no candidates and explains
that no rule matched. These are tag-based proposals, not team acceptance.

## Failure and trust boundaries

- An absent exact selection fails. A retained asset without supplied findings gets
  an explicit unassessed page, not another asset's findings or a clean verdict.
- Wrong pins, changed original bytes, incompatible model bindings, altered retained
  decisions, an earlier review date or active database sidecars fail before output.
  One bounded closed-file snapshot supplies all downstream reads. Stop cooperative
  writers first; this is not a live database backup or hostile-file sandbox.
- Output is bounded to 32 MiB and published as a new mode-0600 file. Existing files,
  hard links and symlinks are preserved. There is no overwrite option. Trusted output
  ancestors, private temp storage and enough disk space remain required.
- Supplied strings are HTML-escaped text, with JSON escapes for controls and
  non-ASCII direction markers. A restrictive content policy blocks active resources.
  Parser tests check markup isolation; cross-browser visual behavior is not measured.
- The page contains sensitive identifiers, observations and evidence. Keep it outside
  Git and share only through an authorized private channel. It is an unsigned display
  artifact, not an authenticated review, an approval, a ticket or remediation evidence.
  Rebuild from independently selected inputs to check it; no standalone HTML verifier
  or historical model dispatch is implemented.

Prepared with assistant support. Native SQLite, deterministic fixture and HTML
parser tests run with:

```bash
python -m unittest tests.test_inventory_investigation tests.test_demo_inventory \
  tests.test_inventory_commands tests.test_assessment_queue_export
```

Next: choose a concrete reviewer decision and its independently authenticated identity
before adding any task acceptance or automated action to this investigation view.
