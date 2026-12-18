# Find candidate IDs from a retained hostname or source record

Investigation requires an exact asset ID. A supplied hostname is not that identity.
This read-only lookup bridges a known retained label to candidate IDs without
selecting an asset, changing correlation or accepting work. Prepared with Codex assistance.

## Run the local workflow

Use the [retained inventory quickstart](inventory-commands.md) to create
`assessment.sqlite` in a private `review_dir`. Then run from the repository root:

```bash
database_pin=$(python -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$review_dir/assessment.sqlite")
python -m engine inventory lookup "$review_dir/assessment.sqlite" \
  --export examples/osquery-system-info-expanded.json \
  --expected-database-sha256 "$database_pin" \
  --hostname checkout.example.test --output "$review_dir/candidates.json"
```

Expect `asset_candidates_exported`, `candidate_count: 1`, `match_status: one_candidate`
and `asset_selected: false`. Standard output omits the query, candidate IDs and paths.
Open the private JSON yourself. Its fixture candidate is:

```json
{
  "asset_id": "asset-752c9c1b37e66798",
  "finding_count": 1,
  "observation_count": 1,
  "unassessed": false
}
```

Inspect the original evidence, then pass the chosen exact ID to
[investigation](asset-investigation.md). Even one candidate is not an automatic
selection. Obtain a real assessment pin independently; computing it from untrusted
received bytes does not authenticate them. No packages, services or accounts are
needed for the synthetic example.

The complete `python -m engine demo inventory` exercise now checks the known fixture
candidate before its separate investigation selection. It returns aggregate
`lookup_candidates: 1` and `lookup_selected_asset: false`, then discards all temporary files.

## Look up a saved source record

When the input you have is an osquery UUID rather than a hostname, use the
exact retained source and record pair. For the sample assessment above:

```bash
python -m engine inventory lookup "$review_dir/assessment.sqlite" \
  --export examples/osquery-system-info-expanded.json \
  --expected-database-sha256 "$database_pin" \
  --source osquery-system-info \
  --source-record-id 11111111-2222-4333-8444-555555555555 \
  --output "$review_dir/record-candidates.json"
```

Expect one candidate and `asset_selected: false`. The private JSON also includes
`matched_observation_ids`, so a reviewer can distinguish which record matched
when several observations were correlated into one asset. It does not include
observation payloads. The two selectors match exact retained strings, with no
fallback to hostnames or cross-source lookup. Use either `--hostname` or the
complete source/record pair. Once you choose a candidate, pass its `asset_id` as
`--asset-id` and one matched observation ID as `--observation-id` in the
[investigation command](asset-investigation.md). Keep the source and record IDs
out of shared logs.

## Interpret matches honestly

Hostname matching uses literal equality with retained `primary_hostname`. No case folding,
trimming, wildcards, substring search, DNS resolution or fallback. Use the retained
normalized spelling: `Checkout.example.test` and `checkout.example.test.` do not
match `checkout.example.test` here. `no_candidates` means no retained match, not proof
that a host does not exist. `ambiguous_candidates` keeps every separately retained
matching asset, sorted by exact ID. Duplicate short hostnames can produce two
unassessed candidates; lookup does not merge or choose them.

Existing correlation is separate. The current model can merge supplied FQDN claims,
including observations with different source IDs, before lookup. A single candidate
can therefore have multiple observations and does not prove one physical host or
authoritative identity. The count remains visible. Lookup neither undoes nor
certifies that correlation. Missing findings mean unassessed, not clean or remediated.

## Validation and limits

One bounded closed-file snapshot is pinned before SQL. Every retained assessment
decision and current model binding must reproduce against the exact original export
before filtering, including nonmatching assets. Bad originals or decisions reject
even for a query with no results. Source bytes and existing model contracts remain
unchanged. No authentication, ownership decision, ticket or remediation is added.

Existing bounds are 4 MiB for the original export and 16 MiB for the snapshot. Queries
are 1 to 253 printable characters without surrounding whitespace. More than 1,000
candidates or a report over 1 MiB rejects without truncation. Existing files,
hardlinks and symlinks are preserved. New JSON uses the existing private mode-0600
exclusive publisher. It contains the query, IDs and digests; keep it outside Git
and share only with authorized reviewers.

Stop cooperative writers first. Existing snapshot checks reject WAL/journal
sidecars and unsafe database leaves. This is not a live backup, hostile SQLite
sandbox, historical model dispatcher, source authentication or freshness guarantee.
Trusted ancestors/runtime and private temporary storage remain prerequisites.
The unsigned JSON is a navigation aid. Recreate it from the selected inputs when needed.

```bash
python -m unittest tests.test_inventory_lookup tests.test_inventory_investigation \
  tests.test_inventory_commands tests.test_assessment_queue_export \
  tests.test_demo_inventory tests.test_assessment_review_table -v
```

Next: independently authenticate source and reviewer before treating a candidate
selection as accepted operational ownership.
