# Retain a proposed recovery decision without replacing a history

After comparing competing acceptance stores, an operator may want to explain which
head to retain for further review, or explicitly defer. Previously that choice
could only live in an unbound note. This workflow retains the exact supplied choice,
operator reference and original explanation beside the complete reproduced
comparison, then lets a recipient replay every field. Both histories remain intact.
Prepared with Codex assistance.

## Run the complete local exercise

From the repository root, with Python 3.11 or newer on POSIX:

```bash
python -m pip install -r requirements-review.txt
python -m engine inventory recovery-proposal demo
```

The exercise creates genuinely Ed25519-signed response revisions and accepts them
in two temporary native SQLite copies with one common revision and two different
tails. It invokes the actual creation and recipient CLI, then rejects an omitted
tail even after the edited record is repinned. The stores remain byte-for-byte
unchanged. All inputs and keys are synthetic and temporary. Selected output:

```json
{"status":"recovery_proposal_exercise_passed","relationship":"diverged","common_prefix_count":1,"left_revision_count":2,"right_revision_count":2,"supplied_selection":"retain_left","complete_decision_reproduced":true,"repinned_omitted_tail_rejected":true,"native_sqlite":true,"native_ed25519_acceptance":true,"operator_authenticated":false,"replacement_authorized":false,"stores_changed":false}
```

Creating and replaying a retained proposal use only the standard library. Optional
signing dependencies are needed for the demo's actual signed acceptance inputs.
No cloud API, network scan, external service or remediation action is used.

## Retain a choice against independently selected originals

First follow [history comparison](accepted-response-history-comparison.md). Keep
both owned mode 0600 SQLite stores in private mode 0700 directories, the exact
comparison file and both independently trusted head pins. Write the rationale to a
separate private UTF-8 file outside Git. Retain its exact SHA256 and the comparison's
SHA256 independently, rather than trusting adjacent sender-supplied pins. Obtain
pins through your trusted retention process, not from an untrusted proposal.

```bash
python -m engine inventory recovery-proposal create \
  --left /private/review/left.sqlite --expected-left-head-sha256 "$LEFT_HEAD" \
  --right /private/review/right.sqlite --expected-right-head-sha256 "$RIGHT_HEAD" \
  --comparison /private/review/comparison.json --expected-comparison-sha256 "$COMPARISON_PIN" \
  --reason /private/review/rationale.txt --expected-reason-sha256 "$REASON_PIN" \
  --selection retain_left --operator-ref supplied-operator \
  --output /private/review/proposal.json
```

Paths, pins and operator reference above are placeholders. The reference is a
supplied label of 3 to 64 ASCII letters, digits, dots, underscores or hyphens, starting
with a letter or digit. It is not proof a particular human made the choice.

| Explicit selection | Retained proposal |
| --- | --- |
| `retain_left` | Exact independently selected left head, for further review. |
| `retain_right` | Exact independently selected right head, for further review. |
| `defer` | Null proposed head. Both histories still need a decision. |

There is no default choice, longest-chain rule or authority inferred from clocks.
All four existing comparison relationships are allowed and kept unchanged. The
complete left and right revision references, common prefix and ancestry remain in
the record. A choice cannot discard the other tail or turn an unresolved identity
hypothesis into a verified host. The original reason bytes are pinned, including
whitespace. Empty/whitespace-only text, invalid UTF-8, control characters other than
tab/newline, and explanations over 4096 bytes reject without truncation.

The entire received comparison must reproduce from both selected complete histories.
Changing a relationship, scope, entry or flag and computing a new comparison digest
cannot make it pass. The two store snapshots are independent, not one shared
transaction or proof of globally latest state. Historical signatures are not
rechecked by this workflow; use enrolled-response verification with independently
selected current policy and clock when current key validity is required.

## Replay the complete received proposal

Retain the proposal's exact digest independently. Repeat the same original selections
and supply the exact expected operator reference, choice and original rationale:

```bash
python -m engine inventory recovery-proposal verify \
  --left /private/review/left.sqlite --expected-left-head-sha256 "$LEFT_HEAD" \
  --right /private/review/right.sqlite --expected-right-head-sha256 "$RIGHT_HEAD" \
  --comparison /private/review/comparison.json --expected-comparison-sha256 "$COMPARISON_PIN" \
  --reason /private/review/rationale.txt --expected-reason-sha256 "$REASON_PIN" \
  --selection retain_left --operator-ref supplied-operator \
  --decision /private/review/proposal.json --expected-decision-sha256 "$PROPOSAL_PIN"
```

The receiver pins the record before interpreting the original comparison or opening
the histories. Every field is compared with a freshly reconstructed record. JSON
object formatting may differ, but types, array order, both histories, rationale and
all limits/flags matter. Duplicate fields, non-finite JSON, unknown/missing fields,
a changed choice or repinned omitted tail reject. Verification publishes no file.
It does not establish that the operator label is authentic or that the rationale is
correct. A sender can create another unsigned proposal; independent original pins
and selections remain the trust boundary.

## File handling and remaining work

Existing complete-history validation, private regular single-link store checks,
64 MiB and 128-revision per-store limits remain unchanged. Comparison inputs are
bounded to 256 KiB and proposals to 512 KiB. Regular file reads use no-follow and
nonblocking flags. Creation exclusively publishes a new mode 0600 file; existing
files and symlinks are preserved. No partial record is published on validation
failure. Keep trusted ancestors and cooperative writers: no same-user isolation,
writer fencing, simultaneous global snapshot or power-loss guarantee is added.

The proposal deliberately contains the supplied rationale and operator reference,
plus linkable history digests. Keep it private outside Git. Stdout contains only
status, relationship, supplied selection, limits flags and (on creation) the output
pin. Errors omit private paths, notes and backend details. Exit 0 means complete
creation/reproduction, even for a deferred choice or divergence. Exit 2 means
rejection or an input/output error.

This unsigned record is a review artifact, not authorization to replace, merge,
rewrite or delete either store. Current state, source truth, correlation, accepted
ownership and remediation are unchanged. Next: define separately enrolled recovery
authority and exact preconditions, including fencing and preservation of both tails,
before considering an actual replacement command.
