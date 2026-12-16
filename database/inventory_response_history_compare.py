"""Compare two independently pinned accepted-response histories without selecting a winner."""

import argparse
import json
from pathlib import Path
import sqlite3
import sys

from database import inventory_response_acceptance as acceptance
from database.ec2_review_history import _check_digest
from database.inventory_identity_responses import _digest, _json, _publish_json

MAX_REPORT_BYTES = 256 * 1024


def _snapshot(database, pin):
    _check_digest(pin)
    with acceptance._open(database) as connection:
        connection.execute('PRAGMA query_only=ON')
        connection.execute('BEGIN')
        count, head, scope, _ = acceptance._history(connection)
        if head != pin or count == 0:
            raise ValueError('independently selected head differs from complete retained history')
        rows = connection.execute('SELECT revision,entry_sha256,payload_json FROM response_acceptance ORDER BY revision').fetchall()
        entries = [dict(revision=revision, entry_sha256=entry, review_sha256=json.loads(payload)['review_sha256'])
            for revision, entry, payload in rows]
    return scope, entries


def compare(left, right, *, expected_left_head_sha256, expected_right_head_sha256):
    # Validate both selectors before opening either retained store.
    for pin in (expected_left_head_sha256, expected_right_head_sha256):
        _check_digest(pin)
    left_scope, left_entries = _snapshot(left, expected_left_head_sha256)
    right_scope, right_entries = _snapshot(right, expected_right_head_sha256)
    if left_scope != right_scope:
        raise ValueError('different assessment/export/review/audience scopes cannot be compared')
    shared = 0
    for first, second in zip(left_entries, right_entries):
        if first['entry_sha256'] != second['entry_sha256']:
            break
        shared += 1
    if shared == len(left_entries) == len(right_entries):
        relationship = 'same_history'
    elif shared == len(left_entries):
        relationship = 'left_is_prefix'
    elif shared == len(right_entries):
        relationship = 'right_is_prefix'
    else:
        relationship = 'diverged'
    return dict(schema_version=1, report_type='accepted-identity-response-history-comparison',
        scope_sha256=_digest(_json(left_scope)), relationship=relationship,
        left_head_sha256=expected_left_head_sha256, right_head_sha256=expected_right_head_sha256,
        left_revision_count=len(left_entries), right_revision_count=len(right_entries),
        common_prefix_count=shared,
        common_ancestor_sha256=left_entries[shared - 1]['entry_sha256'] if shared else None,
        left_entries=left_entries, right_entries=right_entries,
        stored_reviews_not_reverified=True, globally_latest_verified=False, winner_selected=False,
        stores_changed=False, correlation_changed=False, automatic_action=False,
        interpretation='Both complete local histories match their independently selected heads and exact review scope. '
        'Every revision reference remains visible. Prefix means ancestry in these supplied hash chains, not freshness, '
        'approval quality or authority to replace a store. Divergence is reported without choosing or merging a branch. '
        'Historical review hashes were checked, not current signatures, policy, expiry or revocation. '
        'Database owners can rewrite unsigned history. No human identity, source truth or host resolution is established. '
        'The two read snapshots are independent, not one shared transaction or globally latest state.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    review = commands.add_parser('compare', allow_abbrev=False)
    for side in ('left', 'right'):
        review.add_argument('--' + side, type=Path, required=True)
        review.add_argument('--expected-' + side + '-head-sha256', required=True)
    review.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_response_history_compare import exercise
            result = exercise()
        else:
            report = compare(args.left, args.right, expected_left_head_sha256=args.expected_left_head_sha256,
                expected_right_head_sha256=args.expected_right_head_sha256)
            pin = _publish_json(args.output, report, MAX_REPORT_BYTES)
            result = dict(status='identity_response_histories_compared', output_sha256=pin,
                relationship=report['relationship'], common_prefix_count=report['common_prefix_count'],
                winner_selected=False, stores_changed=False)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: history comparison failed; check both private stores, independent heads and matching scopes', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
