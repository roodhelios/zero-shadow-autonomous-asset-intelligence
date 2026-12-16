"""Retain a supplied recovery proposal beside both complete accepted-response histories."""

import argparse
import json
from pathlib import Path
import sqlite3
import sys

from database import inventory_response_history_compare as history
from database.inventory_identity_responses import _digest, _json, _publish_json, _read_data, LABEL
from database.ec2_review_history import _check_digest
from engine.discovery.osquery_collector import _unique_fields

MAX_REASON_BYTES = 4096
MAX_DECISION_BYTES = 512 * 1024
SELECTIONS = ('retain_left', 'retain_right', 'defer')


def _pin(data, pin, limit):
    _check_digest(pin)
    if type(data) is not bytes or not 0 < len(data) <= limit or _digest(data) != pin:
        raise ValueError('bounded independently pinned original required')


def _decode(data):
    def invalid(value):
        raise ValueError('non-finite JSON is unsupported')
    return json.loads(data.decode('utf-8'), object_pairs_hook=_unique_fields, parse_constant=invalid)


def create(left, right, comparison_data, reason_data, *, expected_left_head_sha256,
           expected_right_head_sha256, expected_comparison_sha256, expected_reason_sha256,
           selection, operator_ref):
    # All caller-selected byte pins and labels precede any retained-store opening.
    _pin(comparison_data, expected_comparison_sha256, history.MAX_REPORT_BYTES)
    _pin(reason_data, expected_reason_sha256, MAX_REASON_BYTES)
    if type(selection) is not str or selection not in SELECTIONS:
        raise ValueError('explicit supplied operator selection required')
    if type(operator_ref) is not str or LABEL.fullmatch(operator_ref) is None:
        raise ValueError('bounded supplied operator reference required')
    reason = reason_data.decode('utf-8')
    if (not reason.strip() or any(ord(c) < 32 and c not in '\n\t' for c in reason) or
            any(0x7F <= ord(c) < 0xA0 for c in reason)):
        raise ValueError('nonempty bounded plain text explanation required')
    received = _decode(comparison_data)
    comparison = history.compare(left, right, expected_left_head_sha256=expected_left_head_sha256,
        expected_right_head_sha256=expected_right_head_sha256)
    if _json(received) != _json(comparison):
        raise ValueError('entire received comparison must reproduce from both selected histories')
    selected = {'retain_left': expected_left_head_sha256, 'retain_right': expected_right_head_sha256, 'defer': None}[selection]
    decision = dict(schema_version=1, record_type='accepted-response-recovery-proposal',
        comparison_sha256=expected_comparison_sha256, reason_sha256=expected_reason_sha256,
        supplied_operator_ref=operator_ref, supplied_selection=selection, supplied_reason=reason,
        proposed_head_sha256=selected, complete_comparison=comparison,
        operator_authenticated=False, replacement_authorized=False, stores_changed=False,
        correlation_changed=False, automatic_action=False, globally_latest_verified=False,
        interpretation='This is an unsigned supplied operator proposal tied to both complete selected histories. '
        'The selected head is a proposal, not an authority or winning identity conclusion. Both divergent tails '
        'remain retained. No store was replaced, merged, rewritten or fenced. No current signature, revocation, '
        'human identity, host identity, source truth or globally latest state is established. Independent original '
        'pins, selected operator reference, selection and reason are needed for complete recipient replay.')
    if len(_json(decision)) + 1 > MAX_DECISION_BYTES:
        raise ValueError('complete decision exceeds bound; no truncation')
    return decision


def verify(left, right, comparison_data, reason_data, decision_data, *, expected_decision_sha256, **options):
    # A receiver selects the exact record before interpreting original comparison or histories.
    _pin(decision_data, expected_decision_sha256, MAX_DECISION_BYTES)
    expected = create(left, right, comparison_data, reason_data, **options)
    if _json(_decode(decision_data)) != _json(expected):
        raise ValueError('complete supplied proposal did not reproduce')
    return dict(status='recovery_proposal_reproduced', complete_decision_reproduced=True,
        relationship=expected['complete_comparison']['relationship'],
        supplied_selection=expected['supplied_selection'], operator_authenticated=False,
        replacement_authorized=False, stores_changed=False, automatic_action=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for name in ('create', 'verify'):
        command = commands.add_parser(name, allow_abbrev=False)
        for side in ('left', 'right'):
            command.add_argument('--' + side, type=Path, required=True)
            command.add_argument('--expected-' + side + '-head-sha256', required=True)
        for field in ('comparison', 'reason'):
            command.add_argument('--' + field, type=Path, required=True)
            command.add_argument('--expected-' + field + '-sha256', required=True)
        command.add_argument('--selection', choices=SELECTIONS, required=True)
        command.add_argument('--operator-ref', required=True)
        if name == 'create':
            command.add_argument('--output', type=Path, required=True)
        else:
            command.add_argument('--decision', type=Path, required=True)
            command.add_argument('--expected-decision-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_recovery_decision import exercise
            result = exercise()
        else:
            decision_data = None
            if args.command == 'verify':
                decision_data = _read_data(args.decision, MAX_DECISION_BYTES)
                _pin(decision_data, args.expected_decision_sha256, MAX_DECISION_BYTES)
            comparison_data = _read_data(args.comparison, history.MAX_REPORT_BYTES)
            _pin(comparison_data, args.expected_comparison_sha256, history.MAX_REPORT_BYTES)
            reason_data = _read_data(args.reason, MAX_REASON_BYTES)
            options = {name:getattr(args,name) for name in ('expected_left_head_sha256',
                'expected_right_head_sha256','expected_comparison_sha256','expected_reason_sha256','selection','operator_ref')}
            if args.command == 'create':
                record = create(args.left, args.right, comparison_data, reason_data, **options)
                pin = _publish_json(args.output, record, MAX_DECISION_BYTES)
                result = dict(status='recovery_proposal_retained', output_sha256=pin,
                    relationship=record['complete_comparison']['relationship'], supplied_selection=args.selection,
                    operator_authenticated=False, replacement_authorized=False, stores_changed=False, automatic_action=False)
            else:
                result = verify(args.left,args.right,comparison_data,reason_data,decision_data,
                    expected_decision_sha256=args.expected_decision_sha256,**options)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: recovery proposal failed; check original comparison, both histories, independent pins and supplied decision', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
