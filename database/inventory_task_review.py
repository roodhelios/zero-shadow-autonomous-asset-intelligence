"""Prepare and reproduce supplied task responses against a pinned local assessment."""

import argparse
from datetime import date
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys

from database.inventory_assessment_queue import build_queues
from engine.discovery.osquery_collector import _publish, _read
from engine.inventory_queue_cli import _json

MAX_PACKET_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024
RESPONSE_FIELDS = {'schema_version', 'review_type', 'packet_sha256', 'finding_id',
                   'team_id', 'reviewer_ref', 'decision', 'note'}


def _render(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(',', ':')).encode('ascii') + b'\n'


def _match(data, expected, limit):
    if (type(data) is not bytes or len(data) > limit or type(expected) is not str or
            re.fullmatch('[0-9a-f]{64}', expected) is None or hashlib.sha256(data).hexdigest() != expected):
        raise ValueError('bounded bytes and an independently selected SHA-256 required')


def build_packet(database, export_data, *, expected_database_sha256, as_of, finding_id):
    if type(finding_id) is not str or not 1 <= len(finding_id) <= 512:
        raise ValueError('one exact finding identifier required')
    document = build_queues(database, export_data,
        expected_database_sha256=expected_database_sha256, as_of=as_of)
    queues = document['queue_document']['queues']
    items = [item for group in queues['queues'] for item in group['items']] + queues['unassigned']
    matches = [item for item in items if item['finding_id'] == finding_id]
    if len(matches) != 1:
        raise ValueError('one retained finding required')
    item = matches[0]
    packet = dict(schema_version=1, report_type='verified-task-review-packet',
        database_sha256=expected_database_sha256,
        original_export_sha256=hashlib.sha256(export_data).hexdigest(), as_of=as_of.isoformat(),
        complete_queue_sha256=hashlib.sha256(_render(document['queue_document'])).hexdigest(),
        total_finding_count=len(items), selected_item=item,
        response_template=dict(schema_version=1, review_type='supplied-task-response',
            packet_sha256='', finding_id=finding_id, team_id=item['ownership_resolution']['team_id'],
            reviewer_ref='', decision='not_reviewed', note=''),
        accepted_ownership=False, remediation_performed=False,
        interpretation='One selected proposal after complete assessment replay. Responses are supplied '
            'reviewer claims, not authenticated team consent, assignment, a ticket or remediation.')
    if len(_render(packet)) > MAX_PACKET_BYTES:
        raise ValueError('packet exceeds 4 MiB')
    return packet


def prepare_packet(database, export_data, output, **options):
    packet = build_packet(database, export_data, **options)
    raw = _render(packet)
    _publish(Path(output), raw.decode('ascii'))
    return dict(status='task_review_packet_prepared', packet_sha256=hashlib.sha256(raw).hexdigest(),
                total_finding_count=packet['total_finding_count'],
                accepted_ownership=False, remediation_performed=False)


def prepare_response(database, export_data, packet_data, output, *, expected_packet_sha256, **options):
    """Prepare an unfinished response only after the entire selected packet replays."""
    _match(packet_data, expected_packet_sha256, MAX_PACKET_BYTES)
    packet = _json(packet_data)
    expected = build_packet(database, export_data, **options)
    if _render(packet) != _render(expected):
        raise ValueError('complete selected proposal did not reproduce')
    template = expected['response_template'] | dict(packet_sha256=expected_packet_sha256)
    raw = _render(template)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError('response template exceeds bound')
    _publish(Path(output), raw.decode('ascii'))
    return dict(status='task_review_response_template_prepared', packet_sha256=expected_packet_sha256,
        template_sha256=hashlib.sha256(raw).hexdigest(), review_completed=False,
        team_consent_verified=False, accepted_ownership=False, remediation_performed=False)


def verify_response(database, export_data, packet_data, response_data, *, expected_packet_sha256,
                    expected_response_sha256, expected_database_sha256, as_of, finding_id):
    # Both independent file pins precede parsing, selection and database replay.
    _match(packet_data, expected_packet_sha256, MAX_PACKET_BYTES)
    _match(response_data, expected_response_sha256, MAX_RESPONSE_BYTES)
    packet, response = _json(packet_data), _json(response_data)
    expected = build_packet(database, export_data, expected_database_sha256=expected_database_sha256,
                            as_of=as_of, finding_id=finding_id)
    if _render(packet) != _render(expected):
        raise ValueError('complete selected proposal did not reproduce')
    if type(response) is not dict or set(response) != RESPONSE_FIELDS:
        raise ValueError('exact response fields required')
    for key in ('schema_version', 'review_type', 'finding_id', 'team_id'):
        if type(response[key]) is not type(expected['response_template'][key]) or response[key] != expected['response_template'][key]:
            raise ValueError('response selection differs')
    if (response['packet_sha256'] != expected_packet_sha256 or
            type(response['reviewer_ref']) is not str or
            re.fullmatch('[A-Za-z0-9][A-Za-z0-9._-]{2,63}', response['reviewer_ref']) is None or
            response['decision'] not in ('accept_proposal', 'decline_proposal', 'needs_information') or
            type(response['note']) is not str or not response['note'].strip() or len(response['note']) > 1024):
        raise ValueError('explicit bounded review response required')
    if response['decision'] == 'accept_proposal' and expected['selected_item']['ownership_resolution']['status'] != 'resolved':
        raise ValueError('unresolved routing cannot be accepted')
    return dict(status='task_review_response_reproduced', supplied_decision=response['decision'],
        packet_sha256=expected_packet_sha256, response_sha256=expected_response_sha256,
        reviewer_identity_verified=False, team_consent_verified=False,
        accepted_ownership=False, remediation_performed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('prepare', 'prepare-response', 'verify-response'):
        selected = commands.add_parser(command, allow_abbrev=False)
        selected.add_argument('database', type=Path)
        selected.add_argument('--export', type=Path, required=True)
        selected.add_argument('--expected-database-sha256', required=True)
        selected.add_argument('--as-of', required=True)
        selected.add_argument('--finding', required=True)
        if command == 'prepare':
            selected.add_argument('--output', type=Path, required=True)
        elif command == 'prepare-response':
            selected.add_argument('--packet', type=Path, required=True)
            selected.add_argument('--expected-packet-sha256', required=True)
            selected.add_argument('--output', type=Path, required=True)
        else:
            selected.add_argument('--packet', type=Path, required=True)
            selected.add_argument('--response', type=Path, required=True)
            selected.add_argument('--expected-packet-sha256', required=True)
            selected.add_argument('--expected-response-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        options = dict(expected_database_sha256=args.expected_database_sha256,
                       as_of=date.fromisoformat(args.as_of), finding_id=args.finding)
        if args.command == 'prepare':
            result = prepare_packet(args.database, _read(args.export), args.output, **options)
        elif args.command == 'prepare-response':
            packet = _read(args.packet)
            _match(packet, args.expected_packet_sha256, MAX_PACKET_BYTES)
            result = prepare_response(args.database, _read(args.export), packet, args.output,
                expected_packet_sha256=args.expected_packet_sha256, **options)
        else:
            packet, response = _read(args.packet), _read(args.response)
            _match(packet, args.expected_packet_sha256, MAX_PACKET_BYTES)
            _match(response, args.expected_response_sha256, MAX_RESPONSE_BYTES)
            result = verify_response(args.database, _read(args.export), packet, response,
                expected_packet_sha256=args.expected_packet_sha256,
                expected_response_sha256=args.expected_response_sha256, **options)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError,
            RecursionError, OverflowError):
        print('error: task review did not reproduce; check private evidence, selections, pins and response', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
