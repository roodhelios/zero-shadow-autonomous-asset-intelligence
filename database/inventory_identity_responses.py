"""Retain supplied reviewer hypotheses for exact osquery identity-review groups."""

import argparse
import hashlib
import json
import os
import stat
from pathlib import Path
import re
import sqlite3
import sys

from database.inventory_identity_review import review_identity
from engine.discovery.osquery_collector import _publish, _read, _unique_fields

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REPORT_BYTES = 12 * 1024 * 1024
DISPOSITIONS = ('unresolved', 'possible_uuid_rotation', 'possible_shared_label', 'request_recollection')
LABEL = re.compile('[A-Za-z0-9][A-Za-z0-9._-]{2,63}', re.ASCII)


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(',', ':')).encode('ascii')


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _read_data(path, limit):
    if os.name != 'posix':
        raise ValueError('bounded no-follow input requires POSIX')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError('regular input required')
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError('input exceeds bound')
    return data


def _identity(database, export_data, pin):
    result = review_identity(database, export_data, expected_database_sha256=pin)
    groups = {group['hostname']: group for group in result['fqdn_groups'] if group['distinct_uuid_count'] > 1}
    return result, groups


def prepare(database, export_data, *, expected_database_sha256):
    identity, groups = _identity(database, export_data, expected_database_sha256)
    return dict(schema_version=1, response_type='osquery-identity-review-responses',
        database_sha256=expected_database_sha256, original_export_sha256=_digest(export_data),
        identity_review_sha256=_digest(_json(identity)), responses=[dict(hostname=hostname,
            original_rows=[item['original_row'] for item in group['references']],
            disposition='unresolved', reviewer_ref='', note='') for hostname, group in sorted(groups.items())])


def reconcile(database, export_data, response_data, *, expected_database_sha256, expected_response_sha256):
    if (type(response_data) is not bytes or not 0 < len(response_data) <= MAX_RESPONSE_BYTES or
            type(expected_response_sha256) is not str or
            re.fullmatch('[0-9a-f]{64}', expected_response_sha256) is None or _digest(response_data) != expected_response_sha256):
        raise ValueError('bounded independently pinned response bytes required')
    identity, groups = _identity(database, export_data, expected_database_sha256)
    supplied = json.loads(response_data.decode('utf-8'), object_pairs_hook=_unique_fields)
    fields = {'schema_version', 'response_type', 'database_sha256', 'original_export_sha256', 'identity_review_sha256', 'responses'}
    if (type(supplied) is not dict or set(supplied) != fields or type(supplied['schema_version']) is not int or
            supplied['schema_version'] != 1 or supplied['response_type'] != 'osquery-identity-review-responses' or
            supplied['database_sha256'] != expected_database_sha256 or supplied['original_export_sha256'] != _digest(export_data) or
            supplied['identity_review_sha256'] != _digest(_json(identity)) or type(supplied['responses']) is not list or
            len(supplied['responses']) > len(groups)):
        raise ValueError('response must bind this complete current identity review')
    selected = {}
    for item in supplied['responses']:
        if (type(item) is not dict or set(item) != {'hostname', 'original_rows', 'disposition', 'reviewer_ref', 'note'} or
                type(item['hostname']) is not str or item['hostname'] not in groups or item['hostname'] in selected or
                type(item['original_rows']) is not list or any(type(row) is not int for row in item['original_rows']) or
                item['original_rows'] != [row['original_row'] for row in groups[item['hostname']]['references']] or
                type(item['disposition']) is not str or item['disposition'] not in DISPOSITIONS or
                type(item['reviewer_ref']) is not str or LABEL.fullmatch(item['reviewer_ref']) is None or
                type(item['note']) is not str or not item['note'].strip() or len(item['note']) > 2048 or
                any(ord(c) < 32 and c not in '\n\t' for c in item['note']) or
                any(0xD800 <= ord(c) <= 0xDFFF for c in item['note'])):
            raise ValueError('unique complete-group reference, supplied reviewer label and explanation required')
        selected[item['hostname']] = dict(item)
    rows = [dict(hostname=hostname, original_rows=[item['original_row'] for item in group['references']],
        retained_asset_ids=group['retained_asset_ids'], distinct_uuid_count=group['distinct_uuid_count'],
        response_status='supplied_hypothesis' if hostname in selected else 'awaiting_response',
        response=selected.get(hostname)) for hostname, group in sorted(groups.items())]
    return dict(schema_version=1, report_type='osquery-identity-response-review', identity_review=identity,
        response_sha256=expected_response_sha256, multiple_uuid_group_count=len(groups),
        responded_group_count=len(selected), awaiting_response_count=len(groups) - len(selected), groups=rows,
        reviewer_identity_verified=False, source_truth_verified=False, correlation_changed=False, automatic_action=False,
        interpretation='Supplied reviewer hypotheses bind complete original-row groups and the complete reproduced '
            'identity review. Omitted groups remain awaiting response. A hypothesis does not resolve a conflict, '
            'verify a physical host or authorize changes. No assets, findings, risk, ownership or remediation change. '
            'Reviewer labels are unauthenticated. No external evidence is opened or independently corroborated.')


def _publish_json(output, value, limit):
    data = _json(value) + b'\n'
    if len(data) > limit:
        raise ValueError('complete response output exceeds bound; no truncation')
    _publish(Path(output), data.decode('ascii'))
    return _digest(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for name in ('prepare', 'create', 'verify'):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument('database', type=Path)
        command.add_argument('--export', required=True, type=Path)
        command.add_argument('--expected-database-sha256', required=True)
        command.add_argument('--output', required=True, type=Path)
        if name != 'prepare':
            command.add_argument('--responses', required=True, type=Path)
            command.add_argument('--expected-response-sha256', required=True)
        if name == 'verify':
            command.add_argument('--expected-report-sha256', required=True)
    args = vars(parser.parse_args(argv)); mode = args.pop('command'); output = args.pop('output', None)
    try:
        if mode == 'demo':
            from engine.demo_identity_responses import exercise
            print(json.dumps(exercise(), sort_keys=True))
            return 0
        data = _read(args.pop('export')); database = args.pop('database')
        if mode == 'prepare':
            value = prepare(database, data, **args)
            pin = _publish_json(output, value, MAX_RESPONSE_BYTES)
            result = dict(status='identity_response_template_created', multiple_uuid_group_count=len(value['responses']),
                output_sha256=pin, checks_completed=False)
        else:
            responses = _read_data(args.pop('responses'), MAX_RESPONSE_BYTES)
            expected_report = args.pop('expected_report_sha256', None)
            value = reconcile(database, data, responses, **args)
            if mode == 'verify':
                existing = _read_data(output, MAX_REPORT_BYTES)
                if (type(expected_report) is not str or re.fullmatch('[0-9a-f]{64}', expected_report) is None or
                        _digest(existing) != expected_report or existing != _json(value) + b'\n'):
                    raise ValueError('complete response report did not reproduce')
                pin = expected_report
            else:
                pin = _publish_json(output, value, MAX_REPORT_BYTES)
            result = dict(status='identity_response_review_' + ('reproduced' if mode == 'verify' else 'created'),
                responded_group_count=value['responded_group_count'], awaiting_response_count=value['awaiting_response_count'],
                report_sha256=pin, reviewer_identity_verified=False, correlation_changed=False)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: identity response review failed; check closed originals, independent pins and exact row groups', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
