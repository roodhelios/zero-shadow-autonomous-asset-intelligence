"""Retain recipient-local accepted response revisions after complete key and evidence verification."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

from database.assessment_backup import _private_directory
from database import inventory_response_authority as authority
from database.ec2_review_history import _check_digest
from database.inventory_identity_responses import MAX_REPORT_BYTES, MAX_RESPONSE_BYTES, _digest, _json, _publish_json
from engine.discovery.osquery_collector import _read

APPLICATION_ID = 0x5A535241
MAX_DATABASE_BYTES = 64 * 1024 * 1024
MAX_REVISIONS = 128
DOMAIN = b'zero-shadow-identity-response-acceptance-v1\x00'
SCHEMA = '''CREATE TABLE response_acceptance (
 revision INTEGER PRIMARY KEY, entry_sha256 TEXT NOT NULL UNIQUE,
 payload_json TEXT NOT NULL, review_json TEXT NOT NULL
)'''
PAYLOAD_FIELDS = {'revision', 'previous_sha256', 'scope', 'accepted_at_selected_clock', 'review_sha256'}


@contextmanager
def _open(database):
    database = Path(database)
    _private_directory(database.parent)
    descriptor = os.open(database, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    connection = None
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or
                stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= MAX_DATABASE_BYTES):
            raise ValueError('owned private bounded single-link response store required')
        connection = sqlite3.connect(database.resolve().as_uri() + '?mode=rw', uri=True, timeout=5)
        current = database.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('response store path changed')
        connection.execute('PRAGMA trusted_schema=OFF')
        connection.execute('PRAGMA synchronous=FULL')
        yield connection
    finally:
        try:
            if connection is not None:
                connection.close()
        finally:
            os.close(descriptor)


def initialize(database):
    database = Path(database)
    _private_directory(database.parent)
    descriptor = os.open(database, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(descriptor)
    connection = None
    try:
        with sqlite3.connect(database) as connection:
            connection.execute('PRAGMA page_size=4096')
            connection.execute('PRAGMA journal_mode=DELETE')
            connection.execute('PRAGMA synchronous=FULL')
            connection.execute('PRAGMA application_id=' + str(APPLICATION_ID))
            connection.execute('PRAGMA user_version=1')
            connection.execute(SCHEMA)
        connection.close()
        descriptor = os.open(database.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except BaseException:
        if connection is not None:
            connection.close()
        database.unlink(missing_ok=True)
        raise
    return dict(status='identity_response_store_initialized', local_store_only=True)


def _history(connection):
    if (connection.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID or
            connection.execute('PRAGMA user_version').fetchone()[0] != 1 or
            connection.execute('PRAGMA journal_mode').fetchone()[0] != 'delete' or
            connection.execute('PRAGMA page_size').fetchone()[0] != 4096 or
            connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchall()
            != [('table', 'response_acceptance', SCHEMA)]):
        raise ValueError('response store format differs')
    # Bound allocation even when a selected store has been edited outside this tool.
    rows = connection.execute('SELECT revision,entry_sha256,payload_json,review_json FROM response_acceptance '
        'ORDER BY revision LIMIT ?', (MAX_REVISIONS + 1,)).fetchall()
    if len(rows) > MAX_REVISIONS:
        raise ValueError('response history exceeds capacity')
    head, scope, latest = None, None, None
    seen_reviews = set()
    for index, (revision, pin, payload_data, review_data) in enumerate(rows, 1):
        _check_digest(pin)
        if type(payload_data) is not str or type(review_data) is not str:
            raise ValueError('invalid stored response types')
        payload_bytes, review_bytes = payload_data.encode('ascii'), review_data.encode('ascii')
        payload = authority._json(payload_bytes, 4096)
        review = authority._json(review_bytes, MAX_REPORT_BYTES)
        if (set(payload) != PAYLOAD_FIELDS or type(payload['revision']) is not int or
                revision != index or payload['revision'] != index or payload['previous_sha256'] != head or
                _json(payload) != payload_bytes or _digest(DOMAIN + payload_bytes) != pin or
                _json(review) != review_bytes or _digest(review_bytes) != payload['review_sha256']):
            raise ValueError('response history chain differs')
        if payload['review_sha256'] in seen_reviews:
            raise ValueError('duplicate verified review in retained history')
        seen_reviews.add(payload['review_sha256'])
        selected_scope = payload['scope']
        if type(selected_scope) is not dict or set(selected_scope) != {*authority.PINS, 'audience'}:
            raise ValueError('invalid response scope')
        for field in authority.PINS:
            _check_digest(selected_scope[field])
        authority._identifier(selected_scope['audience'])
        authority._time(payload['accepted_at_selected_clock'])
        if scope is not None and selected_scope != scope:
            raise ValueError('response history mixes review scopes')
        if (review.get('report_type') != 'enrolled-identity-response-review' or
                review.get('enrolled_key_verified') is not True or
                any(review.get(field) is not False for field in
                    ('reviewer_identity_verified', 'source_truth_verified', 'correlation_changed', 'automatic_action'))):
            raise ValueError('stored review type differs')
        scope, head, latest = selected_scope, pin, (payload, review)
    return len(rows), head, scope, latest


def accept_response(store, database, export_data, response_data, attestation_data, *, expected_previous_sha256,
                    enrollment_data, expected_enrollment_sha256, expected_response_sha256, audience, at):
    if expected_previous_sha256 is not None:
        _check_digest(expected_previous_sha256)
    # Complete current verification precedes even opening the acceptance store.
    review = authority.verify_response(database, export_data, response_data, attestation_data,
        enrollment_data=enrollment_data, expected_enrollment_sha256=expected_enrollment_sha256,
        expected_response_sha256=expected_response_sha256, audience=audience, at=at)
    enrollment = authority._json(enrollment_data, authority.MAX_AUTHORITY_BYTES)
    scope = {field: enrollment[field] for field in authority.PINS} | dict(audience=audience)
    authority._identifier(audience)
    data = _json(review)
    if len(data) > MAX_REPORT_BYTES:
        raise ValueError('verified review exceeds storage bound')
    with _open(store) as connection:
        connection.execute('BEGIN IMMEDIATE')
        count, head, retained_scope, _ = _history(connection)
        if head != expected_previous_sha256:
            raise ValueError('independent predecessor differs from current store head')
        if retained_scope is not None and scope != retained_scope:
            raise ValueError('another review scope requires a separate store')
        if count >= MAX_REVISIONS:
            raise ValueError('response store capacity reached')
        # Identical review bytes cannot consume another revision. Recovery uses read, not retry acceptance.
        review_pin = _digest(data)
        if any(authority._json(row[0].encode('ascii'), 4096)['review_sha256'] == review_pin
               for row in connection.execute('SELECT payload_json FROM response_acceptance')):
            raise ValueError('this exact verified review is already retained')
        payload = dict(revision=count + 1, previous_sha256=head, scope=scope,
            accepted_at_selected_clock=at, review_sha256=review_pin)
        payload_data = _json(payload)
        pin = _digest(DOMAIN + payload_data)
        connection.execute('PRAGMA max_page_count=' + str(MAX_DATABASE_BYTES // 4096))
        connection.execute('INSERT INTO response_acceptance VALUES (?,?,?,?)',
            (count + 1, pin, payload_data.decode('ascii'), data.decode('ascii')))
        connection.commit()
    return dict(status='identity_response_revision_accepted', revision=count + 1, head_sha256=pin,
        review_sha256=review_pin, local_store_only=True, correlation_changed=False)


def read_acceptance(store, *, expected_head_sha256):
    _check_digest(expected_head_sha256)
    with _open(store) as connection:
        connection.execute('BEGIN')
        count, head, _, latest = _history(connection)
    if head != expected_head_sha256 or latest is None:
        raise ValueError('independently selected head differs from retained history')
    payload, review = latest
    return dict(schema_version=1, report_type='accepted-identity-response-revision', revision_count=count,
        head_sha256=head, acceptance=payload, review=review, stored_review_not_reverified=True,
        reviewer_identity_verified=False, source_truth_verified=False, correlation_changed=False,
        automatic_action=False, interpretation='Recipient-local accepted revision at a selected clock. '
        'The hash chain and separately retained head detect changes relative to that head, not globally latest state. '
        'Stored key verification is historical, not current revocation or expiry validation. '
        'Copying, deleting or restoring stores can fork history. Acceptance does not resolve host identity.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    init = commands.add_parser('init', allow_abbrev=False)
    init.add_argument('store', type=Path)
    read = commands.add_parser('read', allow_abbrev=False)
    read.add_argument('store', type=Path)
    read.add_argument('--expected-head-sha256', required=True)
    read.add_argument('--output', required=True, type=Path)
    accept = commands.add_parser('accept', allow_abbrev=False)
    accept.add_argument('store', type=Path)
    accept.add_argument('database', type=Path)
    for name in ('export', 'responses', 'enrollment', 'attestation'):
        accept.add_argument('--' + name, required=True, type=Path)
    for name in ('expected-enrollment-sha256', 'expected-response-sha256', 'audience', 'at'):
        accept.add_argument('--' + name, required=True)
    predecessor = accept.add_mutually_exclusive_group(required=True)
    predecessor.add_argument('--first', action='store_true')
    predecessor.add_argument('--expected-previous-sha256')
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_response_acceptance import exercise
            result = exercise()
        elif args.command == 'init':
            result = initialize(args.store)
        elif args.command == 'read':
            receipt = read_acceptance(args.store, expected_head_sha256=args.expected_head_sha256)
            pin = _publish_json(args.output, receipt, MAX_REPORT_BYTES + 8192)
            result = dict(status='accepted_identity_response_read', output_sha256=pin,
                revision=receipt['revision_count'], stored_review_not_reverified=True)
        else:
            result = accept_response(args.store, args.database, _read(args.export),
                authority._file(args.responses, MAX_RESPONSE_BYTES),
                authority._file(args.attestation, authority.MAX_ATTESTATION_BYTES),
                enrollment_data=authority._file(args.enrollment, authority.MAX_AUTHORITY_BYTES),
                expected_enrollment_sha256=args.expected_enrollment_sha256,
                expected_response_sha256=args.expected_response_sha256, audience=args.audience, at=args.at,
                expected_previous_sha256=None if args.first else args.expected_previous_sha256)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: response acceptance failed; check private inputs, selected pins, policy, clock and store head', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
