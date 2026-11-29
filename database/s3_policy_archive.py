"""Retain and restore a complete saved S3 policy assessment without executing archived code."""

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from database import assessment_archive as archive
from database.assessment_backup import _closed_bytes, _private_directory, _publish
from database.assessment_model import current_contract
from database.inventory_assessment_verify import MAX_DATABASE_BYTES, verify_assessment
from engine.discovery import s3_policy_review as policy
from engine.discovery.fixture_discovery import ALLOWED_SCOPES

FILES = ('assessment.sqlite', 'listing.json', 'policy.json', 'context.json', 'review.json', 'findings.jsonl')
LIMITS = (MAX_DATABASE_BYTES, policy.MAX_INPUT_BYTES, policy.POLICY_LIMIT,
          policy.REVIEW_LIMIT, policy.REPORT_LIMIT, policy.REPORT_LIMIT)
RUNTIME_FILES = tuple(sorted(set(archive.RUNTIME_FILES) | set(policy.MODEL_FILES) | {
    'database/s3_policy_archive.py', 'engine/discovery/s3_policy_review.py'}))


def _sources():
    root = Path(__file__).resolve().parents[1]
    result = {name: (root / name).read_bytes() for name in RUNTIME_FILES}
    if sum(map(len, result.values())) > archive.MAX_SOURCE_BYTES:
        raise ValueError('source snapshot exceeds bound')
    return result


def _header(scope):
    if type(scope) is not str or scope not in ALLOWED_SCOPES:
        raise ValueError('explicit supported scope required')
    return dict(schema_version=1, format='s3-policy-assessment-archive', scope=scope,
                model=current_contract(source='aws-s3-export'), requirements=archive.REQUIREMENTS)


def _reproduce(inputs, *, scope, pins):
    database, listing, response, context, report, findings = inputs
    for data, limit in zip(inputs, LIMITS):
        if type(data) is not bytes or not 0 < len(data) <= limit:
            raise ValueError('bounded nonempty policy assessment inputs required')
    # The generated report and every supplied original must match independently selected pins.
    options = dict(scope=scope, expected_listing_sha256=pins['listing'],
                   expected_policy_sha256=pins['policy'], expected_context_sha256=pins['context'])
    reviewed = policy.review_policy(listing, response, context, **options)
    if policy.finding_bytes(reviewed) != findings:
        raise ValueError('archive findings differ from reproduced policy review')
    with tempfile.TemporaryDirectory(prefix='s3-archive-check-') as directory:
        path = Path(directory) / 'assessment.sqlite'
        path.write_bytes(database); path.chmod(0o600)
        with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as connection:
            connection.execute('PRAGMA trusted_schema=OFF')
            if connection.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise ValueError('assessment integrity failed')
        verified = verify_assessment(path, listing, require_model_binding=True)
        if (verified['model_binding']['model_version'] != 2 or
                verified['model_binding'].get('source') != 'aws-s3-export'):
            raise ValueError('S3 model version 2 required')
        policy.verify_review(report, listing, response, context,
            expected_report_sha256=pins['report'], assessment=path, **options)
    return verified


def _receipt(raw, verified, status):
    return dict(status=status, archive_sha256=policy._digest(raw),
        asset_count=verified['asset_count'], finding_count=verified['finding_count'],
        assessment_input_verified=True, replay_inputs_retained=True, source_files=len(RUNTIME_FILES),
        archived_code_executed=False, source_truth_verified=False, effective_exposure_verified=False,
        interpretation='Unsigned private local archive, not encryption or collector authentication. '
        'An independent archive pin and matching trusted current checkout are required.')


def create_archive(source, destination, listing, response, context, report, *, scope,
                   expected_listing_sha256, expected_policy_sha256,
                   expected_context_sha256, expected_report_sha256):
    header = _header(scope)
    destination = archive._destination(destination)
    pins = dict(listing=expected_listing_sha256, policy=expected_policy_sha256,
                context=expected_context_sha256, report=expected_report_sha256)
    for data, key, limit in ((listing, 'listing', LIMITS[1]), (response, 'policy', LIMITS[2]),
                              (context, 'context', LIMITS[3]), (report, 'report', LIMITS[4])):
        policy._pin(data, pins[key], limit)
    # Pins precede parsing and database access.
    reviewed = policy.review_policy(listing, response, context, scope=scope,
        expected_listing_sha256=pins['listing'], expected_policy_sha256=pins['policy'],
        expected_context_sha256=pins['context'])
    inputs = (_closed_bytes(Path(source)), listing, response, context, report, policy.finding_bytes(reviewed))
    verified = _reproduce(inputs, scope=scope, pins=pins)
    entries = {name: archive._entry(data) for name, data in zip(FILES, inputs)}
    entries.update({'source/' + name: archive._entry(data) for name, data in _sources().items()})
    raw = (archive._canonical(dict(header, entries=entries)) + '\n').encode('ascii')
    if len(raw) > archive.MAX_ARCHIVE_BYTES:
        raise ValueError('archive exceeds bound')
    _publish(destination, raw)
    return _receipt(raw, verified, 's3_policy_archive_stored')


def _load(path, *, expected_sha256, scope):
    header = _header(scope)
    if type(expected_sha256) is not str or re.fullmatch('[0-9a-f]{64}', expected_sha256) is None:
        raise ValueError('independent archive pin required')
    raw = archive._archive_bytes(path)
    policy._pin(raw, expected_sha256, archive.MAX_ARCHIVE_BYTES)
    document = json.loads(raw.decode('ascii'), object_pairs_hook=archive._unique_fields,
                          parse_constant=archive._invalid_constant)
    if (type(document) is not dict or set(document) != set(header) | {'entries'} or
            archive._canonical({key: document[key] for key in header}) != archive._canonical(header)):
        raise ValueError('archive header differs from trusted scope or current model')
    sources = _sources(); entries = document['entries']
    if type(entries) is not dict or set(entries) != set(FILES) | {'source/' + name for name in sources}:
        raise ValueError('exact archive entries required')
    for name, data in sources.items():
        if archive._decode(entries['source/' + name], archive.MAX_SOURCE_BYTES) != data:
            raise ValueError('archive code differs from trusted checkout')
    inputs = tuple(archive._decode(entries[name], limit) for name, limit in zip(FILES, LIMITS))
    pins = {key: policy._digest(inputs[index]) for key, index in
            (('listing', 1), ('policy', 2), ('context', 3), ('report', 4))}
    return raw, inputs, _reproduce(inputs, scope=scope, pins=pins)


def verify_archive(path, *, expected_sha256, scope):
    raw, _, verified = _load(path, expected_sha256=expected_sha256, scope=scope)
    return _receipt(raw, verified, 's3_policy_archive_verified')


def restore_archive(path, destination, *, expected_sha256, scope):
    destination = Path(destination); _private_directory(destination.parent)
    if os.path.lexists(destination):
        raise ValueError('new private output directory required')
    raw, inputs, verified = _load(path, expected_sha256=expected_sha256, scope=scope)
    created = False
    try:
        os.mkdir(destination, 0o700); created = True
        for name, data in zip(FILES, inputs):
            _publish(destination / name, data)
    except BaseException:
        if created:
            for name in FILES:
                (destination / name).unlink(missing_ok=True)
            destination.rmdir()
        raise
    return _receipt(raw, verified, 's3_policy_archive_restored')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo')
    for name in ('create', 'verify', 'restore'):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument('source', type=Path)
        sub.add_argument('--scope', choices=sorted(ALLOWED_SCOPES), required=True)
        if name == 'create':
            for field in ('listing', 'policy', 'context', 'report'):
                sub.add_argument('--' + field, type=Path, required=True)
                sub.add_argument('--expected-' + field + '-sha256', required=True)
        else:
            sub.add_argument('--expected-sha256', required=True)
        if name != 'verify':
            sub.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_s3_policy_archive import exercise
            result = exercise()
        elif args.command == 'create':
            data = [policy._read_input(getattr(args, name), limit) for name, limit in
                    zip(('listing', 'policy', 'context', 'report'), LIMITS[1:5])]
            pins = {'expected_' + name + '_sha256': getattr(args, 'expected_' + name + '_sha256')
                    for name in ('listing', 'policy', 'context', 'report')}
            result = create_archive(args.source, args.output, *data, scope=args.scope, **pins)
        else:
            options = dict(expected_sha256=args.expected_sha256, scope=args.scope)
            result = (verify_archive(args.source, **options) if args.command == 'verify' else
                      restore_archive(args.source, args.output, **options))
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError,
            RecursionError, OverflowError):
        print('error: S3 policy archive failed; check private closed inputs, scope, pins and current model', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
