"""Restore a complete synthetic S3 policy assessment after removing its originals."""

from datetime import date, datetime, timezone
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile

from database import s3_policy_archive as archive
from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from engine.discovery import s3_policy_review as policy


def prepare(root):
    original = root / 'original'; original.mkdir(mode=0o700)
    examples = Path(__file__).resolve().parents[1] / 'examples'
    data = [(examples / name).read_bytes() for name in
            ('s3-list-buckets.json', 's3-policy-status.json', 's3-policy-review.json')]
    options = dict(scope='synthetic', expected_listing_sha256=policy._digest(data[0]),
                   expected_policy_sha256=policy._digest(data[1]), expected_context_sha256=policy._digest(data[2]))
    reviewed = policy.review_policy(*data, **options)
    report = policy._canonical(reviewed) + b'\n'
    findings = policy.finding_bytes(reviewed)
    for name, content in zip(archive.FILES[1:], (*data, report, findings)):
        path = original / name; path.write_bytes(content); path.chmod(0o600)
    discovery = original / 'discovery.sqlite'
    store_export(original / 'listing.json', discovery, source_format='s3', account='123456789012',
                 scope='synthetic', observed_at=datetime(2026, 11, 24, tzinfo=timezone.utc))
    retain_assessment(discovery, findings, (examples / 'ownership-directory.json').read_bytes(),
        original / 'assessment.sqlite', as_of=date(2026, 11, 24),
        assessed_at=datetime(2026, 11, 24, 1, tzinfo=timezone.utc), export_data=data[0])
    options['expected_report_sha256'] = policy._digest(report)
    return original, (*data, report), options


def exercise():
    with tempfile.TemporaryDirectory(prefix='s3-policy-archive-') as directory:
        root = Path(directory)
        original, inputs, options = prepare(root)
        before = {name: (original / name).read_bytes() for name in archive.FILES}
        path = root / 'archive.json'
        created = archive.create_archive(original / 'assessment.sqlite', path, *inputs, **options)
        saved = path.read_bytes(); shutil.rmtree(original)
        verified = archive.verify_archive(path, expected_sha256=created['archive_sha256'], scope='synthetic')
        output = root / 'restored'
        archive.restore_archive(path, output, expected_sha256=created['archive_sha256'], scope='synthetic')
        if any((output / name).read_bytes() != content for name, content in before.items()) or path.read_bytes() != saved:
            raise ValueError('restored bytes differ')
        # Use the ordinary policy verifier on restored artifacts, including native SQLite replay.
        policy.verify_review((output / 'review.json').read_bytes(),
            *((output / name).read_bytes() for name in ('listing.json', 'policy.json', 'context.json')),
            assessment=output / 'assessment.sqlite', **options)
        try:
            archive.restore_archive(path, root / 'rejected', expected_sha256='0' * 64, scope='synthetic')
        except ValueError:
            pass
        else:
            raise ValueError('wrong archive pin accepted')
        return dict(status='s3_policy_archive_exercise_passed', asset_count=verified['asset_count'],
            finding_count=verified['finding_count'], restored_files=len(archive.FILES),
            original_files_removed=True, exact_bytes_restored=True, assessment_input_verified=True,
            wrong_pin_rejected=True, archived_code_executed=False,
            source_truth_verified=False, effective_exposure_verified=False)


def main():
    try:
        result = exercise()
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError):
        print('error: local S3 policy archive exercise failed', file=sys.stderr); return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
