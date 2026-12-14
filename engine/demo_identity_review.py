"""Exercise original-row identity review using fixed synthetic evidence and native SQLite."""

from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile

from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from database.inventory_identity_review import export_review, review_identity


def exercise():
    examples = Path(__file__).resolve().parents[1] / 'examples'
    original = examples / 'osquery-system-info-identity-review.json'
    data = original.read_bytes()
    with tempfile.TemporaryDirectory(prefix='identity-exercise-') as temporary:
        root = Path(temporary)
        discovery, assessment, output = (root / name for name in ('discovery.sqlite', 'assessment.sqlite', 'review.json'))
        store_export(original, discovery, scope='synthetic', observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, (examples / 'inventory-findings.jsonl').read_bytes(),
            (examples / 'ownership-directory.json').read_bytes(), assessment, as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=data)
        discovery.unlink()
        before = assessment.read_bytes()
        pin = hashlib.sha256(before).hexdigest()
        exported = export_review(assessment, data, output, expected_database_sha256=pin)
        report = json.loads(output.read_text())
        shared = next(item for item in report['fqdn_groups'] if item['status'] == 'multiple_uuid_claims')
        if (report['inventory_asset_count'], report['linked_row_count'], report['fqdn_group_count'],
                report['multiple_uuid_group_count'], report['short_hostname_not_compared_count']) != (3, 4, 2, 1, 1):
            raise ValueError('synthetic identity counts differ')
        if [item['original_row'] for item in shared['references']] != [2, 3] or len(shared['retained_asset_ids']) != 1:
            raise ValueError('original row links or retained grouping differ')
        try:
            review_identity(assessment, data + b' ', expected_database_sha256=pin)
        except ValueError:
            pass
        else:
            raise ValueError('changed original was accepted')
        if assessment.read_bytes() != before or output.stat().st_mode & 0o777 != 0o600:
            raise ValueError('evidence changed or output is not private')
        return dict(status='identity_review_exercise_passed', linked_row_count=exported['linked_row_count'],
            fqdn_group_count=exported['fqdn_group_count'], multiple_uuid_group_count=exported['multiple_uuid_group_count'],
            short_hostname_not_compared_count=exported['short_hostname_not_compared_count'],
            assessment_status=report['assessment_status'], model_status=report['model_status'],
            changed_export='rejected', correlation_changed=False, source_identity_verified=False)
