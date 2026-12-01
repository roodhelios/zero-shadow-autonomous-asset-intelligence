"""Exercise the combined saved S3 case and unchanged native SQLite assessment."""

from contextlib import redirect_stdout
from datetime import date, datetime, timezone
from io import StringIO
import json
from pathlib import Path
import tempfile

from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from engine.discovery import s3_capture_case as case
from engine.discovery import s3_access_review as access
from engine.discovery import s3_policy_review as policy


def _run(args):
    output = StringIO()
    with redirect_stdout(output):
        if case.main(args) != 0: raise ValueError('synthetic case command failed')
    return json.loads(output.getvalue())


def exercise():
    with tempfile.TemporaryDirectory(prefix='s3-capture-case-') as temporary:
        root = Path(temporary); inputs = root/'inputs'
        fixture = _run(['fixture', '--directory', str(inputs)])
        options = dict(expected_selection_sha256=fixture['selection_sha256'], scope='synthetic')
        common = [str(inputs/'selection.json'), '--scope', 'synthetic',
                  '--expected-selection-sha256', fixture['selection_sha256']]
        output = root/'case.json'
        created = _run(['create', *common, '--output', str(output)])
        checked = _run(['verify', *common, str(output), '--expected-report-sha256', created['report_sha256']])
        report = policy._json(output.read_bytes())
        selection_data, originals = case.load_inputs(inputs/'selection.json', **options)
        discovery, assessment = root/'discovery.sqlite', root/'assessment.sqlite'
        store_export(inputs/case.FILES['listing'], discovery, source_format='s3', account='123456789012',
            scope='synthetic', observed_at=datetime(2026, 11, 24, tzinfo=timezone.utc))
        retained = retain_assessment(discovery, policy.finding_bytes(report['access_review']['policy_review']),
            (Path(__file__).resolve().parents[1]/'examples/ownership-directory.json').read_bytes(), assessment,
            as_of=date(2026, 11, 24), assessed_at=datetime(2026, 11, 24, 1, tzinfo=timezone.utc),
            export_data=originals['listing'])
        access_data = policy._canonical(report['access_review'])
        verified = access.verify_access(access_data, *(originals[n] for n in access.INPUTS),
            expected_report_sha256=policy._digest(access_data), assessment=assessment, scope='synthetic',
            **{'expected_'+n+'_sha256': report['selection']['input_sha256'][n] for n in access.INPUTS})
        changed = dict(originals)
        document_context = policy._json(changed['document_context'])
        document_context['captured_at'] = '2026-11-30T00:00:00Z'
        changed['document_context'] = policy._canonical(document_context)
        selection = policy._json(selection_data)
        selection['input_sha256']['document_context'] = policy._digest(changed['document_context'])
        data = policy._canonical(selection)
        try:
            case.review_case(data, changed, expected_selection_sha256=policy._digest(data), scope='synthetic')
        except ValueError:
            pass
        else:
            raise ValueError('cross-window document accepted')
        return dict(status='s3_capture_case_exercise_passed', asset_count=retained['inventory_asset_count'],
            finding_count=checked['finding_count'], view_pair=checked['view_pair'],
            statement_count=report['document_review']['statement_count'],
            assessment_input_verified=verified['assessment_input_verified'],
            cross_window_document='rejected', findings_suppressed=0,
            semantic_consistency_verified=False, effective_exposure_verified=False)


def main():
    print(json.dumps(exercise(), sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
