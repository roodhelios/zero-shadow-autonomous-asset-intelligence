"""Record an explicitly synthetic hypothesis without changing a retained native assessment."""

from datetime import date, datetime, timezone
import json
from pathlib import Path
import tempfile

from database.inventory_cli import store_export
from database.inventory_assessment_cli import retain_assessment
from database.inventory_identity_responses import main, prepare, reconcile, _digest, _json
from contextlib import redirect_stdout
from io import StringIO


def exercise():
    examples = Path(__file__).resolve().parents[1] / 'examples'
    source = examples / 'osquery-system-info-identity-review.json'
    data = source.read_bytes()
    with tempfile.TemporaryDirectory(prefix='identity-response-demo-') as temporary:
        root = Path(temporary); discovery = root / 'discovery.sqlite'; assessment = root / 'assessment.sqlite'
        store_export(source, discovery, scope='synthetic', observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, (examples / 'inventory-findings.jsonl').read_bytes(),
            (examples / 'ownership-directory.json').read_bytes(), assessment, as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=data)
        discovery.unlink(); before = assessment.read_bytes(); pin = _digest(before)
        template = prepare(assessment, data, expected_database_sha256=pin)
        template['responses'][0].update(disposition='request_recollection', reviewer_ref='synthetic-reviewer',
            note='Synthetic review request. Recollect authorized host claims before proposing any identity change.')
        responses = _json(template); response_path = root / 'responses.json'; response_path.write_bytes(responses)
        response_path.chmod(0o600); report_path = root / 'response-review.json'
        arguments = [str(assessment), '--export', str(source), '--expected-database-sha256', pin,
            '--responses', str(response_path), '--expected-response-sha256', _digest(responses), '--output', str(report_path)]
        with redirect_stdout(StringIO()) as output:
            if main(['create', *arguments]) != 0:
                raise ValueError('response creation failed')
        receipt = json.loads(output.getvalue())
        with redirect_stdout(StringIO()):
            if main(['verify', *arguments, '--expected-report-sha256', receipt['report_sha256']]) != 0:
                raise ValueError('response replay failed')
        omitted = dict(template, responses=[]); pending = reconcile(assessment, data, _json(omitted),
            expected_database_sha256=pin, expected_response_sha256=_digest(_json(omitted)))
        if pending['awaiting_response_count'] != 1 or receipt['responded_group_count'] != 1:
            raise ValueError('response or omission counts differ')
        if assessment.read_bytes() != before or report_path.stat().st_mode & 0o777 != 0o600:
            raise ValueError('source changed or output permissions differ')
        changed = dict(template); changed['responses'] = [dict(template['responses'][0], original_rows=[2])]
        try:
            reconcile(assessment, data, _json(changed), expected_database_sha256=pin,
                expected_response_sha256=_digest(_json(changed)))
        except ValueError:
            pass
        else:
            raise ValueError('partial row group accepted')
    return dict(status='identity_response_exercise_passed', responded_group_count=1,
        omitted_group_state='awaiting_response', partial_group='rejected', native_sqlite=True,
        correlation_changed=False, reviewer_identity_verified=False, automatic_action=False)
