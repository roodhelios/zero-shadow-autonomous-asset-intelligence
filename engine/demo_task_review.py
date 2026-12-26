"""Exercise one supplied information request, without accepting ownership or acting."""

from datetime import date, datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import tempfile

from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from database.inventory_task_review import _render, prepare_packet, verify_response

EXAMPLES = Path(__file__).resolve().parents[1]/'examples'


def exercise():
    original = EXAMPLES/'osquery-system-info-expanded.json'
    export = original.read_bytes()
    findings = (EXAMPLES/'inventory-findings.jsonl').read_bytes()
    finding_id = json.loads(findings)['finding']['finding_id']
    with tempfile.TemporaryDirectory(prefix='task-review-demo-') as temporary:
        root = Path(temporary)
        discovery, database = root/'discovery.sqlite', root/'assessment.sqlite'
        store_export(original, discovery, scope='synthetic',
                     observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, findings, (EXAMPLES/'ownership-directory.json').read_bytes(),
            database, as_of=date(2026, 10, 23), assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc),
            export_data=export)
        discovery.unlink()
        saved = database.read_bytes()
        options = dict(expected_database_sha256=sha256(saved).hexdigest(),
                       as_of=date(2026, 11, 15), finding_id=finding_id)
        path = root/'packet.json'
        prepared = prepare_packet(database, export, path, **options)
        raw = path.read_bytes()
        value = json.loads(raw)['response_template']
        value.update(packet_sha256=prepared['packet_sha256'], reviewer_ref='synthetic-reviewer',
                     decision='needs_information', note='Synthetic request for separately reviewed team consent.')
        response = _render(value)
        pins = dict(expected_packet_sha256=prepared['packet_sha256'],
                    expected_response_sha256=sha256(response).hexdigest())
        result = verify_response(database, export, raw, response, **options, **pins)
        template = _render(json.loads(raw)['response_template'])
        try:
            verify_response(database, export, raw, template, **options,
                **(pins | dict(expected_response_sha256=sha256(template).hexdigest())))
        except ValueError:
            pass
        else:
            raise ValueError('unreviewed template accepted')
        try:
            verify_response(database, export+b'\n', raw, response, **options, **pins)
        except ValueError:
            pass
        else:
            raise ValueError('changed original accepted')
        if database.read_bytes() != saved:
            raise ValueError('assessment changed')
    return dict(status='task_review_exercise_passed', supplied_decision=result['supplied_decision'],
        total_finding_count=prepared['total_finding_count'], unreviewed_template='rejected',
        changed_original='rejected', assessment_unchanged=True,
        team_consent_verified=False, accepted_ownership=False, remediation_performed=False)


if __name__ == '__main__':
    print(json.dumps(exercise(), sort_keys=True))
