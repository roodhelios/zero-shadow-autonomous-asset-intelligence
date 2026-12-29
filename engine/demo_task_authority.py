"""Exercise exact task/team key attribution with temporary native evidence and keys."""

import base64
from contextlib import redirect_stdout
from datetime import date, datetime, timezone
from io import StringIO
import json
from pathlib import Path
import tempfile

from database import inventory_task_authority as authority
from database import inventory_task_review as review
from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export


def exercise(*, retain_history=False):
    signer = authority._crypto()[0].generate()
    examples = Path(__file__).resolve().parents[1]/'examples'
    original = examples/'osquery-system-info-expanded.json'; export = original.read_bytes()
    findings = (examples/'inventory-findings.jsonl').read_bytes()
    finding = json.loads(findings)['finding']['finding_id']
    with tempfile.TemporaryDirectory(prefix='task-authority-demo-') as temporary:
        root = Path(temporary); database, discovery = root/'assessment.sqlite', root/'discovery.sqlite'
        store_export(original, discovery, scope='synthetic', observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, findings, (examples/'ownership-directory.json').read_bytes(), database,
            as_of=date(2026, 10, 23), assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=export)
        discovery.unlink(); before = database.read_bytes()
        packet = review.build_packet(database, export, expected_database_sha256=authority.digest(before),
                                     as_of=date(2026, 11, 15), finding_id=finding)
        packet_data = review._render(packet); packet_pin = authority.digest(packet_data)
        response = packet['response_template'] | dict(packet_sha256=packet_pin, reviewer_ref='fixture-team-key',
            decision='accept_proposal', note='Synthetic key-authorized statement only. No human consent or assignment.')
        response_data = review._render(response)
        enrollment = dict(schema_version=1, purpose=authority.PURPOSE, packet_sha256=packet_pin,
            team_id=response['team_id'], key_policy=dict(schema_version=1, purpose=authority.PURPOSE,
                audience='fixture-recipient', max_validity_seconds=3600, keys=[dict(key_id='fixture-team-key',
                    public_key_b64=base64.b64encode(signer.verify_key.encode()).decode(), state='active',
                    not_before='2026-12-27T00:00:00Z', not_after='2026-12-28T00:00:00Z')]))
        enrollment_data = review._render(enrollment)
        for name, raw in [('packet', packet_data), ('response', response_data), ('enrollment', enrollment_data),
                          ('seed', signer.encode())]:
            target = root/name; target.write_bytes(raw); target.chmod(0o600)
        common = [str(database), '--export', str(original), '--packet', str(root/'packet'),
            '--response', str(root/'response'), '--enrollment', str(root/'enrollment'),
            '--expected-database-sha256', authority.digest(before), '--expected-packet-sha256', packet_pin,
            '--expected-response-sha256', authority.digest(response_data),
            '--expected-enrollment-sha256', authority.digest(enrollment_data), '--as-of', '2026-11-15',
            '--finding', finding, '--audience', 'fixture-recipient', '--at', '2026-12-27T09:00:00Z']
        signed, checked = root/'attestation', root/'checked'
        with redirect_stdout(StringIO()):
            code = authority.main(['sign', *common, '--seed-file', str(root/'seed'), '--key-id', 'fixture-team-key',
                '--issued-at', '2026-12-27T09:00:00Z', '--expires-at', '2026-12-27T10:00:00Z', '--output', str(signed)])
        if code != 0: raise ValueError('native task signing failed')
        with redirect_stdout(StringIO()):
            code = authority.main(['verify', *common, '--attestation', str(signed),
                '--expected-attestation-sha256', authority.digest(signed.read_bytes()), '--output', str(checked)])
        if code != 0: raise ValueError('native task verification failed')
        report = json.loads(checked.read_bytes())
        if not report['enrolled_team_key_verified'] or report['accepted_ownership']:
            raise ValueError('key attribution or acceptance boundary differs')
        revoked = json.loads(enrollment_data); revoked['key_policy']['keys'][0]['state'] = 'revoked'
        revoked_data = review._render(revoked)
        try:
            authority.verify_response(database, export, packet_data, response_data, signed.read_bytes(),
                enrollment_data=revoked_data, expected_enrollment_sha256=authority.digest(revoked_data),
                expected_attestation_sha256=authority.digest(signed.read_bytes()),
                expected_database_sha256=authority.digest(before), expected_packet_sha256=packet_pin,
                expected_response_sha256=authority.digest(response_data), as_of=date(2026, 11, 15),
                finding_id=finding, audience='fixture-recipient', at='2026-12-27T09:00:00Z')
        except ValueError:
            pass
        else:
            raise ValueError('revoked key accepted')
        if retain_history:
            from database import inventory_response_history as history
            journal=root/'history.sqlite'
            with redirect_stdout(StringIO()) as output:
                code=history.main(['initialize',str(journal),'--audience','fixture-recipient'])
            if code != 0:raise ValueError('history initialization failed')
            selected=json.loads(output.getvalue())
            record=['record',*common,'--attestation',str(signed),
                '--expected-attestation-sha256',authority.digest(signed.read_bytes()),
                '--report',str(checked),'--expected-report-sha256',authority.digest(checked.read_bytes()),
                '--journal',str(journal),'--expected-journal-id',selected['journal_id'],
                '--expected-head-sha256',selected['head_sha256']]
            with redirect_stdout(StringIO()) as output:
                code=authority.main(record)
            if code != 0:raise ValueError('history recording failed')
            first=json.loads(output.getvalue())
            with redirect_stdout(StringIO()) as output:
                code=authority.main(record)
            recovered=json.loads(output.getvalue())
            if code != 0 or not recovered['exact_retry_recovered'] or recovered['head_sha256'] != first['head_sha256']:
                raise ValueError('exact history receipt recovery failed')
            inspected=history.inspect(journal,expected_journal_id=selected['journal_id'],
                expected_head_sha256=first['head_sha256'],audience='fixture-recipient')
            if inspected['event_count'] != 1:raise ValueError('history replay count differs')
        if database.read_bytes() != before: raise ValueError('assessment changed')
    if retain_history:
        return dict(status='response_history_exercise_passed',event_count=1,exact_retry_recovered=True,
            complete_history_reproduced=True,assessment_unchanged=True,native_sqlite=True,native_ed25519=True,
            accepted_ownership=False,remediation_performed=False,artifacts_retained=False)
    return dict(status='task_authority_exercise_passed', enrolled_team_key_verified=True,
        supplied_decision='accept_proposal', revoked_key='rejected', assessment_unchanged=True,
        native_sqlite=True, native_ed25519=True, reviewer_identity_verified=False,
        team_consent_verified=False, accepted_ownership=False, remediation_performed=False)


if __name__ == '__main__': print(json.dumps(exercise(), sort_keys=True))
