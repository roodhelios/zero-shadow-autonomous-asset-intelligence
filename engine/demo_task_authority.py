"""Exercise exact task/team key attribution with temporary native evidence and keys."""

import base64
from contextlib import redirect_stdout, redirect_stderr
from datetime import date, datetime, timezone
from io import StringIO
import json
from pathlib import Path
import tempfile

from database import inventory_task_authority as authority
from database import inventory_task_review as review
from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export


def exercise(*, retain_history=False, recover_backup=False, compare_backups=False):
    if (recover_backup or compare_backups) and not retain_history:
        raise ValueError('backup exercises require retained history')
    if recover_backup and compare_backups:
        raise ValueError('choose one backup exercise')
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
            if compare_backups:
                from database import inventory_task_history_compare as comparison
                left,right=root/'left.sqlite',root/'right.sqlite'
                selection=dict(expected_journal_id=selected['journal_id'],audience='fixture-recipient')
                for destination in (left,right):
                    history.copy_history(journal,destination,expected_head_sha256=first['head_sha256'],**selection)
                heads=[]
                for number,(target,decision) in enumerate(((left,'decline_proposal'),(right,'needs_information'))):
                    response2=review._render(response|dict(decision=decision,note='Synthetic competing response.'))
                    response_path=root/('branch-response-'+str(number));response_path.write_bytes(response2)
                    common2=common.copy();common2[common2.index('--response')+1]=str(response_path)
                    common2[common2.index('--expected-response-sha256')+1]=authority.digest(response2)
                    signed2,checked2=root/('branch-signature-'+str(number)),root/('branch-review-'+str(number))
                    with redirect_stdout(StringIO()):
                        code=authority.main(['sign',*common2,'--seed-file',str(root/'seed'),'--key-id','fixture-team-key',
                            '--issued-at','2026-12-27T09:00:00Z','--expires-at','2026-12-27T10:00:00Z','--output',str(signed2)])
                    if code!=0:raise ValueError('branch response signing failed')
                    with redirect_stdout(StringIO()):
                        code=authority.main(['verify',*common2,'--attestation',str(signed2),
                            '--expected-attestation-sha256',authority.digest(signed2.read_bytes()),'--output',str(checked2)])
                    if code!=0:raise ValueError('branch response verification failed')
                    with redirect_stdout(StringIO()) as output:
                        code=authority.main(['record',*common2,'--attestation',str(signed2),
                            '--expected-attestation-sha256',authority.digest(signed2.read_bytes()),
                            '--report',str(checked2),'--expected-report-sha256',authority.digest(checked2.read_bytes()),
                            '--journal',str(target),'--expected-journal-id',selected['journal_id'],
                            '--expected-head-sha256',first['head_sha256']])
                    if code!=0:raise ValueError('branch response retention failed')
                    heads.append(json.loads(output.getvalue())['head_sha256'])
                originals=[path.read_bytes() for path in (left,right)];flags=[]
                for side,path,head in zip(('left','right'),(left,right),heads):
                    flags+=['--'+side,str(path),'--expected-'+side+'-head-sha256',head,
                            '--expected-'+side+'-backup-sha256',authority.digest(path.read_bytes())]
                flags+=['--expected-journal-id',selected['journal_id'],'--audience','fixture-recipient']
                report_path=root/'comparison.json'
                with redirect_stdout(StringIO()) as output:
                    code=comparison.main(['compare',*flags,'--output',str(report_path)])
                if code!=0:raise ValueError('backup comparison command failed')
                report=json.loads(report_path.read_bytes())
                with redirect_stdout(StringIO()):
                    code=comparison.main(['verify',*flags,'--comparison',str(report_path),
                        '--expected-comparison-sha256',authority.digest(report_path.read_bytes())])
                if code!=0:raise ValueError('backup comparison receipt failed')
                edited=report|dict(right_entries=report['right_entries'][:-1]);report_path.write_bytes(review._render(edited))
                with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
                    code=comparison.main(['verify',*flags,'--comparison',str(report_path),
                        '--expected-comparison-sha256',authority.digest(report_path.read_bytes())])
                if code!=2:raise ValueError('repinned omitted backup tail accepted')
                if originals!=[path.read_bytes() for path in (left,right)] or database.read_bytes()!=before:
                    raise ValueError('comparison changed supplied evidence')
                if report['relationship']!='diverged' or report['common_prefix_count']!=1:
                    raise ValueError('native branch relationship differed')
                return comparison._summary(report,'task_response_backup_comparison_exercise_passed',
                    complete_comparison_reproduced=True,repinned_omitted_tail_rejected=True,
                    native_sqlite=True,native_ed25519=True,artifacts_retained=False)
            if recover_backup:
                flags=['--audience','fixture-recipient','--expected-journal-id',selected['journal_id'],
                       '--expected-head-sha256',first['head_sha256']]
                backup=root/'backup.sqlite';restored=root/'restored.sqlite'
                with redirect_stdout(StringIO()) as output:
                    code=history.main(['backup',str(journal),'--output',str(backup),*flags])
                if code != 0:raise ValueError('backup command failed')
                backup_receipt=json.loads(output.getvalue());backup_bytes=backup.read_bytes()
                journal.unlink()
                with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
                    code=history.main(['restore',str(backup),'--output',str(restored),
                        '--expected-backup-sha256','0'*64,*flags])
                if code != 2 or restored.exists():raise ValueError('wrong backup pin published a restore')
                with redirect_stdout(StringIO()):
                    code=history.main(['restore',str(backup),'--output',str(restored),
                        '--expected-backup-sha256',backup_receipt['backup_sha256'],*flags])
                if code != 0 or restored.read_bytes()!=backup_bytes:raise ValueError('exact backup restore failed')
                second_response=review._render(response|dict(decision='needs_information',note='Synthetic follow-up after restore.'))
                response_path=root/'response2';response_path.write_bytes(second_response);response_path.chmod(0o600)
                common2=common.copy();common2[common2.index('--response')+1]=str(response_path)
                common2[common2.index('--expected-response-sha256')+1]=authority.digest(second_response)
                signed2,checked2=root/'attestation2',root/'checked2'
                with redirect_stdout(StringIO()):
                    code=authority.main(['sign',*common2,'--seed-file',str(root/'seed'),'--key-id','fixture-team-key',
                        '--issued-at','2026-12-27T09:00:00Z','--expires-at','2026-12-27T10:00:00Z','--output',str(signed2)])
                if code != 0:raise ValueError('follow-up signing failed')
                with redirect_stdout(StringIO()):
                    code=authority.main(['verify',*common2,'--attestation',str(signed2),
                        '--expected-attestation-sha256',authority.digest(signed2.read_bytes()),'--output',str(checked2)])
                if code != 0:raise ValueError('follow-up verification failed')
                with redirect_stdout(StringIO()) as output:
                    code=authority.main(['record',*common2,'--attestation',str(signed2),
                        '--expected-attestation-sha256',authority.digest(signed2.read_bytes()),
                        '--report',str(checked2),'--expected-report-sha256',authority.digest(checked2.read_bytes()),
                        '--journal',str(restored),'--expected-journal-id',selected['journal_id'],
                        '--expected-head-sha256',first['head_sha256']])
                if code != 0:raise ValueError('restored history did not accept verified successor')
                successor=json.loads(output.getvalue())
                selected_head=dict(expected_journal_id=selected['journal_id'],audience='fixture-recipient')
                if history.inspect(restored,expected_head_sha256=successor['head_sha256'],**selected_head)['event_count']!=2:
                    raise ValueError('restored successor history differs')
                try:history.inspect(backup,expected_head_sha256=successor['head_sha256'],**selected_head)
                except ValueError:pass
                else:raise ValueError('stale backup passed newer head')
                if (history.inspect(backup,expected_head_sha256=first['head_sha256'],**selected_head)['event_count']!=1
                        or backup.read_bytes()!=backup_bytes or journal.exists()):
                    raise ValueError('backup or removed original changed unexpectedly')
        if database.read_bytes() != before: raise ValueError('assessment changed')
    if recover_backup:
        return dict(status='response_history_recovery_exercise_passed',original_journal_removed=True,
            wrong_backup_pin_rejected=True,exact_bytes_restored=True,backup_event_count=1,restored_event_count=2,
            verified_successor_recorded=True,backup_unchanged=True,older_backup_rejects_newer_head=True,
            older_backup_accepts_older_head=True,latest_global_state_verified=False,historical_signatures_reverified=False,
            assessment_unchanged=True,native_sqlite=True,native_ed25519=True,accepted_ownership=False,
            remediation_performed=False,artifacts_retained=False)
    if retain_history:
        return dict(status='response_history_exercise_passed',event_count=1,exact_retry_recovered=True,
            complete_history_reproduced=True,assessment_unchanged=True,native_sqlite=True,native_ed25519=True,
            accepted_ownership=False,remediation_performed=False,artifacts_retained=False)
    return dict(status='task_authority_exercise_passed', enrolled_team_key_verified=True,
        supplied_decision='accept_proposal', revoked_key='rejected', assessment_unchanged=True,
        native_sqlite=True, native_ed25519=True, reviewer_identity_verified=False,
        team_consent_verified=False, accepted_ownership=False, remediation_performed=False)


if __name__ == '__main__': print(json.dumps(exercise(), sort_keys=True))
