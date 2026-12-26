"""Supplied task responses preserve finding lineage without granting ownership."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timezone
import hashlib
from io import StringIO
import json
import os
import sqlite3
import unittest
from unittest.mock import patch

from database import inventory_task_review as review
from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from tests import test_assessment_queue_export as fixtures

EXAMPLES = fixtures.EXAMPLES


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@unittest.skipUnless(os.name == 'posix', 'private evidence requires POSIX')
class TaskReviewTests(unittest.TestCase):
    def setUp(self):
        fixtures.AssessmentQueueTests.setUp(self)
        self.record = json.loads((EXAMPLES/'inventory-findings.jsonl').read_bytes())
        self.finding = self.record['finding']['finding_id']
        self.output = self.root/'packet.json'
        self.options = dict(expected_database_sha256=self.pin, as_of=date(2026, 11, 15), finding_id=self.finding)
        self.guard = patch('socket.socket', side_effect=AssertionError('network forbidden'))
        self.guard.start(); self.addCleanup(self.guard.stop)

    def packet(self):
        result = review.prepare_packet(self.database, self.original.read_bytes(), self.output, **self.options)
        raw = self.output.read_bytes()
        self.assertEqual(result['packet_sha256'], digest(raw))
        return raw

    def response(self, raw, **changes):
        value = json.loads(raw)['response_template']
        value.update(packet_sha256=digest(raw), reviewer_ref='synthetic-reviewer',
                     decision='needs_information', note='Synthetic request for independently reviewed team consent.')
        return review._render(value | changes)

    def verify(self, packet, response, **changes):
        return review.verify_response(self.database, self.original.read_bytes(), packet, response,
            **(self.options | dict(expected_packet_sha256=digest(packet),
                                   expected_response_sha256=digest(response)) | changes))

    def retain(self, records):
        discovery = self.root/'new-discovery.sqlite'
        store_export(self.original, discovery, scope='synthetic',
                     observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        self.database = self.root/'new-assessment.sqlite'
        retain_assessment(discovery, ('\n'.join(json.dumps(r) for r in records)+'\n').encode(),
            (EXAMPLES/'ownership-directory.json').read_bytes(), self.database,
            as_of=date(2026, 10, 23), assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc),
            export_data=self.original.read_bytes())
        self.before = self.database.read_bytes()
        self.options['expected_database_sha256'] = digest(self.before)

    def test_complete_native_workflow_and_supplied_decisions_leave_database_unchanged(self):
        raw = self.packet(); packet = json.loads(raw)
        self.assertEqual(packet['selected_item']['finding_id'], self.finding)
        self.assertEqual(packet['total_finding_count'], 1)
        self.assertEqual(packet['response_template']['decision'], 'not_reviewed')
        self.assertEqual(packet['response_template']['reviewer_ref'], '')
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        for decision in ('accept_proposal', 'decline_proposal', 'needs_information'):
            with self.subTest(decision=decision):
                response = self.response(raw, decision=decision)
                result = self.verify(raw, response)
                self.assertEqual(result['status'], 'task_review_response_reproduced')
                self.assertEqual(result['supplied_decision'], decision)
                for field in ('accepted_ownership', 'remediation_performed', 'reviewer_identity_verified', 'team_consent_verified'):
                    self.assertFalse(result[field])
                self.assertNotIn('synthetic-reviewer', json.dumps(result))
                self.assertNotIn('Synthetic request', json.dumps(result))
        self.assertEqual(self.database.read_bytes(), self.before)

    def test_blank_template_and_invalid_or_oversized_response_reject(self):
        raw = self.packet()
        with self.assertRaises(ValueError): self.verify(raw, review._render(json.loads(raw)['response_template']))
        cases = [dict(schema_version=True), dict(review_type='other'), dict(finding_id='other'),
            dict(team_id='other'), dict(packet_sha256='0'*64), dict(reviewer_ref='a'),
            dict(reviewer_ref='private reference'), dict(decision='not_reviewed'), dict(decision=True),
            dict(note=' '), dict(note='x'*1025), dict(note=False), dict(extra='unexpected')]
        for change in cases:
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                self.verify(raw, self.response(raw, **change))
        missing = json.loads(self.response(raw)); del missing['note']
        with self.assertRaises(ValueError): self.verify(raw, review._render(missing))
        with self.assertRaises(ValueError): self.verify(raw, b' '*(review.MAX_RESPONSE_BYTES+1))

    def test_both_independent_pins_precede_parsing_and_database_access(self):
        with patch.object(review, '_json', side_effect=AssertionError('must not parse')):
            for raw, response, changes in [(b'bad', b'bad', dict(expected_packet_sha256='0'*64)),
                    (b'bad', b'bad', dict(expected_response_sha256='0'*64))]:
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    self.verify(raw, response, **changes)

    def test_changed_packet_fields_reject_even_after_repin(self):
        raw = self.packet()
        for key, value in [('total_finding_count', 99), ('database_sha256', '0'*64),
                           ('as_of', '2026-11-16'), ('complete_queue_sha256', '0'*64), ('extra', True)]:
            value = json.loads(raw) | {key: value}
            changed = review._render(value)
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(changed, self.response(changed))
        value = json.loads(raw); value['selected_item']['priority'] = 'P3'
        changed = review._render(value)
        with self.assertRaises(ValueError): self.verify(changed, self.response(changed))

    def test_duplicate_json_keys_and_nonfinite_json_reject(self):
        raw = self.packet()
        for changed in [raw[:-2]+b',"schema_version":1}\n', b'{"value":NaN}']:
            with self.subTest(changed=len(changed)), self.assertRaises(ValueError):
                self.verify(changed, self.response(raw))
        response = self.response(raw)
        changed = response[:-2]+b',"note":"duplicate"}\n'
        with self.assertRaises(ValueError): self.verify(raw, changed)

    def test_original_date_and_material_database_changes_reject(self):
        raw = self.packet(); response = self.response(raw)
        with self.assertRaises(ValueError): self.verify(raw, response, as_of=date(2026, 11, 16))
        with self.assertRaises(ValueError):
            review.verify_response(self.database, self.original.read_bytes()+b'\n', raw, response,
                expected_packet_sha256=digest(raw), expected_response_sha256=digest(response), **self.options)
        with sqlite3.connect(self.database) as connection:
            connection.execute('DROP TRIGGER remediation_plans_no_update')
            connection.execute("UPDATE remediation_plans SET priority='P3'")
        self.options['expected_database_sha256'] = digest(self.database.read_bytes())
        with self.assertRaises(ValueError): self.verify(raw, response)

    def test_exact_finding_selection_and_complete_queue_reference(self):
        second = json.loads(json.dumps(self.record)); second['finding']['finding_id'] = 'second-finding'
        self.retain([self.record, second])
        raw = self.packet(); packet = json.loads(raw)
        self.assertEqual(packet['total_finding_count'], 2)
        selected = review.build_packet(self.database, self.original.read_bytes(),
            **(self.options | dict(finding_id='second-finding')))
        self.assertEqual(selected['complete_queue_sha256'], packet['complete_queue_sha256'])
        for finding in ('missing', '', None):
            with self.subTest(finding=finding), self.assertRaises(ValueError):
                review.build_packet(self.database, self.original.read_bytes(), **(self.options | dict(finding_id=finding)))

    def test_unmatched_routing_allows_information_request_but_not_acceptance(self):
        self.record['asset_tags'] = {}; self.retain([self.record])
        raw = self.packet()
        self.assertIsNone(json.loads(raw)['response_template']['team_id'])
        self.assertEqual(self.verify(raw, self.response(raw))['supplied_decision'], 'needs_information')
        with self.assertRaises(ValueError): self.verify(raw, self.response(raw, decision='accept_proposal'))

    def test_existing_output_and_failed_preparation_preserve_files(self):
        self.output.write_bytes(b'private prior file')
        with self.assertRaises(FileExistsError): self.packet()
        self.assertEqual(self.output.read_bytes(), b'private prior file')
        self.output.unlink()
        with self.assertRaises(ValueError):
            review.prepare_packet(self.database, self.original.read_bytes(), self.output,
                **(self.options | dict(expected_database_sha256='0'*64)))
        self.assertFalse(self.output.exists())

    def test_cli_end_to_end_and_fixed_private_failure(self):
        common = [str(self.database), '--export', str(self.original), '--expected-database-sha256',
                  self.options['expected_database_sha256'], '--as-of', '2026-11-15', '--finding', self.finding]
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(review.main(['prepare', *common, '--output', str(self.output)]), 0)
        pin = json.loads(output.getvalue())['packet_sha256']
        response = self.root/'response.json'; response.write_bytes(self.response(self.output.read_bytes()))
        args = ['verify-response', *common, '--packet', str(self.output), '--response', str(response),
                '--expected-packet-sha256', pin, '--expected-response-sha256', digest(response.read_bytes())]
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(review.main(args), 0)
        self.assertEqual(json.loads(output.getvalue())['supplied_decision'], 'needs_information')
        args[-1] = '0'*64
        with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors:
            self.assertEqual(review.main(args), 2)
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(errors.getvalue(), 'error: task review did not reproduce; check private evidence, selections, pins and response\n')
        self.assertEqual(self.database.read_bytes(), self.before)

    def test_native_demo_leaves_acceptance_unverified(self):
        from engine.demo_task_review import exercise
        result = exercise()
        self.assertEqual(result['status'], 'task_review_exercise_passed')
        self.assertEqual(result['supplied_decision'], 'needs_information')
        self.assertEqual(result['unreviewed_template'], 'rejected')
        self.assertEqual(result['changed_original'], 'rejected')
        self.assertTrue(result['assessment_unchanged'])
        self.assertFalse(result['team_consent_verified'])
        self.assertFalse(result['accepted_ownership'])
        self.assertFalse(result['remediation_performed'])

    def test_prepare_response_cli_replays_packet_and_stays_unreviewed(self):
        raw = self.packet(); output = self.root/'unfinished.json'
        args = ['prepare-response', str(self.database), '--export', str(self.original),
            '--expected-database-sha256', self.options['expected_database_sha256'],
            '--as-of', '2026-11-15', '--finding', self.finding, '--packet', str(self.output),
            '--expected-packet-sha256', digest(raw), '--output', str(output)]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(review.main(args), 0)
        result = json.loads(out.getvalue()); response = json.loads(output.read_bytes())
        self.assertEqual(response['packet_sha256'], digest(raw))
        self.assertEqual(response['decision'], 'not_reviewed')
        self.assertEqual(response['reviewer_ref'], '')
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertFalse(result['review_completed']); self.assertFalse(result['accepted_ownership'])
        with self.assertRaises(ValueError): self.verify(raw, output.read_bytes())
        completed = response | dict(reviewer_ref='synthetic-reviewer', decision='needs_information',
                                    note='Synthetic bookkeeping response, not team consent.')
        self.assertEqual(self.verify(raw, review._render(completed))['supplied_decision'], 'needs_information')
        saved = output.read_bytes()
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()): self.assertEqual(review.main(args), 2)
        self.assertEqual(output.read_bytes(), saved)
        self.assertEqual(self.database.read_bytes(), self.before)

    def test_prepare_response_rejects_repinned_packet_and_stale_context_before_output(self):
        raw = self.packet(); output = self.root/'unfinished'
        changed = json.loads(raw); changed['total_finding_count'] += 1
        changed = review._render(changed)
        for data, options in [(changed, self.options),
                (raw, self.options | dict(as_of=date(2026, 11, 16))),
                (raw, self.options | dict(finding_id='missing'))]:
            with self.assertRaises(ValueError):
                review.prepare_response(self.database, self.original.read_bytes(), data, output,
                    expected_packet_sha256=digest(data), **options)
            self.assertFalse(output.exists())
        with patch.object(review, '_json', side_effect=AssertionError('must not parse')):
            with self.assertRaises(ValueError):
                review.prepare_response(self.database, self.original.read_bytes(), raw, output,
                    expected_packet_sha256='0'*64, **self.options)


if __name__ == '__main__': unittest.main()
