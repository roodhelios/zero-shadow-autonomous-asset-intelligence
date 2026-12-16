"""Compare actual accepted histories without silently replacing or trusting either fork."""

from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from database import inventory_response_history_compare as history
from database import inventory_response_acceptance as acceptance
from database import inventory_response_authority as authority
from engine.demo_response_acceptance import inputs
from engine.demo_response_history_compare import revision, exercise


class HistoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.arguments, self.signer = inputs(self.root, return_signer=True)
        self.left, self.right = self.root / 'left.sqlite', self.root / 'right.sqlite'
        acceptance.initialize(self.left)
        self.base = acceptance.accept_response(self.left, **self.arguments, expected_previous_sha256=None)['head_sha256']
        shutil.copyfile(self.left, self.right); self.right.chmod(0o600)
        self.left_head = self.right_head = self.base

    def append(self, side, text):
        data = revision(self.arguments, self.signer, text)
        head = acceptance.accept_response(getattr(self, side), **data,
            expected_previous_sha256=getattr(self, side + '_head'))['head_sha256']
        setattr(self, side + '_head', head)

    def compare(self):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            return history.compare(self.left, self.right, expected_left_head_sha256=self.left_head,
                expected_right_head_sha256=self.right_head)

    def test_identical_prefix_and_reversed_prefix_preserve_all_references(self):
        self.assertEqual(self.compare()['relationship'], 'same_history')
        self.append('right', 'Synthetic revised hypothesis. Source review needed.')
        report = self.compare()
        self.assertEqual(report['relationship'], 'left_is_prefix')
        self.assertEqual(report['common_ancestor_sha256'], self.base)
        self.assertEqual((len(report['left_entries']), len(report['right_entries'])), (1,2))
        reverse = history.compare(self.right, self.left, expected_left_head_sha256=self.right_head,
            expected_right_head_sha256=self.left_head)
        self.assertEqual(reverse['relationship'], 'right_is_prefix')

    def test_fork_retains_both_tails_without_selecting_winner_or_reverifying(self):
        self.append('left', 'Synthetic left hypothesis needing recollection.')
        self.append('right', 'Synthetic right hypothesis needing separate review.')
        before = self.left.read_bytes(), self.right.read_bytes()
        with patch.object(authority, 'verify_response', side_effect=AssertionError('historical comparison only')):
            report = self.compare()
        self.assertEqual(report['relationship'], 'diverged')
        self.assertEqual(report['common_prefix_count'], 1)
        self.assertEqual(report['common_ancestor_sha256'], self.base)
        self.assertNotEqual(report['left_entries'][1]['review_sha256'], report['right_entries'][1]['review_sha256'])
        self.assertTrue(report['stored_reviews_not_reverified'])
        for name in ('winner_selected','stores_changed','correlation_changed','globally_latest_verified','automatic_action'):
            self.assertFalse(report[name])
        self.assertEqual((self.left.read_bytes(),self.right.read_bytes()), before)
        encoded = json.dumps(report)
        self.assertNotIn('Synthetic left hypothesis', encoded)
        self.assertNotIn('fixture-recipient', encoded)
        self.assertNotIn('fixture-reviewer', encoded)

    def test_no_common_revision_is_explicit_not_an_empty_history(self):
        self.right.unlink(); acceptance.initialize(self.right)
        self.right_head = acceptance.accept_response(self.right,
            **revision(self.arguments,self.signer,'Synthetic independently selected first revision.'),
            expected_previous_sha256=None)['head_sha256']
        report = self.compare()
        self.assertEqual(report['relationship'], 'diverged')
        self.assertEqual(report['common_prefix_count'], 0)
        self.assertIsNone(report['common_ancestor_sha256'])

    def test_wrong_head_and_corrupt_complete_history_reject(self):
        self.left_head = '0' * 64
        with self.assertRaises(ValueError): self.compare()
        self.left_head = self.base
        self.append('right', 'Synthetic later response.')
        with sqlite3.connect(self.right) as connection:
            connection.execute("UPDATE response_acceptance SET review_json='{}' WHERE revision=1")
        with self.assertRaises(ValueError): self.compare()

    def test_cross_scope_and_empty_store_reject(self):
        enrollment = json.loads(self.arguments['enrollment_data'])
        enrollment['key_policy']['audience'] = 'another-recipient'
        from database.inventory_identity_responses import _digest, _json
        policy = _json(enrollment)
        options = {name:self.arguments[name] for name in ('expected_response_sha256','at')}
        options.update(enrollment_data=policy,expected_enrollment_sha256=_digest(policy),audience='another-recipient')
        claim = authority.sign_response(self.arguments['database'],self.arguments['export_data'],
            self.arguments['response_data'],**options,key_id='fixture-reviewer',seed=self.signer.encode(),
            issued_at=options['at'],expires_at='2026-12-15T13:00:00Z')
        self.right.unlink(); acceptance.initialize(self.right)
        self.right_head = acceptance.accept_response(self.right,
            **(self.arguments | options | dict(attestation_data=_json(claim))),
            expected_previous_sha256=None)['head_sha256']
        with self.assertRaisesRegex(ValueError, 'scopes'):
            self.compare()
        self.right.unlink(); acceptance.initialize(self.right)
        with self.assertRaises(ValueError): self.compare()
        with patch.object(acceptance, '_open', side_effect=AssertionError('malformed pins before opens')):
            with self.assertRaises(ValueError):
                history.compare(self.left,self.right,expected_left_head_sha256=self.base,expected_right_head_sha256='bad')

    def test_private_cli_nooverwrite_sanitized_errors_and_size_bound(self):
        output = self.root / 'comparison.json'
        args = ['compare','--left',str(self.left),'--right',str(self.right),
            '--expected-left-head-sha256',self.base,'--expected-right-head-sha256',self.base,'--output',str(output)]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(history.main(args), 0)
        self.assertNotIn(str(self.root), out.getvalue())
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        before = output.read_bytes()
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()) as errors:
            self.assertEqual(history.main(args), 2)
        self.assertNotIn(str(self.root), errors.getvalue())
        self.assertEqual(output.read_bytes(), before)
        output.unlink()
        with patch.object(history, 'MAX_REPORT_BYTES', 1), redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(history.main(args), 2)
        self.assertFalse(output.exists())

    def test_private_store_boundaries_and_root_demo(self):
        alias = self.root / 'alias'; alias.symlink_to(self.right)
        with self.assertRaises(OSError):
            history.compare(self.left,alias,expected_left_head_sha256=self.base,expected_right_head_sha256=self.base)
        self.assertEqual(exercise()['relationship'], 'diverged')
        root = Path(__file__).resolve().parents[1]
        for args in (['demo'], ['--help']):
            command = [sys.executable] + (['-S'] if args == ['--help'] else [])
            child = subprocess.run([*command,'-m','engine','inventory','response-history',*args],cwd=root,
                capture_output=True,text=True,timeout=30)
            self.assertEqual(child.returncode,0,child.stderr)


if __name__ == '__main__': unittest.main()
