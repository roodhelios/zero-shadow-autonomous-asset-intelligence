"""A supplied recovery choice cannot erase a tail or authorize a store replacement."""

from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from database import inventory_response_acceptance as acceptance
from database import inventory_response_history_compare as history
from database import inventory_recovery_decision as decision
from database.inventory_identity_responses import _digest, _json
from engine.demo_response_acceptance import inputs
from engine.demo_response_history_compare import revision


class DecisionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.arguments,self.signer = inputs(self.root,return_signer=True)
        self.left,self.right = self.root/'left.sqlite',self.root/'right.sqlite'
        acceptance.initialize(self.left)
        self.base = acceptance.accept_response(self.left,**self.arguments,expected_previous_sha256=None)['head_sha256']
        shutil.copyfile(self.left,self.right);self.right.chmod(0o600)
        self.heads = [acceptance.accept_response(path,**revision(self.arguments,self.signer,note),
            expected_previous_sha256=self.base)['head_sha256'] for path,note in
            ((self.left,'Synthetic left fork.'),(self.right,'Synthetic right fork.'))]
        self.comparison = _json(history.compare(self.left,self.right,
            expected_left_head_sha256=self.heads[0],expected_right_head_sha256=self.heads[1]))
        self.reason = b'Synthetic operator rationale. Preserve both original tails.\n'

    def options(self):
        return dict(expected_left_head_sha256=self.heads[0],expected_right_head_sha256=self.heads[1],
            expected_comparison_sha256=_digest(self.comparison),expected_reason_sha256=_digest(self.reason),
            selection='retain_left',operator_ref='fixture-operator')

    def create(self,**changes):
        with patch('socket.socket',side_effect=AssertionError('network forbidden')):
            return decision.create(self.left,self.right,self.comparison,self.reason,**(self.options()|changes))

    def verify(self,record,**changes):
        return decision.verify(self.left,self.right,self.comparison,self.reason,record,
            expected_decision_sha256=_digest(record),**(self.options()|changes))

    def test_all_explicit_selections_preserve_both_tails_and_never_authorize(self):
        before = self.left.read_bytes(),self.right.read_bytes()
        for choice,head in (('retain_left',self.heads[0]),('retain_right',self.heads[1]),('defer',None)):
            record = self.create(selection=choice)
            self.assertEqual(record['proposed_head_sha256'],head)
            self.assertEqual(record['complete_comparison'],json.loads(self.comparison))
            self.assertEqual(record['supplied_reason'],self.reason.decode())
            for name in ('operator_authenticated','replacement_authorized','stores_changed','correlation_changed',
                         'automatic_action','globally_latest_verified'):
                self.assertIs(record[name],False)
            self.assertTrue(self.verify(_json(record),selection=choice)['complete_decision_reproduced'])
        self.assertEqual((self.left.read_bytes(),self.right.read_bytes()),before)

    def test_original_pins_and_invalid_selectors_precede_store_opening(self):
        for change in (dict(expected_comparison_sha256='0'*64),dict(expected_reason_sha256='0'*64),
                       dict(selection='longest'),dict(selection=True),dict(operator_ref='../outside')):
            with patch.object(history,'compare',side_effect=AssertionError('must not open')):
                with self.assertRaises(ValueError):self.create(**change)
        for change in (dict(expected_left_head_sha256='bad'),dict(expected_right_head_sha256='bad')):
            with patch.object(acceptance,'_open',side_effect=AssertionError('must not open')):
                with self.assertRaises(ValueError):self.create(**change)
        with patch.object(decision,'create',side_effect=AssertionError('must not interpret')):
            with self.assertRaises(ValueError):
                decision.verify(self.left,self.right,self.comparison,self.reason,b'{}',
                    expected_decision_sha256='0'*64,**self.options())

    def test_complete_comparison_must_reproduce_even_with_recomputed_pin(self):
        old = self.comparison
        for field in ('left_entries','right_entries','relationship','scope_sha256','winner_selected'):
            altered = json.loads(old);del altered[field];self.comparison = _json(altered)
            with self.assertRaises(ValueError):self.create()
        self.comparison = old
        for change in (dict(expected_left_head_sha256=self.base),dict(expected_right_head_sha256=self.base)):
            with self.assertRaises(ValueError):self.create(**change)
        self.left,self.right = self.right,self.left;self.heads.reverse()
        with self.assertRaises(ValueError):self.create()

    def test_repinned_record_cannot_change_reason_choice_flags_or_omit_history(self):
        record = self.create()
        for field,value in (('supplied_reason','different'),('supplied_selection','retain_right'),
                            ('proposed_head_sha256',self.heads[1]),('replacement_authorized',True),
                            ('schema_version',True),('extra',True),('complete_comparison',{})):
            changed = dict(record);changed[field] = value
            with self.assertRaises(ValueError):self.verify(_json(changed))
        self.reason = b'A different independently selected explanation.'
        with self.assertRaises(ValueError):self.verify(_json(record))
        self.reason = record['supplied_reason'].encode()
        with self.assertRaises(ValueError):self.verify(_json(record),operator_ref='another-operator')

    def test_reason_and_received_json_are_bounded_strict_and_nonempty(self):
        original = self.reason
        for raw in (b'',b' \n',b'\xff',b'\x00private',b'\x7f',b'x'*(decision.MAX_REASON_BYTES+1)):
            self.reason = raw
            with self.assertRaises(ValueError):self.create()
        self.reason = original
        old = self.comparison
        for data in (b'{"a":1,"a":2}',b'{"a":NaN}',b'\xff',b'[]'):
            self.comparison = data
            with self.assertRaises(ValueError):self.create()
        self.comparison = old
        with patch.object(decision,'MAX_DECISION_BYTES',1),self.assertRaises(ValueError):self.create()
        for data in (b'{"a":1,"a":2}',b'{"a":Infinity}',b'[]'):
            with self.assertRaises(ValueError):self.verify(data)

    def test_same_and_prefix_histories_are_recorded_without_ranking(self):
        self.right.unlink();shutil.copyfile(self.left,self.right);self.right.chmod(0o600);self.heads[1]=self.heads[0]
        self.comparison = _json(history.compare(self.left,self.right,
            expected_left_head_sha256=self.heads[0],expected_right_head_sha256=self.heads[1]))
        self.assertEqual(self.create()['complete_comparison']['relationship'],'same_history')
        self.heads[1] = acceptance.accept_response(self.right,**revision(self.arguments,self.signer,'Synthetic next.'),
            expected_previous_sha256=self.heads[1])['head_sha256']
        self.comparison = _json(history.compare(self.left,self.right,
            expected_left_head_sha256=self.heads[0],expected_right_head_sha256=self.heads[1]))
        self.assertEqual(self.create(selection='defer')['complete_comparison']['relationship'],'left_is_prefix')
        self.assertFalse(self.create()['replacement_authorized'])

    def cli_args(self):
        report,reason = self.root/'comparison.json',self.root/'reason.txt'
        report.write_bytes(self.comparison);reason.write_bytes(self.reason)
        return ['--left',str(self.left),'--right',str(self.right),'--comparison',str(report),'--reason',str(reason),
            '--expected-left-head-sha256',self.heads[0],'--expected-right-head-sha256',self.heads[1],
            '--expected-comparison-sha256',_digest(self.comparison),'--expected-reason-sha256',_digest(self.reason),
            '--selection','retain_left','--operator-ref','fixture-operator']

    def test_cli_private_nooverwrite_minimized_output_and_no_partial_record(self):
        args = self.cli_args();output=self.root/'proposal.json';before=self.left.read_bytes(),self.right.read_bytes()
        with redirect_stdout(StringIO()) as out:self.assertEqual(decision.main(['create',*args,'--output',str(output)]),0)
        for value in (str(self.root),'fixture-operator','Synthetic operator',self.heads[0]):self.assertNotIn(value,out.getvalue())
        retained=output.read_bytes();self.assertEqual(output.stat().st_mode&0o777,0o600)
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()) as err:
            self.assertEqual(decision.main(['create',*args,'--output',str(output)]),2)
        self.assertNotIn(str(self.root),err.getvalue());self.assertEqual(output.read_bytes(),retained)
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(decision.main(['verify',*args,'--decision',str(output),'--expected-decision-sha256',_digest(retained)]),0)
        self.assertNotIn('fixture-operator',out.getvalue())
        self.assertEqual((self.left.read_bytes(),self.right.read_bytes()),before)
        output.unlink()
        with patch.object(decision,'MAX_DECISION_BYTES',1),redirect_stderr(StringIO()):
            self.assertEqual(decision.main(['create',*args,'--output',str(output)]),2)
        self.assertFalse(output.exists())

    def test_cli_early_record_pin_and_symlink_boundaries(self):
        args=self.cli_args();record=_json(self.create());path=self.root/'proposal';path.write_bytes(record)
        calls=[]
        def read(p,limit):
            calls.append(p);self.assertEqual(p,path);return record
        with patch.object(decision,'_read_data',side_effect=read),redirect_stderr(StringIO()):
            self.assertEqual(decision.main(['verify',*args,'--decision',str(path),'--expected-decision-sha256','0'*64]),2)
        self.assertEqual(calls,[path])
        link=self.root/'link';link.symlink_to(path)
        with redirect_stderr(StringIO()):
            self.assertEqual(decision.main(['verify',*args,'--decision',str(link),'--expected-decision-sha256',_digest(record)]),2)
        alias=self.root/'store-link';alias.symlink_to(self.right)
        with self.assertRaises(OSError):
            decision.create(self.left,alias,self.comparison,self.reason,**self.options())

    def test_real_create_and_verify_without_optional_dependencies(self):
        args = self.cli_args();output = self.root/'dependency-free.json'
        root = Path(__file__).resolve().parents[1]
        prefix = [sys.executable,'-S','-m','engine','inventory','recovery-proposal']
        child = subprocess.run([*prefix,'create',*args,'--output',str(output)],cwd=root,
            capture_output=True,text=True,timeout=20)
        self.assertEqual(child.returncode,0,child.stderr)
        child = subprocess.run([*prefix,'verify',*args,'--decision',str(output),
            '--expected-decision-sha256',_digest(output.read_bytes())],cwd=root,
            capture_output=True,text=True,timeout=20)
        self.assertEqual(child.returncode,0,child.stderr)
        self.assertTrue(json.loads(child.stdout)['complete_decision_reproduced'])

    def test_dependency_free_help_and_real_native_demo(self):
        root=Path(__file__).resolve().parents[1]
        for args in (['-S','-m','engine','inventory','recovery-proposal','--help'],
                     ['-m','engine','inventory','recovery-proposal','demo']):
            child=subprocess.run([sys.executable,*args],cwd=root,capture_output=True,text=True,timeout=30)
            self.assertEqual(child.returncode,0,child.stderr)
            if args[-1]=='demo':
                result=json.loads(child.stdout);self.assertTrue(result['complete_decision_reproduced'])
                self.assertTrue(result['repinned_omitted_tail_rejected']);self.assertFalse(result['stores_changed'])


if __name__ == '__main__':unittest.main()
