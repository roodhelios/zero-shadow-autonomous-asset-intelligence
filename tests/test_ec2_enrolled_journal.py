"""Native enrolled journal boundaries with ephemeral task signatures and no services."""

from contextlib import redirect_stderr,redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from database import ec2_enrolled_journal as enrolled
from database import ec2_task_acceptance as tasks


class EnrolledJournalTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.database=self.root/'journal.sqlite';self.mirror=self.root/'mirror.sqlite'
        enrolled.initialize(self.database);tasks.initialize(self.mirror)
        self.inputs,_=tasks._fixture_inputs()
        self.selection={k:self.inputs[k] for k in tasks.IDENTITY}
        self.context={k:self.inputs[k] for k in ('scope','account','region','audience')}
        self.path=self.root/'enrollment.json';created=enrolled.enroll(self.database,self.path,**self.context)
        self.enrollment=self.path.read_bytes();self.options=dict(expected_enrollment_sha256=created['enrollment_sha256'])
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start();self.addCleanup(guard.stop)

    def accept(self,database=None,mirror=None,**changes):
        return enrolled.accept(database or self.database,mirror or self.mirror,self.enrollment,
                               **(self.options|self.inputs|changes))

    def test_accept_reopen_and_explicit_mirror_repair(self):
        old=self.mirror.read_bytes();result=self.accept()
        self.assertTrue(result['legacy_v1_writers_rejected']);self.assertFalse(result['global_writer_fencing'])
        self.mirror.write_bytes(old)
        with self.assertRaises(tasks.TaskAlreadyAccepted):self.accept()
        result=enrolled.sync(self.database,self.mirror,self.enrollment,**self.options,**self.selection)
        self.assertTrue(result['mirror_receipt_inserted'])
        self.assertFalse(enrolled.sync(self.database,self.mirror,self.enrollment,**self.options,
                                      **self.selection)['mirror_receipt_inserted'])
        self.assertEqual(tasks.read_acceptance(self.mirror,**self.selection)['review_sha256'],result['review_sha256'])

    def test_different_journal_or_swapped_role_rejects_without_consumption(self):
        other=self.root/'other.sqlite';enrolled.initialize(other)
        before=other.read_bytes()
        with self.assertRaises(ValueError):self.accept(database=other)
        self.assertEqual(other.read_bytes(),before)
        with self.assertRaises(ValueError):self.accept(database=self.mirror,mirror=self.database)

    def test_legacy_consumer_and_legacy_mirror_reader_refuse_v2_format(self):
        before=self.database.read_bytes()
        with self.assertRaises(ValueError):tasks.accept_capture(self.database,**self.inputs)
        with self.assertRaises(ValueError):tasks.read_acceptance(self.database,**self.selection)
        self.assertEqual(self.database.read_bytes(),before)

    def test_wrong_pin_before_signature_or_database_review(self):
        with patch.object(tasks,'verify_issued_capture',side_effect=AssertionError('verified early')):
            with self.assertRaises(ValueError):self.accept(expected_enrollment_sha256='0'*64)

    def test_context_mismatch_and_modified_enrollment_are_not_accepted(self):
        before=self.database.read_bytes()
        with self.assertRaises(ValueError):self.accept(audience='different-recipient')
        value=json.loads(self.enrollment);value['purpose']='working-mirror'
        raw=enrolled._encode(value)
        with self.assertRaises(ValueError):enrolled.accept(self.database,self.mirror,raw,
            expected_enrollment_sha256=__import__('hashlib').sha256(raw).hexdigest(),**self.inputs)
        self.assertEqual(before,self.database.read_bytes())

    def test_mirror_failure_keeps_committed_authoritative_receipt(self):
        with patch.object(enrolled,'sync',side_effect=OSError('injected failure')):
            with self.assertRaises(OSError):self.accept()
        with self.assertRaises(tasks.TaskAlreadyAccepted):self.accept()
        self.assertTrue(enrolled.sync(self.database,self.mirror,self.enrollment,**self.options,
                                     **self.selection)['mirror_receipt_inserted'])

    def test_cloned_identity_does_not_establish_global_exclusivity(self):
        cloned=self.root/'clone.sqlite';cloned.write_bytes(self.database.read_bytes());cloned.chmod(0o600)
        mirror=self.root/'other-mirror.sqlite';tasks.initialize(mirror)
        self.accept()
        result=self.accept(database=cloned,mirror=mirror)
        self.assertFalse(result['global_one_time_use_established'])

    def test_enrollment_strict_schema_and_canonical_bytes(self):
        from hashlib import sha256
        variants=[self.enrollment+b' ',self.enrollment.replace(b'"schema_version":1',
            b'"schema_version":true'),self.enrollment.replace(b'"schema_version":1',
            b'"schema_version":1,"schema_version":1'),b'x'*(enrolled.ENROLLMENT_LIMIT+1)]
        for raw in variants:
            with self.assertRaises(ValueError):enrolled._selected(raw,sha256(raw).hexdigest())
        with self.assertRaises(ValueError):enrolled.enroll(self.database,self.root/'wrong.json',
            **(self.context|dict(account='not-an-account')))

    def test_private_initialization_refuses_existing_and_sidecar_paths(self):
        self.assertEqual(self.database.stat().st_mode&0o777,0o600)
        with self.assertRaises(ValueError):enrolled.initialize(self.database)
        fresh=self.root/'fresh.sqlite';sidecar=Path(str(fresh)+'-journal');sidecar.write_bytes(b'preserve')
        with self.assertRaises(ValueError):enrolled.initialize(fresh)
        self.assertEqual(sidecar.read_bytes(),b'preserve');self.assertFalse(fresh.exists())

    def test_two_native_processes_share_one_consumption_boundary(self):
        import base64
        code='''import base64,json,sys
from database.ec2_enrolled_journal import accept
from database.ec2_task_acceptance import TaskAlreadyAccepted
d=json.load(sys.stdin)
for k in ('export','roster','request','issuance','issuer_policy','claim','collector_policy'):
 d['inputs'][k]=base64.b64decode(d['inputs'][k])
try:accept(d['database'],d['mirror'],base64.b64decode(d['enrollment']),
 expected_enrollment_sha256=d['pin'],**d['inputs'])
except TaskAlreadyAccepted:sys.exit(2)
'''
        children=[]
        for index in range(2):
            mirror=self.root/('child-'+str(index)+'.sqlite');tasks.initialize(mirror)
            payload=dict(database=str(self.database),mirror=str(mirror),
                enrollment=base64.b64encode(self.enrollment).decode(),pin=self.options['expected_enrollment_sha256'],
                inputs={k:base64.b64encode(v).decode() if type(v) is bytes else v for k,v in self.inputs.items()})
            child=subprocess.Popen([sys.executable,'-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE,text=True)
            child.stdin.write(json.dumps(payload));child.stdin.close();child.stdin=None;children.append(child)
        for child in children:
            _,errors=child.communicate(timeout=15);self.assertEqual(errors,'')
        self.assertEqual(sorted(c.returncode for c in children),[0,2])

    def test_cli_init_enroll_accept_and_sync(self):
        database=self.root/'cli.sqlite';enrollment=self.root/'cli.json'
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(enrolled.main(['init',str(database)]),0)
            args=['enroll',str(database),'--output',str(enrollment)]
            for k,v in self.context.items():args+=['--'+k,str(v)]
            self.assertEqual(enrolled.main(args),0)
        from hashlib import sha256
        originals=[]
        for name in ('export','roster','request','issuance','issuer_policy','claim','collector_policy'):
            p=self.root/(name+'.json');p.write_bytes(self.inputs[name]);originals.append(str(p))
        args=['accept',str(database),str(self.mirror),str(enrollment),*originals,
              '--expected-enrollment-sha256',sha256(enrollment.read_bytes()).hexdigest()]
        for k,v in self.inputs.items():
            if type(v) is not bytes:args+=['--'+k.replace('_','-'),str(v)]
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(enrolled.main(args),0)
        args=['sync',str(database),str(self.mirror),str(enrollment),'--expected-enrollment-sha256',
              sha256(enrollment.read_bytes()).hexdigest()]
        for k,v in self.selection.items():args+=['--'+k.replace('_','-'),str(v)]
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(enrolled.main(args),0)


if __name__=='__main__':unittest.main()
