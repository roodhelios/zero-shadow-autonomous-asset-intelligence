"""Identity-bound exact-state recovery, including stale-selection limitations."""

from contextlib import redirect_stderr,redirect_stdout
import hashlib
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from database import ec2_enrolled_journal as enrolled
from database import ec2_enrolled_recovery as recovery
from database import ec2_task_acceptance as tasks


class EnrolledRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.database=self.root/'journal.sqlite';self.mirror=self.root/'mirror.sqlite'
        enrolled.initialize(self.database);tasks.initialize(self.mirror);self.inputs,_=tasks._fixture_inputs()
        self.path=self.root/'enrollment.json'
        created=enrolled.enroll(self.database,self.path,**{k:self.inputs[k] for k in
            ('scope','account','region','audience')})
        self.enrollment=self.path.read_bytes();self.settings=dict(expected_enrollment_sha256=created['enrollment_sha256'])
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'))
        guard.start();self.addCleanup(guard.stop)

    def checkpoint(self,name='checkpoint.json'):
        p=self.root/name;r=recovery.checkpoint(self.database,p,self.enrollment,**self.settings)
        return p.read_bytes(),self.settings|dict(expected_checkpoint_sha256=r['checkpoint_sha256'])

    def test_complete_recovery_exercise(self):
        r=recovery.exercise();self.assertTrue(r['duplicate_rejected']);self.assertTrue(r['mirror_receipt_recovered'])
        self.assertFalse(r['latest_checkpoint_verified'])

    def test_newer_selected_checkpoint_rejects_older_database(self):
        old=self.root/'old.sqlite';old.write_bytes(self.database.read_bytes());old.chmod(0o600)
        enrolled.accept(self.database,self.mirror,self.enrollment,**self.settings,**self.inputs)
        raw,options=self.checkpoint()
        with self.assertRaises(ValueError):recovery.copy_store(old,self.root/'restore.sqlite',self.enrollment,raw,**options)
        self.assertFalse((self.root/'restore.sqlite').exists())

    def test_different_identity_cannot_substitute_even_for_empty_journal(self):
        raw,options=self.checkpoint();other=self.root/'other.sqlite';enrolled.initialize(other)
        with self.assertRaises(ValueError):recovery.copy_store(other,self.root/'out.sqlite',self.enrollment,raw,**options)

    def test_bad_checkpoint_pin_precedes_store_access(self):
        raw,options=self.checkpoint();options['expected_checkpoint_sha256']='0'*64
        with patch.object(recovery.recovery,'_closed',side_effect=AssertionError('opened early')):
            with self.assertRaises(ValueError):recovery.copy_store(self.database,self.root/'out.sqlite',
                self.enrollment,raw,**options)

    def test_stale_valid_checkpoint_cannot_recover_later_consumption(self):
        raw,options=self.checkpoint();backup=self.root/'old-backup.sqlite'
        recovery.copy_store(self.database,backup,self.enrollment,raw,**options)
        enrolled.accept(self.database,self.mirror,self.enrollment,**self.settings,**self.inputs)
        restored=self.root/'stale-restore.sqlite'
        result=recovery.copy_store(backup,restored,self.enrollment,raw,restoring=True,**options)
        other_mirror=self.root/'other-mirror.sqlite';tasks.initialize(other_mirror)
        enrolled.accept(restored,other_mirror,self.enrollment,**self.settings,**self.inputs)
        self.assertFalse(result['latest_checkpoint_verified'])

    def test_existing_destination_and_sidecar_are_preserved(self):
        raw,options=self.checkpoint();output=self.root/'existing.sqlite';output.write_bytes(b'preserve')
        with self.assertRaises(ValueError):recovery.copy_store(self.database,output,self.enrollment,raw,**options)
        self.assertEqual(output.read_bytes(),b'preserve')
        output.unlink();sidecar=Path(str(output)+'-wal');sidecar.write_bytes(b'preserve')
        with self.assertRaises(ValueError):recovery.copy_store(self.database,output,self.enrollment,raw,**options)
        self.assertEqual(sidecar.read_bytes(),b'preserve')

    def test_cli_checkpoint_backup_restore(self):
        checkpoint=self.root/'cli.json';backup=self.root/'backup.sqlite';restored=self.root/'restored.sqlite'
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(recovery.main(['checkpoint',str(self.database),str(self.path),'--output',str(checkpoint),
                '--expected-enrollment-sha256',self.settings['expected_enrollment_sha256']]),0)
        for command,source,dest in [('backup',self.database,backup),('restore',backup,restored)]:
            with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
                self.assertEqual(recovery.main([command,str(source),str(self.path),str(checkpoint),
                    '--output',str(dest),'--expected-enrollment-sha256',self.settings['expected_enrollment_sha256'],
                    '--expected-checkpoint-sha256',hashlib.sha256(checkpoint.read_bytes()).hexdigest()]),0)
        self.assertEqual(restored.read_bytes(),self.database.read_bytes())


if __name__=='__main__':unittest.main()
