"""Native SQLite backup/recovery under separately pinned closed-store checkpoints."""

from contextlib import redirect_stdout, redirect_stderr
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from database import ec2_task_recovery as recovery
from database import ec2_task_acceptance as tasks
from tests import test_ec2_task_acceptance as fixtures


def pin(raw):return hashlib.sha256(raw).hexdigest()


class TaskRecoveryTests(unittest.TestCase):
    def setUp(self):
        fixtures.TaskAcceptanceTests.setUp(self)
        self.empty = self.database.read_bytes()
        tasks.accept_capture(self.database,**self.inputs)
        self.original = self.database.read_bytes()
        self.checkpoint = self.root/'checkpoint.json'
        result = recovery.checkpoint(self.database,self.checkpoint,store_label='fixture-recipient')
        self.data = self.checkpoint.read_bytes()
        self.recovery_settings = dict(expected_checkpoint_sha256=result['checkpoint_sha256'],store_label='fixture-recipient')
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'));guard.start();self.addCleanup(guard.stop)

    def copy(self,source=None,destination=None,**changes):
        return recovery.copy_store(source or self.database,destination or self.root/'copy.sqlite',self.data,
                                   **(self.recovery_settings|changes))

    def test_exact_copy_and_restore_keep_consumed_task_and_complete_receipt(self):
        backup=self.root/'backup.sqlite';result=self.copy(destination=backup)
        self.assertEqual(result['acceptance_count'],1);self.assertFalse(result['stored_reviews_reverified'])
        receipt=tasks.read_acceptance(self.database,**self.selection)
        self.database.unlink()
        self.copy(backup,self.database,restoring=True)
        self.assertEqual(self.database.read_bytes(),self.original)
        self.assertEqual(tasks.read_acceptance(self.database,**self.selection),receipt)
        with self.assertRaises(tasks.TaskAlreadyAccepted):tasks.accept_capture(self.database,**self.inputs)
        self.assertEqual(backup.stat().st_mode&0o777,0o600)
        self.assertEqual(self.checkpoint.stat().st_mode&0o777,0o600)

    def test_newer_selected_checkpoint_rejects_old_empty_copy(self):
        old=self.root/'old.sqlite';old.write_bytes(self.empty);old.chmod(0o600)
        with self.assertRaises(ValueError):self.copy(old,restoring=True)
        self.assertFalse((self.root/'copy.sqlite').exists())
        self.assertEqual(self.database.read_bytes(),self.original)
        # Reproduce the original gap without the new recovery checkpoint gate.
        self.assertEqual(tasks.accept_capture(old,**self.inputs)['status'],'ec2_task_capture_accepted')

    def test_post_checkpoint_acceptance_requires_a_new_checkpoint(self):
        next_id='fixture-task-next'
        raw=json.dumps(self.request|dict(task_id=next_id),sort_keys=True).encode()
        changed=fixtures.TaskAcceptanceTests.signed_inputs(self,raw,next_id)
        tasks.accept_capture(self.database,**changed)
        with self.assertRaises(ValueError):self.copy()
        next_checkpoint=self.root/'next.json'
        result=recovery.checkpoint(self.database,next_checkpoint,store_label='fixture-recipient')
        self.assertEqual(result['acceptance_count'],2)
        self.assertNotEqual(result['checkpoint_sha256'],self.recovery_settings['expected_checkpoint_sha256'])
        recovery.copy_store(self.database,self.root/'next.sqlite',next_checkpoint.read_bytes(),
            expected_checkpoint_sha256=result['checkpoint_sha256'],store_label='fixture-recipient')
        # Selecting the old checkpoint still permits its old bytes. No freshness oracle is implied.
        old=self.root/'prior.sqlite';old.write_bytes(self.original);old.chmod(0o600)
        self.assertEqual(self.copy(old)['acceptance_count'],1)

    def test_same_count_different_consumed_identity_is_not_interchangeable(self):
        other=self.root/'other.sqlite';tasks.initialize(other)
        next_id='other-task';raw=json.dumps(self.request|dict(task_id=next_id),sort_keys=True).encode()
        tasks.accept_capture(other,**fixtures.TaskAcceptanceTests.signed_inputs(self,raw,next_id))
        with self.assertRaises(ValueError):self.copy(other)

    def test_checkpoint_pin_precedes_json_or_database_interpretation(self):
        with patch.object(recovery,'_closed',side_effect=AssertionError('no database read')):
            with self.assertRaises(ValueError):self.copy(expected_checkpoint_sha256='0'*64)
        with patch.object(recovery.json,'loads',side_effect=AssertionError('no JSON parse')):
            with self.assertRaises(ValueError):self.copy(expected_checkpoint_sha256='0'*64)

    def test_complete_checkpoint_fields_and_counts_are_reproduced(self):
        for field,value in (('acceptance_count',2),('acceptance_state_sha256','0'*64),
                ('stored_reviews_reverified',True),('requires_quiesced_writers',False),
                ('schema_version',True),('database_size_bytes',True),('extra','untrusted')):
            document=json.loads(self.data);document[field]=value;data=json.dumps(document).encode()
            with self.subTest(field=field),self.assertRaises(ValueError):
                recovery.copy_store(self.database,self.root/'edited.sqlite',data,
                    **(self.recovery_settings|dict(expected_checkpoint_sha256=pin(data))))
            self.assertFalse((self.root/'edited.sqlite').exists())
        with self.assertRaises(ValueError):self.copy(store_label='other-recipient')
        with self.assertRaises(ValueError):recovery._selected_checkpoint(
            b'{"schema_version":1,"schema_version":1}',pin(b'{"schema_version":1,"schema_version":1}'),'fixture-recipient')

    def test_checkpoint_refuses_corrupt_receipt_and_wrong_schema(self):
        for mutation in ('receipt','schema'):
            source=self.root/(mutation+'.sqlite');source.write_bytes(self.original);source.chmod(0o600)
            connection=sqlite3.connect(source)
            try:
                if mutation=='receipt':connection.execute("UPDATE task_acceptance SET review_json='{}'")
                else:connection.execute('CREATE TABLE unrelated(value TEXT)')
                connection.commit()
            finally:connection.close()
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):
                recovery.checkpoint(source,self.root/(mutation+'.json'),store_label='fixture-recipient')
            self.assertFalse((self.root/(mutation+'.json')).exists())

    def test_open_sidecars_permissions_links_and_existing_outputs_reject(self):
        for suffix in ('-journal','-wal','-shm'):
            sidecar=Path(str(self.database)+suffix);sidecar.touch()
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):self.copy()
            sidecar.unlink()
        self.database.chmod(0o644)
        with self.assertRaises(ValueError):self.copy()
        self.database.chmod(0o600)
        link=self.root/'alias';link.symlink_to(self.database)
        with self.assertRaises(OSError):self.copy(link)
        link.unlink();os.link(self.database,link)
        with self.assertRaises(ValueError):self.copy()
        link.unlink()
        output=self.root/'existing';output.write_bytes(b'preserve')
        with self.assertRaises(ValueError):self.copy(destination=output)
        self.assertEqual(output.read_bytes(),b'preserve')
        with self.assertRaises(ValueError):recovery.checkpoint(self.database,self.checkpoint,store_label='fixture-recipient')
        self.assertEqual(self.checkpoint.read_bytes(),self.data)

    def test_destination_sidecars_are_preserved_and_block_restore(self):
        destination=self.root/'restore.sqlite'
        for suffix in ('-journal','-wal','-shm'):
            sidecar=Path(str(destination)+suffix);sidecar.write_bytes(b'preserve')
            with self.subTest(suffix=suffix),self.assertRaises(ValueError):self.copy(destination=destination,restoring=True)
            self.assertFalse(destination.exists());self.assertEqual(sidecar.read_bytes(),b'preserve')
            sidecar.unlink()

    def test_publication_uses_verified_capture_even_if_source_path_changes(self):
        inspect=recovery._inspect
        def replace_path(data):
            result=inspect(data)
            # Cooperative capture is required; a later read must never substitute new bytes.
            self.database.write_bytes(self.empty)
            return result
        with patch.object(recovery,'_inspect',side_effect=replace_path):self.copy()
        self.assertEqual((self.root/'copy.sqlite').read_bytes(),self.original)

    def test_failed_publish_preserves_inputs_and_cleans_temporary_file(self):
        before=set(self.root.iterdir())
        with patch.object(recovery.os,'link',side_effect=OSError('synthetic unavailable destination')):
            with self.assertRaises(OSError):self.copy()
        self.assertEqual(set(self.root.iterdir()),before)
        self.assertEqual(self.database.read_bytes(),self.original)

    def test_cli_checkpoint_backup_restore_and_sanitized_error(self):
        make=['checkpoint',str(self.database),'--output',str(self.root/'cli.json'),'--store-label','fixture-recipient']
        out,err=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(err):self.assertEqual(recovery.main(make),0)
        result=json.loads(out.getvalue());self.assertNotIn(str(self.root),out.getvalue())
        args=[str(self.database),str(self.root/'cli.json'),'--output',str(self.root/'cli.sqlite'),
              '--store-label','fixture-recipient','--expected-checkpoint-sha256',result['checkpoint_sha256']]
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):self.assertEqual(recovery.main(['backup',*args]),0)
        before=(self.root/'cli.sqlite').read_bytes()
        out,err=StringIO(),StringIO()
        with redirect_stdout(out),redirect_stderr(err):self.assertEqual(recovery.main(['restore',*args]),2)
        self.assertEqual(out.getvalue(),'');self.assertNotIn(str(self.root),err.getvalue())
        self.assertEqual((self.root/'cli.sqlite').read_bytes(),before)

    def test_complete_native_exercise(self):
        result=recovery.exercise()
        self.assertTrue(result['older_store_rejected']);self.assertTrue(result['repeated_task_rejected'])
        self.assertFalse(result['global_one_time_use_established'])
