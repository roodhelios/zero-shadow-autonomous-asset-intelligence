"""Native signed checkpoint delivery, local predecessor checks and recovery."""

import base64
from contextlib import redirect_stderr,redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from database import ec2_checkpoint_handoff as handoffs
from database import ec2_enrolled_journal as enrolled
from database import ec2_enrolled_recovery as recovery


class CheckpointHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        (self.database,self.mirror,self.inputs,self.enrollment,self.policy,self.shared,self.signing)=handoffs._fixture(self.root)
        self.head=self.root/'head.json';self.checkpoint,self.raw=self.offer('first.json',1,handoffs.ZERO)
        guard=patch('socket.socket',side_effect=AssertionError('network forbidden'));guard.start();self.addCleanup(guard.stop)

    def offer(self,name,sequence,predecessor):
        path=self.root/name
        result=recovery.checkpoint(self.database,path,self.enrollment,
            expected_enrollment_sha256=self.shared['expected_enrollment_sha256'])
        checkpoint=path.read_bytes()
        raw=handoffs.sign(self.database,self.enrollment,checkpoint,self.policy,**self.shared,**self.signing,
            expected_checkpoint_sha256=result['checkpoint_sha256'],sequence=sequence,predecessor_sha256=predecessor)
        return checkpoint,raw

    def accept(self,checkpoint=None,raw=None,**changes):
        raw=self.raw if raw is None else raw
        options=self.shared|dict(expected_handoff_sha256=handoffs._sha(raw),bootstrap=True)|changes
        return handoffs.accept(self.head,self.database,self.enrollment,
            self.checkpoint if checkpoint is None else checkpoint,raw,self.policy,**options)

    def resign(self,value,domain=handoffs.DOMAIN):
        SigningKey,_=handoffs.signatures._crypto();key=SigningKey(self.signing['seed'])
        body=domain+enrolled._encode({k:v for k,v in value.items() if k!='signature_b64'})
        value['signature_b64']=base64.b64encode(key.sign(body).signature).decode()
        return enrolled._encode(value)

    def test_native_complete_delivery_recovery_exercise(self):
        result=handoffs.exercise();self.assertTrue(result['duplicate_task_rejected'])
        self.assertFalse(result['global_freshness_verified']);self.assertFalse(result['global_writer_fencing'])

    def test_accept_update_retry_and_reject_old_handoff(self):
        first=self.accept()
        checkpoint,raw=self.offer('next.json',2,first['accepted_sha256'])
        second=self.accept(checkpoint,raw,bootstrap=False,expected_accepted_sha256=first['accepted_sha256'])
        self.assertFalse(self.accept(checkpoint,raw,bootstrap=False,
            expected_accepted_sha256=second['accepted_sha256'])['inserted'])
        before=self.head.read_bytes()
        with self.assertRaises(ValueError):self.accept(bootstrap=False,expected_accepted_sha256=second['accepted_sha256'])
        with self.assertRaises(ValueError):self.accept(checkpoint,raw,bootstrap=False,expected_accepted_sha256=first['accepted_sha256'])
        self.assertEqual(self.head.read_bytes(),before)

    def test_changed_fields_wrong_domain_and_unknown_fields_reject_before_backup_read(self):
        with patch.object(handoffs,'_checkpoint',side_effect=AssertionError('opened backup early')):
            for key in ('purpose','audience','journal_id','enrollment_sha256','checkpoint_sha256',
                        'predecessor_sha256','policy_sha256','key_id','issued_at','expires_at','signature_b64'):
                value=json.loads(self.raw);value[key]='changed'
                with self.subTest(field=key),self.assertRaises(ValueError):self.accept(raw=enrolled._encode(value))
            value=json.loads(self.raw);value['extra']='unknown'
            with self.assertRaises(ValueError):self.accept(raw=enrolled._encode(value))
            with self.assertRaises(ValueError):self.accept(raw=self.resign(json.loads(self.raw),b'wrong-purpose\x00'))
        self.assertFalse(self.head.exists())

    def test_validly_signed_bad_sequence_time_and_context_reject(self):
        first=self.accept();before=self.head.read_bytes()
        for key,value in (('sequence',True),('sequence',3),('expires_at',self.shared['at']),
                          ('journal_id','a'*32),('enrollment_sha256','1'*64)):
            claim=json.loads(self.raw);claim[key]=value
            with self.subTest(field=key),self.assertRaises(ValueError):self.accept(raw=self.resign(claim),
                bootstrap=False,expected_accepted_sha256=first['accepted_sha256'])
        self.assertEqual(self.head.read_bytes(),before)

    def test_wrong_seed_policy_status_and_pins_reject(self):
        common=dict(expected_checkpoint_sha256=handoffs._sha(self.checkpoint),sequence=1,predecessor_sha256=handoffs.ZERO)
        signing=self.signing|dict(seed=b'\0'*32)
        with self.assertRaises(ValueError):handoffs.sign(self.database,self.enrollment,self.checkpoint,
            self.policy,**self.shared,**signing,**common)
        for state in ('retired','revoked'):
            policy=json.loads(self.policy);policy['keys'][0]['state']=state;raw_policy=enrolled._encode(policy)
            claim=json.loads(self.raw);claim['policy_sha256']=handoffs._sha(raw_policy)
            raw=self.resign(claim)
            with self.assertRaises(ValueError):handoffs.accept(self.head,self.database,self.enrollment,
                self.checkpoint,raw,raw_policy,bootstrap=True,
                **(self.shared|dict(expected_policy_sha256=handoffs._sha(raw_policy),expected_handoff_sha256=handoffs._sha(raw))))
        for field in ('expected_enrollment_sha256','expected_policy_sha256','expected_handoff_sha256'):
            with self.subTest(field=field),self.assertRaises(ValueError):self.accept(**{field:'1'*64})

    def test_checkpoint_and_database_must_reproduce_before_head_publication(self):
        with self.assertRaises(ValueError):self.accept(checkpoint=self.checkpoint+b' ')
        other=self.root/'other.sqlite';enrolled.initialize(other)
        with self.assertRaises(ValueError):handoffs.accept(self.head,other,self.enrollment,self.checkpoint,
            self.raw,self.policy,bootstrap=True,expected_handoff_sha256=handoffs._sha(self.raw),**self.shared)
        self.assertFalse(self.head.exists())

    def test_canonical_fields_existing_paths_and_failed_publication_preserve_head(self):
        with self.assertRaises(ValueError):self.accept(raw=self.raw+b' ')
        duplicate=self.raw.replace(b'{',b'{"schema_version":1,',1)
        with self.assertRaises(ValueError):self.accept(raw=duplicate)
        self.head.write_bytes(b'preserve');self.head.chmod(0o600)
        with self.assertRaises(ValueError):self.accept()
        self.assertEqual(self.head.read_bytes(),b'preserve');self.head.unlink()
        with patch.object(handoffs.heads,'_commit',side_effect=OSError('injected publication failure')):
            with self.assertRaises(OSError):self.accept()
        self.assertFalse(self.head.exists())

    def test_protected_head_pin_is_required_for_restore(self):
        first=self.accept();out=self.root/'restored.sqlite'
        with self.assertRaises(ValueError):handoffs.restore(self.head,self.database,out,self.enrollment,
            expected_accepted_sha256='1'*64,expected_enrollment_sha256=self.shared['expected_enrollment_sha256'])
        self.assertFalse(out.exists())
        result=handoffs.restore(self.head,self.database,out,self.enrollment,
            expected_accepted_sha256=first['accepted_sha256'],expected_enrollment_sha256=self.shared['expected_enrollment_sha256'])
        self.assertTrue(result['exact_bytes_published']);self.assertEqual(out.read_bytes(),self.database.read_bytes())

    def test_restoring_both_head_and_old_pin_is_outside_rollback_protection(self):
        first=self.accept();old=self.head.read_bytes()
        checkpoint,raw=self.offer('new.json',2,first['accepted_sha256'])
        self.accept(checkpoint,raw,bootstrap=False,expected_accepted_sha256=first['accepted_sha256'])
        self.head.write_bytes(old)
        result=handoffs.restore(self.head,self.database,self.root/'rollback.sqlite',self.enrollment,
            expected_accepted_sha256=first['accepted_sha256'],expected_enrollment_sha256=self.shared['expected_enrollment_sha256'])
        self.assertFalse(result['global_freshness_verified'])

    def test_native_competing_processes_have_one_recipient_head_winner(self):
        first=self.accept();offers=[]
        for index in range(2):
            checkpoint,raw=self.offer(f'candidate{index}.json',2,first['accepted_sha256'])
            claim=json.loads(raw)
            if index:claim['issued_at']=self.shared['at'];raw=self.resign(claim)
            offers.append((checkpoint,raw))
        code='''import base64,json,sys
from database.ec2_checkpoint_handoff import accept
d=json.load(sys.stdin)
try:accept(d['head'],d['database'],*(base64.b64decode(d[k]) for k in ('enrollment','checkpoint','handoff','policy')),**d['options'])
except (ValueError,OSError):sys.exit(2)
'''
        children=[]
        for checkpoint,raw in offers:
            encoded=lambda data:base64.b64encode(data).decode()
            payload=dict(head=str(self.head),database=str(self.database),enrollment=encoded(self.enrollment),
                checkpoint=encoded(checkpoint),handoff=encoded(raw),policy=encoded(self.policy),
                options=self.shared|dict(expected_handoff_sha256=handoffs._sha(raw),bootstrap=False,
                    expected_accepted_sha256=first['accepted_sha256']))
            child=subprocess.Popen([sys.executable,'-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,text=True)
            child.stdin.write(json.dumps(payload));child.stdin.close();child.stdin=None;children.append(child)
        for child in children:
            _,errors=child.communicate(timeout=15);self.assertEqual(errors,'')
        self.assertEqual(sorted(child.returncode for child in children),[0,2])

    def test_cli_sign_accept_restore(self):
        cp=self.root/'checkpoint.json';cp.write_bytes(self.checkpoint)
        ep=self.root/'enrollment.json';pp=self.root/'policy.json';pp.write_bytes(self.policy)
        seed=self.root/'seed';seed.write_bytes(self.signing['seed']);seed.chmod(0o600)
        output=self.root/'handoff.json'
        common=[str(self.database),str(ep),'--expected-enrollment-sha256',self.shared['expected_enrollment_sha256']]
        public=['--policy',str(pp),'--expected-policy-sha256',self.shared['expected_policy_sha256'],
                '--checkpoint',str(cp),'--audience',self.shared['audience'],'--at',self.shared['at']]
        sign_args=['sign',*common,*public,'--output',str(output),'--expected-checkpoint-sha256',handoffs._sha(self.checkpoint),
            '--seed-file',str(seed),'--sequence','1','--predecessor-sha256',handoffs.ZERO,'--key-id',self.signing['key_id'],
            '--issued-at',self.signing['issued_at'],'--expires-at',self.signing['expires_at']]
        with redirect_stdout(StringIO()),redirect_stderr(StringIO()):
            self.assertEqual(handoffs.main(sign_args),0)
            self.assertEqual(handoffs.main(['accept',*common,*public,'--output',str(self.head),'--handoff',str(output),
                '--expected-handoff-sha256',handoffs._sha(output.read_bytes()),'--bootstrap']),0)
            self.assertEqual(handoffs.main(['restore',*common,'--output',str(self.root/'cli.sqlite'),'--head',str(self.head),
                '--expected-accepted-sha256',handoffs._sha(self.head.read_bytes())]),0)
        self.assertEqual(self.head.stat().st_mode & 0o777,0o600)
        self.assertEqual((self.root/'cli.sqlite').read_bytes(),self.database.read_bytes())


if __name__=='__main__':unittest.main()
