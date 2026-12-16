"""Retain and replay a supplied proposal over genuinely signed local history forks."""

from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
import shutil
import tempfile
from unittest.mock import patch

from database import inventory_response_acceptance as acceptance
from database import inventory_response_history_compare as history
from database import inventory_recovery_decision as decision
from database.inventory_identity_responses import _digest, _json, _publish_json
from engine.demo_response_acceptance import inputs
from engine.demo_response_history_compare import revision


def exercise():
    with tempfile.TemporaryDirectory(prefix='recovery-proposal-') as temporary:
        root = Path(temporary)
        arguments, signer = inputs(root, return_signer=True)
        left, right = root/'left.sqlite', root/'right.sqlite'
        acceptance.initialize(left)
        base = acceptance.accept_response(left, **arguments, expected_previous_sha256=None)['head_sha256']
        shutil.copyfile(left,right);right.chmod(0o600)
        heads = [acceptance.accept_response(path,**revision(arguments,signer,note),expected_previous_sha256=base)['head_sha256']
            for path,note in ((left,'Synthetic left proposal.'),(right,'Synthetic right proposal.'))]
        before = left.read_bytes(),right.read_bytes()
        comparison = history.compare(left,right,expected_left_head_sha256=heads[0],expected_right_head_sha256=heads[1])
        comparison_path = root/'comparison.json'
        comparison_pin = _publish_json(comparison_path,comparison,history.MAX_REPORT_BYTES)
        reason = root/'reason.txt';reason.write_bytes(b'Synthetic operator proposal: retain left for further review. Preserve the other tail.\n');reason.chmod(0o600)
        output = root/'proposal.json'
        common = ['--left',str(left),'--right',str(right),'--expected-left-head-sha256',heads[0],
            '--expected-right-head-sha256',heads[1],'--comparison',str(comparison_path),
            '--expected-comparison-sha256',comparison_pin,'--reason',str(reason),
            '--expected-reason-sha256',_digest(reason.read_bytes()),'--selection','retain_left','--operator-ref','fixture-operator']
        with patch('socket.socket',side_effect=AssertionError('network forbidden')),redirect_stdout(StringIO()):
            if decision.main(['create',*common,'--output',str(output)]) != 0:
                raise ValueError('proposal creation failed')
            retained = output.read_bytes()
            verify_args = ['verify',*common,'--decision',str(output),'--expected-decision-sha256',_digest(retained)]
            if decision.main(verify_args) != 0:
                raise ValueError('complete recipient replay failed')
            changed = json.loads(retained);changed['complete_comparison']['right_entries'] = []
            output.write_bytes(_json(changed))
            verify_args[-1] = _digest(output.read_bytes())
            with redirect_stderr(StringIO()):
                if decision.main(verify_args) != 2:
                    raise ValueError('repinned omitted tail accepted')
        if (left.read_bytes(),right.read_bytes()) != before or output.stat().st_mode & 0o777 != 0o600:
            raise ValueError('retained histories or private publication changed')
    return dict(status='recovery_proposal_exercise_passed',relationship='diverged',common_prefix_count=1,
        left_revision_count=2,right_revision_count=2,supplied_selection='retain_left',
        complete_decision_reproduced=True,repinned_omitted_tail_rejected=True,native_sqlite=True,
        native_ed25519_acceptance=True,operator_authenticated=False,replacement_authorized=False,
        stores_changed=False,automatic_action=False)
