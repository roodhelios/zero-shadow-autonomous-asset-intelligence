"""Create genuine signed divergent revisions in two temporary SQLite history copies."""

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shutil
import tempfile

from database import inventory_response_authority as authority
from database import inventory_response_acceptance as acceptance
from database import inventory_response_history_compare as history
from database.inventory_identity_responses import _digest, _json
from engine.demo_response_acceptance import inputs


def revision(arguments, signer, note):
    response = json.loads(arguments['response_data'])
    response['responses'][0]['note'] = note
    data = _json(response)
    options = {name:arguments[name] for name in ('enrollment_data','expected_enrollment_sha256','audience','at')}
    options['expected_response_sha256'] = _digest(data)
    claim = authority.sign_response(arguments['database'], arguments['export_data'], data, **options,
        key_id='fixture-reviewer', seed=signer.encode(), issued_at=options['at'], expires_at='2026-12-15T13:00:00Z')
    return arguments | options | dict(response_data=data, attestation_data=_json(claim))


def exercise():
    with tempfile.TemporaryDirectory(prefix='response-history-compare-') as temporary:
        root = Path(temporary)
        arguments, signer = inputs(root, return_signer=True)
        left, right = root / 'left.sqlite', root / 'right.sqlite'
        acceptance.initialize(left)
        base = acceptance.accept_response(left, **arguments, expected_previous_sha256=None)
        shutil.copyfile(left, right); right.chmod(0o600)
        first = revision(arguments, signer, 'Synthetic left response: recollect original rows.')
        second = revision(arguments, signer, 'Synthetic right response: request a separate source review.')
        left_head = acceptance.accept_response(left, **first, expected_previous_sha256=base['head_sha256'])
        right_head = acceptance.accept_response(right, **second, expected_previous_sha256=base['head_sha256'])
        before = (left.read_bytes(), right.read_bytes())
        output = root / 'comparison.json'
        with redirect_stdout(StringIO()):
            code = history.main(['compare', '--left',str(left),'--right',str(right),
                '--expected-left-head-sha256',left_head['head_sha256'],
                '--expected-right-head-sha256',right_head['head_sha256'],'--output',str(output)])
        if code != 0:
            raise ValueError('native history comparison failed')
        report = json.loads(output.read_bytes())
        if (report['relationship'] != 'diverged' or report['common_prefix_count'] != 1 or
                (left.read_bytes(), right.read_bytes()) != before or output.stat().st_mode & 0o777 != 0o600):
            raise ValueError('complete divergent histories or private output differ')
    return dict(status='identity_response_history_comparison_exercise_passed', relationship='diverged',
        common_prefix_count=1, left_revision_count=2, right_revision_count=2,
        native_sqlite=True, native_ed25519_acceptance=True, stored_reviews_not_reverified=True,
        winner_selected=False, stores_changed=False, automatic_action=False)
