"""Exercise the actual saved-policy CLI with temporary synthetic files."""

import contextlib
import io
import json
from pathlib import Path
import tempfile

from engine.discovery import s3_policy_document as document
from engine.discovery import s3_policy_review as saved


def exercise():
    root = Path(__file__).resolve().parents[1] / 'examples'
    paths = [root / name for name in ('s3-list-buckets.json', 's3-policy-document.json',
                                      's3-document-context.json')]
    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / 'review.json'
        common = [str(p) for p in paths] + ['--scope', 'synthetic']
        for name, path in zip(document.INPUTS, paths):
            common += ['--expected-' + name + '-sha256', saved._digest(path.read_bytes())]
        with contextlib.redirect_stdout(io.StringIO()):
            if document.main(['create', *common, '--output', str(output)]) != 0:
                raise ValueError('fixture review creation failed')
            data = output.read_bytes()
            if document.main(['verify', *common, '--report', str(output),
                              '--expected-report-sha256', saved._digest(data)]) != 0:
                raise ValueError('fixture review replay failed')
        report = json.loads(data)
        changed = data.replace(b'ReviewRead', b'ForgedRead')
        options = dict(scope='synthetic', **{'expected_' + name + '_sha256': saved._digest(p.read_bytes())
                       for name, p in zip(document.INPUTS, paths)})
        try:
            document.verify_document(changed, *(p.read_bytes() for p in paths),
                expected_report_sha256=saved._digest(changed), **options)
        except ValueError:
            pass
        else:
            raise ValueError('changed report was accepted')
        return dict(status='s3_policy_document_exercise_passed',
            statement_count=report['statement_count'],
            wildcard_principal_allow_records=report['wildcard_principal_allow_records'],
            deny_records=report['deny_records'], manual_review_records=report['manual_review_records'],
            changed_report='rejected', authorization_evaluated=False, effective_exposure_verified=False)


def main():
    print(json.dumps(exercise(), sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
