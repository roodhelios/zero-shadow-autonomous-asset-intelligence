"""Carry a verified closed journal, checkpoint and signed offer in one private directory."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile

from database import ec2_checkpoint_handoff as handoffs

recovery = handoffs.recovery.recovery
signatures = handoffs.signatures
NAMES = {'journal.sqlite', 'checkpoint.json', 'handoff.json'}
REVIEW_LIMIT = 8192


@contextmanager
def _captured(database, checkpoint, handoff, enrollment, policy, options):
    # Authenticate the independent offer and trust context before opening SQLite.
    claim, selected = handoffs._verify(handoff, enrollment, policy, **options)
    if (type(checkpoint) is not bytes or not 0 < len(checkpoint) <= 4096 or
            handoffs._sha(checkpoint) != claim['checkpoint_sha256']):
        raise ValueError('signed checkpoint bytes required')
    data = recovery._closed(database)
    with tempfile.TemporaryDirectory(prefix='checkpoint-package-check-') as directory:
        captured = Path(directory)/'journal.sqlite'
        captured.write_bytes(data)
        captured.chmod(0o600)
        handoffs._checkpoint(captured, checkpoint, selected,
            options['expected_enrollment_sha256'], claim['checkpoint_sha256'])
        yield captured, data, checkpoint, handoff


@contextmanager
def _received(package, enrollment, policy, options):
    package = Path(package)
    recovery._private_directory(package)
    if {p.name for p in package.iterdir()} != NAMES:
        raise ValueError('exact three-file package required')
    handoff = signatures._file(package/'handoff.json', 4096, private=True)
    # _captured verifies this signature before reading the database.
    checkpoint = signatures._file(package/'checkpoint.json', 4096, private=True)
    with _captured(package/'journal.sqlite', checkpoint, handoff, enrollment, policy, options) as captured:
        yield captured


def create(database, checkpoint, handoff, output, enrollment, policy, **options):
    output = Path(output)
    recovery._private_directory(output.parent)
    if os.path.lexists(output):
        raise ValueError('new package directory required')
    with _captured(database, checkpoint, handoff, enrollment, policy, options) as (_, data, _, _):
        # Exclusive creation owns only this attempt's files. Directory publication is not atomic.
        output.mkdir(mode=0o700)
        created = []
        try:
            for name, raw in (('journal.sqlite', data), ('checkpoint.json', checkpoint), ('handoff.json', handoff)):
                path = output/name
                with path.open('xb') as target:
                    created.append(path)
                    os.fchmod(target.fileno(), 0o600)
                    target.write(raw)
                    target.flush()
                    os.fsync(target.fileno())
        except BaseException:
            for path in reversed(created):
                try: path.unlink(missing_ok=True)
                except OSError: pass
            try: output.rmdir()
            except OSError: pass
            raise
    return dict(status='checkpoint_package_created', files_retained=3,
        handoff_sha256=handoffs._sha(handoff), enrollment_and_policy_included=False,
        global_freshness_verified=False, global_writer_fencing=False)


def accept(package, head, enrollment, policy, *, bootstrap=False, expected_accepted_sha256=None, **options):
    with _received(package, enrollment, policy, options) as (database, _, checkpoint, handoff):
        result = handoffs.accept(head, database, enrollment, checkpoint, handoff, policy,
            bootstrap=bootstrap, expected_accepted_sha256=expected_accepted_sha256, **options)
    return dict(result, package_state_reproduced=True)


def restore(package, head, output, enrollment, policy, *, expected_accepted_sha256, **options):
    with _received(package, enrollment, policy, options) as (database, _, checkpoint, handoff):
        selected = handoffs.enrolled._selected(enrollment, options['expected_enrollment_sha256'])
        _, value = handoffs._read_head(Path(head), expected_accepted_sha256,
            options['expected_enrollment_sha256'], selected)
        if (handoffs.enrolled._encode(value['handoff']) != handoff or
                handoffs.enrolled._encode(value['checkpoint']) != checkpoint):
            raise ValueError('package differs from exact accepted offer')
        result = handoffs.restore(head, database, output, enrollment,
            expected_accepted_sha256=expected_accepted_sha256,
            expected_enrollment_sha256=options['expected_enrollment_sha256'])
    return dict(result, package_state_reproduced=True, active_publisher_reverified=True)


def _review_document(package, enrollment, policy, options):
    with _received(package, enrollment, policy, options) as (_, data, checkpoint, handoff):
        # These exact bytes have already passed signature and complete native state reproduction.
        claim = signatures._json(handoff, 4096)
        state = signatures._json(checkpoint, 4096)
        return dict(schema_version=1, report_type='checkpoint-package-review',
            expected_enrollment_sha256=options['expected_enrollment_sha256'],
            expected_policy_sha256=options['expected_policy_sha256'],
            audience=options['audience'], reviewed_at=options['at'],
            handoff_sequence=claim['sequence'], predecessor_sha256=claim['predecessor_sha256'],
            publisher_key_id=claim['key_id'], issued_at=claim['issued_at'], expires_at=claim['expires_at'],
            acceptance_count=state['acceptance_count'],
            files={name: dict(size_bytes=len(raw), sha256=handoffs._sha(raw)) for name, raw in
                (('journal.sqlite', data), ('checkpoint.json', checkpoint), ('handoff.json', handoff))},
            package_state_reproduced=True, active_publisher_reverified=True,
            recipient_head_checked=False, acceptance_authorized=False,
            stored_reviews_reverified=False, global_freshness_verified=False, global_writer_fencing=False)


def _review_summary(document, raw, status):
    return dict(status=status, report_sha256=handoffs._sha(raw),
        handoff_sequence=document['handoff_sequence'], acceptance_count=document['acceptance_count'],
        package_state_reproduced=True, active_publisher_reverified=True,
        recipient_head_checked=False, acceptance_authorized=False, global_freshness_verified=False)


def review(package, output, enrollment, policy, **options):
    """Retain a complete verified report without reading or advancing any recipient head."""
    output = Path(output)
    recovery._private_directory(output.parent)
    if os.path.lexists(output):
        raise ValueError('new private package review output required')
    document = _review_document(package, enrollment, policy, options)
    raw = handoffs.enrolled._encode(document)
    if len(raw) > REVIEW_LIMIT:
        raise ValueError('package review exceeds bound')
    recovery._publish(output, raw)
    return _review_summary(document, raw, 'checkpoint_package_review_created')


def verify_review(package, report, enrollment, policy, *, expected_report_sha256, **options):
    """Check the independent report pin before reproducing every field from package bytes."""
    handoffs._check_digest(expected_report_sha256)
    if (type(report) is not bytes or not 0 < len(report) <= REVIEW_LIMIT or
            handoffs._sha(report) != expected_report_sha256):
        raise ValueError('independently pinned bounded package review required')
    document = _review_document(package, enrollment, policy, options)
    if report != handoffs.enrolled._encode(document):
        raise ValueError('complete package review did not reproduce')
    return _review_summary(document, report, 'checkpoint_package_review_reproduced')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', allow_abbrev=False)
    for name in ('create', 'accept', 'restore', 'review', 'verify-review'):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument('database' if name == 'create' else 'package', type=Path)
        sub.add_argument('enrollment', type=Path)
        sub.add_argument('--policy', type=Path, required=True)
        for field in ('enrollment', 'policy', 'handoff'):
            sub.add_argument('--expected-'+field+'-sha256', required=True)
        sub.add_argument('--audience', required=True)
        sub.add_argument('--at', required=True)
        if name == 'create':
            sub.add_argument('--checkpoint', type=Path, required=True)
            sub.add_argument('--handoff', type=Path, required=True)
        elif name in ('accept', 'restore'):
            sub.add_argument('--head', type=Path, required=True)
            if name == 'accept':
                mode = sub.add_mutually_exclusive_group(required=True)
                mode.add_argument('--bootstrap', action='store_true')
                mode.add_argument('--expected-accepted-sha256')
            else:
                sub.add_argument('--expected-accepted-sha256', required=True)
        if name == 'verify-review':
            sub.add_argument('--report', type=Path, required=True)
            sub.add_argument('--expected-report-sha256', required=True)
        if name in ('create', 'restore', 'review'):
            sub.add_argument('--output', type=Path, required=True)
    args = vars(parser.parse_args(argv))
    command = args.pop('command')
    try:
        if command == 'demo':
            result = exercise()
        else:
            args['enrollment'] = recovery._closed_checkpoint_file(args['enrollment'])
            args['policy'] = signatures._file(args['policy'], 65536)
            if command == 'create':
                for field in ('checkpoint', 'handoff'):
                    args[field] = signatures._file(args[field], 4096, private=True)
            if command == 'verify-review':
                args['report'] = signatures._file(args['report'], REVIEW_LIMIT, private=True)
            result = {'create': create, 'accept': accept, 'restore': restore,
                      'review': review, 'verify-review': verify_review}[command](**args)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: checkpoint package did not confirm success; preserve private state and independent pins', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


def exercise():
    with tempfile.TemporaryDirectory(prefix='checkpoint-package-demo-') as directory:
        root = Path(directory)
        database, mirror, inputs, enrollment, policy, options, signing = handoffs._fixture(root)
        handoffs.enrolled.accept(database, mirror, enrollment,
            expected_enrollment_sha256=options['expected_enrollment_sha256'], **inputs)
        path = root/'checkpoint.json'
        summary = handoffs.recovery.checkpoint(database, path, enrollment,
            expected_enrollment_sha256=options['expected_enrollment_sha256'])
        checkpoint = path.read_bytes()
        handoff = handoffs.sign(database, enrollment, checkpoint, policy, **options, **signing,
            expected_checkpoint_sha256=summary['checkpoint_sha256'], sequence=1, predecessor_sha256=handoffs.ZERO)
        options['expected_handoff_sha256'] = handoffs._sha(handoff)
        package = root/'package'
        create(database, checkpoint, handoff, package, enrollment, policy, **options)
        expected = database.read_bytes()
        database.unlink()
        path.unlink()
        head = root/'accepted.json'
        report_path = root/'review.json'
        reviewed = review(package, report_path, enrollment, policy, **options)
        verify_review(package, report_path.read_bytes(), enrollment, policy,
            expected_report_sha256=reviewed['report_sha256'], **options)
        if head.exists():
            raise ValueError('read-only package review changed recipient state')
        accepted = accept(package, head, enrollment, policy, bootstrap=True, **options)
        output = root/'restored.sqlite'
        restore(package, head, output, enrollment, policy,
            expected_accepted_sha256=accepted['accepted_sha256'], **options)
        if output.read_bytes() != expected:
            raise ValueError('restored package bytes differ')
        try:
            handoffs.enrolled.accept(output, mirror, enrollment,
                expected_enrollment_sha256=options['expected_enrollment_sha256'], **inputs)
        except handoffs.tasks.TaskAlreadyAccepted:
            pass
        else:
            raise ValueError('restored package lost task consumption')
    return dict(status='checkpoint_package_exercise_passed', separate_originals_removed=True,
        exact_bytes_restored=True, duplicate_task_rejected=True, enrollment_and_policy_included=False,
        preaccept_review_reproduced=True, review_advanced_recipient_head=False,
        global_freshness_verified=False, global_writer_fencing=False, artifacts_retained=False)


if __name__ == '__main__':
    raise SystemExit(main())
