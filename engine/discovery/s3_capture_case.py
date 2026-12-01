"""Review saved S3 document, status and controls under one independently selected capture window."""

import argparse
from datetime import date, datetime, timedelta
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from engine.discovery import s3_access_review as access
from engine.discovery import s3_policy_document as document
from engine.discovery import s3_policy_review as policy
from engine.discovery.fixture_discovery import ALLOWED_SCOPES

SELECTION_LIMIT = 8192
REPORT_LIMIT = 256 * 1024
DIRECTORY_LIMIT = 256 * 1024
ASSESSMENT_LIMIT = 16 * 1024 * 1024
QUEUE_REPORT_LIMIT = 32 * 1024 * 1024
FILES = dict(listing='s3-list-buckets.json', policy='s3-policy-status.json', context='s3-policy-review.json',
    bucket_controls='s3-bucket-controls.json', account_controls='s3-account-controls.json',
    control_context='s3-control-context.json', document='s3-policy-document.json',
    document_context='s3-document-context.json')
LIMITS = dict(zip(access.INPUTS, access.LIMITS), document=document.DOCUMENT_LIMIT,
              document_context=document.CONTEXT_LIMIT)


def _instant(value):
    if (type(value) is not str or re.fullmatch(
            r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-5][0-9])',
            value) is None):
        raise ValueError('explicit offset timestamp with at most microsecond precision required')
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def _selection(data, pin, scope):
    policy._pin(data, pin, SELECTION_LIMIT)
    value = policy._json(data)
    if (type(value) is not dict or set(value) != {'schema_version', 'scope', 'window_start', 'window_end',
            'maximum_skew_seconds', 'input_sha256'} or type(value['schema_version']) is not int or
            value['schema_version'] != 1 or scope not in ALLOWED_SCOPES or value['scope'] != scope or
            type(value['maximum_skew_seconds']) is not int or not 0 <= value['maximum_skew_seconds'] <= 86400 or
            type(value['input_sha256']) is not dict or set(value['input_sha256']) != set(FILES) or
            any(type(v) is not str or re.fullmatch('[0-9a-f]{64}', v) is None
                for v in value['input_sha256'].values())):
        raise ValueError('exact scoped selection and all eight input pins required')
    start, end = _instant(value['window_start']), _instant(value['window_end'])
    if not timedelta(0) <= end-start <= timedelta(days=1):
        raise ValueError('ordered review window of at most one day required')
    return value


def review_case(selection_data, originals, *, expected_selection_sha256, scope):
    selected = _selection(selection_data, expected_selection_sha256, scope)
    if type(originals) is not dict or set(originals) != set(FILES):
        raise ValueError('exact original input set required')
    for name, data in originals.items():
        policy._pin(data, selected['input_sha256'][name], LIMITS[name])
    access_review = access.review_access(*(originals[n] for n in access.INPUTS), scope=scope,
        **{'expected_'+n+'_sha256': selected['input_sha256'][n] for n in access.INPUTS})
    document_review = document.review_document(originals['listing'], originals['document'],
        originals['document_context'], scope=scope,
        expected_listing_sha256=selected['input_sha256']['listing'],
        expected_document_sha256=selected['input_sha256']['document'],
        expected_context_sha256=selected['input_sha256']['document_context'])
    status_review = access_review['policy_review']
    if (document_review['context']['account'] != status_review['account'] or
            document_review['bucket_arn'] != status_review['bucket_arn']):
        raise ValueError('all views must select the same account and bucket')
    captures = dict(status=status_review['captured_at'], document=document_review['context']['captured_at'],
        bucket_controls=access_review['control_context']['bucket_captured_at'],
        account_controls=access_review['control_context']['account_captured_at'])
    instants = [_instant(value) for value in captures.values()]
    start, end = _instant(selected['window_start']), _instant(selected['window_end'])
    if (any(not start <= value <= end for value in instants) or
            max(instants)-min(instants) > timedelta(seconds=selected['maximum_skew_seconds'])):
        raise ValueError('capture claims outside independently selected window or skew')
    candidates = document_review['wildcard_principal_allow_records']
    public = status_review['policy_is_public_claim']
    view_pair = ('candidates' if candidates else 'no_candidates') + ('_with_public_status' if public else '_with_nonpublic_status')
    attention = []
    if bool(candidates) != public:
        attention.append(dict(kind='different_document_and_status_views', view_pair=view_pair,
            statement_records=candidates,
            interpretation='Syntactic candidates and saved status classify different things. Review both; no contradiction is established.'))
    model = dict(case=policy._digest(Path(__file__).read_bytes()),
                 access=access_review['binding']['model_sha256'], document=document_review['binding']['model_sha256'])
    report = dict(schema_version=1, report_type='saved-s3-capture-case', selection=selected,
        selection_sha256=expected_selection_sha256, model_sha256=policy._digest(policy._canonical(model)),
        capture_claims=captures, access_review=access_review, document_review=document_review,
        view_pair=view_pair, manual_attention=attention, finding_unchanged=True,
        semantic_consistency_verified=False, effective_exposure_verified=False, source_truth_verified=False,
        interpretation='Complete supplied views retained without selecting one as ground truth. '
            'Shared identity and time-window checks do not authenticate collection, clocks or current state. '
            'No document-derived finding, new score, suppression, IAM simulation or remediation is performed.')
    if len(policy._canonical(report)) + 1 > REPORT_LIMIT:
        raise ValueError('combined case exceeds bound')
    return report


def _assessment_data(assessment, expected_sha256):
    assessment=Path(assessment)
    def sidecars():
        return any(Path(str(assessment)+suffix).exists() or Path(str(assessment)+suffix).is_symlink()
                   for suffix in ('-wal','-shm','-journal'))
    if sidecars():raise ValueError('closed assessment without sidecars required')
    captured=policy._read_input(assessment,ASSESSMENT_LIMIT)
    policy._pin(captured,expected_sha256,ASSESSMENT_LIMIT)
    if sidecars():raise ValueError('assessment sidecars changed during capture')
    return captured


def verify_case(report_data, selection_data, originals, *, expected_report_sha256,
                assessment=None, expected_assessment_sha256=None, **options):
    policy._pin(report_data, expected_report_sha256, REPORT_LIMIT)
    expected = review_case(selection_data, originals, **options)
    if policy._canonical(policy._json(report_data)) != policy._canonical(expected):
        raise ValueError('complete capture case did not reproduce')
    result = dict(status='s3_capture_case_reproduced', report_sha256=expected_report_sha256,
        view_pair=expected['view_pair'], manual_attention_count=len(expected['manual_attention']),
        finding_count=int(expected['access_review']['policy_review']['finding_record'] is not None),
        semantic_consistency_verified=False, effective_exposure_verified=False)
    if (assessment is None) != (expected_assessment_sha256 is None):
        raise ValueError('assessment path and independent pin must be supplied together')
    if assessment is not None:
        from database.inventory_assessment_verify import verify_assessment
        captured = _assessment_data(assessment,expected_assessment_sha256)
        with tempfile.TemporaryDirectory(prefix='s3-case-assessment-check-') as temporary:
            snapshot = Path(temporary)/'assessment.sqlite'
            snapshot.write_bytes(captured); snapshot.chmod(0o600)
            checked = verify_assessment(snapshot, originals['listing'], require_model_binding=True)
        finding_data = policy.finding_bytes(expected['access_review']['policy_review'])
        if checked['input_sha256']['findings'] != policy._digest(finding_data):
            raise ValueError('assessment differs from exact combined-case finding')
        result.update(assessment_input_verified=True, assessment_sha256=expected_assessment_sha256)
    return result


def build_case_queues(selection_data,originals,assessment,*,expected_selection_sha256,
                      expected_assessment_sha256,scope,as_of):
    from database.inventory_assessment_queue import build_queues
    review_date=date.fromisoformat(as_of)
    if review_date.isoformat()!=as_of:raise ValueError('canonical review date required')
    case=review_case(selection_data,originals,expected_selection_sha256=expected_selection_sha256,scope=scope)
    case_data=policy._canonical(case)
    captured=_assessment_data(assessment,expected_assessment_sha256)
    with tempfile.TemporaryDirectory(prefix='s3-case-queues-') as temporary:
        snapshot=Path(temporary)/'assessment.sqlite';snapshot.write_bytes(captured);snapshot.chmod(0o600)
        verified=verify_case(case_data,selection_data,originals,expected_report_sha256=policy._digest(case_data),
            expected_selection_sha256=expected_selection_sha256,scope=scope,assessment=snapshot,
            expected_assessment_sha256=expected_assessment_sha256)
        queues=build_queues(snapshot,originals['listing'],expected_database_sha256=expected_assessment_sha256,
                            as_of=review_date)
    result=dict(schema_version=1,report_type='verified-s3-capture-case-work-queues',
        selection_sha256=expected_selection_sha256,case_report=case,case_verification=verified,
        assessment_queues=queues,remediation_performed=False,
        interpretation='Complete selected S3 views and exact retained finding inputs reproduced before '
            'dated planning from one captured assessment. Supplied exposure, ownership and capture '
            'claims remain unverified. No finding suppression, accepted ownership, ticket or remediation.')
    if len(policy._canonical(result))+1>QUEUE_REPORT_LIMIT:
        raise ValueError('case queue report exceeds bound')
    return result


def _queue_summary(document,status,digest):
    dated=document['assessment_queues']['queue_document']
    return dict(status=status,report_sha256=digest,as_of=dated['queues']['as_of'],
        assigned_item_count=dated['queues']['assigned_item_count'],
        unassigned_item_count=dated['queues']['unassigned_item_count'],
        changed_item_count=dated['priority_comparison']['changed_item_count'],
        all_selected_originals_checked=True,assessment_input_verified=True,remediation_performed=False)


def verify_case_queues(report_data,selection_data,originals,assessment,*,expected_report_sha256,**options):
    policy._pin(report_data,expected_report_sha256,QUEUE_REPORT_LIMIT)
    retained=policy._json(report_data)
    expected=build_case_queues(selection_data,originals,assessment,**options)
    if policy._canonical(retained)!=policy._canonical(expected):
        raise ValueError('complete case queue report did not reproduce')
    return _queue_summary(expected,'s3_capture_case_queues_reproduced',expected_report_sha256)


def assess_case(selection_data, originals, directory_data, output, *, expected_selection_sha256,
                expected_directory_sha256, scope, as_of, assessed_at):
    """Retain a verified native assessment before exclusively publishing the new database."""
    from database.inventory_assessment_cli import retain_assessment
    from database.inventory_assessment_verify import verify_assessment
    from database.inventory_cli import store_export
    report = review_case(selection_data, originals,
                         expected_selection_sha256=expected_selection_sha256, scope=scope)
    policy._pin(directory_data, expected_directory_sha256, DIRECTORY_LIMIT)
    review_date = date.fromisoformat(as_of)
    if review_date.isoformat() != as_of:
        raise ValueError('canonical review date required')
    assessment_time = _instant(assessed_at)
    if assessment_time < _instant(report['selection']['window_end']):
        raise ValueError('assessment cannot precede the selected capture window end')
    finding = policy.finding_bytes(report['access_review']['policy_review'])
    if not finding:
        raise ValueError('a case without a supplied policy finding cannot create an assessment')
    with tempfile.TemporaryDirectory(prefix='s3-case-assessment-', dir=Path(output).parent) as temporary:
        root = Path(temporary); listing = root/'listing.json'; listing.write_bytes(originals['listing'])
        listing.chmod(0o600); discovery = root/'discovery.sqlite'; assessment = root/'assessment.sqlite'
        store_export(listing, discovery, scope=scope, source_format='s3',
            account=report['access_review']['policy_review']['account'],
            observed_at=_instant(report['selection']['window_start']))
        retained = retain_assessment(discovery, finding, directory_data, assessment,
            as_of=review_date, assessed_at=assessment_time, export_data=originals['listing'])
        checked = verify_assessment(assessment, originals['listing'], require_model_binding=True)
        if checked['input_sha256']['findings'] != policy._digest(finding):
            raise ValueError('retained findings did not reproduce')
        captured = policy._read_input(assessment, ASSESSMENT_LIMIT)
        # Publish only after complete native replay. Existing paths are preserved.
        os.link(assessment, Path(output))
    return dict(status='s3_capture_case_assessment_stored', assessment_sha256=policy._digest(captured),
        finding_count=retained['finding_count'], asset_count=retained['inventory_asset_count'],
        ownership_directory_sha256=expected_directory_sha256, assessment_input_verified=True,
        source_truth_verified=False, effective_exposure_verified=False, remediation_performed=False)


def load_inputs(selection_path, *, expected_selection_sha256, scope):
    selection_path = Path(selection_path)
    data = policy._read_input(selection_path, SELECTION_LIMIT)
    _selection(data, expected_selection_sha256, scope)
    # All paths are constants; selection values can supply hashes, never filenames.
    originals = {name: policy._read_input(selection_path.parent/filename, LIMITS[name])
                 for name, filename in FILES.items()}
    return data, originals


def prepare_fixture(directory):
    if os.name != 'posix':
        raise ValueError('private fixture retention requires POSIX')
    directory = Path(directory)
    examples = Path(__file__).resolve().parents[2]/'examples'
    originals = {name:(examples/filename).read_bytes() for name, filename in FILES.items()}
    context = policy._json(originals['document_context'])
    context['captured_at'] = '2026-11-24T00:01:30Z'
    originals['document_context'] = policy._canonical(context) + b'\n'
    selected = dict(schema_version=1, scope='synthetic', window_start='2026-11-24T00:00:00Z',
        window_end='2026-11-24T00:05:00Z', maximum_skew_seconds=120,
        input_sha256={name:policy._digest(data) for name, data in originals.items()})
    selection_data = policy._canonical(selected) + b'\n'
    pin = policy._digest(selection_data)
    review_case(selection_data, originals, expected_selection_sha256=pin, scope='synthetic')
    files = {FILES[name]:data for name, data in originals.items()}
    files['selection.json'] = selection_data
    created = False
    try:
        directory.mkdir(mode=0o700); created = True
        for name, data in files.items(): policy._publish(directory/name, data.decode('utf-8'))
    except BaseException:
        if created:
            for name in files: (directory/name).unlink(missing_ok=True)
            directory.rmdir()
        raise
    return dict(status='s3_capture_case_fixture_created', selection_sha256=pin,
                synthetic_claims_only=True, original_files=8)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', help='temporary combined review and native assessment reproduction')
    fixture = commands.add_parser('fixture', allow_abbrev=False)
    fixture.add_argument('--directory', type=Path, required=True)
    for name in ('create', 'verify', 'assess','queues','verify-queues'):
        sub = commands.add_parser(name, allow_abbrev=False)
        sub.add_argument('selection', type=Path)
        sub.add_argument('--expected-selection-sha256', required=True)
        sub.add_argument('--scope', choices=sorted(ALLOWED_SCOPES), required=True)
        if name in ('create', 'assess','queues'): sub.add_argument('--output', type=Path, required=True)
        else:
            sub.add_argument('report', type=Path); sub.add_argument('--expected-report-sha256', required=True)
        if name in ('verify','queues','verify-queues'):
            sub.add_argument('--assessment', type=Path,required=name!='verify')
            sub.add_argument('--expected-assessment-sha256',required=name!='verify')
        if name in ('queues','verify-queues'):sub.add_argument('--as-of',required=True)
        if name == 'assess':
            sub.add_argument('--directory', type=Path, required=True)
            sub.add_argument('--expected-directory-sha256', required=True)
            sub.add_argument('--as-of', required=True); sub.add_argument('--assessed-at', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_s3_capture_case import exercise
            result = exercise()
        elif args.command == 'fixture': result = prepare_fixture(args.directory)
        else:
            options = dict(expected_selection_sha256=args.expected_selection_sha256, scope=args.scope)
            selection, originals = load_inputs(args.selection, **options)
            if args.command == 'verify':
                result = verify_case(policy._read_input(args.report, REPORT_LIMIT), selection, originals,
                    expected_report_sha256=args.expected_report_sha256, assessment=args.assessment,
                    expected_assessment_sha256=args.expected_assessment_sha256, **options)
            elif args.command == 'assess':
                result = assess_case(selection, originals, policy._read_input(args.directory, DIRECTORY_LIMIT),
                    args.output, expected_directory_sha256=args.expected_directory_sha256,
                    as_of=args.as_of, assessed_at=args.assessed_at, **options)
            elif args.command in ('queues','verify-queues'):
                queue_options=dict(options,expected_assessment_sha256=args.expected_assessment_sha256,as_of=args.as_of)
                if args.command=='verify-queues':
                    result=verify_case_queues(policy._read_input(args.report,QUEUE_REPORT_LIMIT),selection,originals,
                        args.assessment,expected_report_sha256=args.expected_report_sha256,**queue_options)
                else:
                    document=build_case_queues(selection,originals,args.assessment,**queue_options)
                    data=policy._canonical(document)+b'\n';policy._publish(args.output,data.decode('utf-8'))
                    result=_queue_summary(document,'s3_capture_case_queues_exported',policy._digest(data))
            else:
                report = review_case(selection, originals, **options)
                data = policy._canonical(report) + b'\n'; policy._publish(args.output, data.decode('utf-8'))
                result = dict(status='s3_capture_case_created', report_sha256=policy._digest(data),
                    view_pair=report['view_pair'], manual_attention_count=len(report['manual_attention']),
                    finding_count=int(report['access_review']['policy_review']['finding_record'] is not None),
                    effective_exposure_verified=False)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, UnicodeError, RecursionError,
            OverflowError, sqlite3.DatabaseError):
        print('error: saved S3 capture case failed; check private originals, selection pin, identity and capture window',
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True)); return 0


if __name__ == '__main__':
    raise SystemExit(main())
