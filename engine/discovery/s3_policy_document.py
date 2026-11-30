"""Inventory saved S3 policy statements without evaluating IAM authorization."""

import argparse
from datetime import datetime
import json
from pathlib import Path
import sys

from engine.discovery import s3_policy_review as saved
from engine.discovery.fixture_discovery import ALLOWED_SCOPES
from engine.discovery.s3_discovery import convert_export

DOCUMENT_LIMIT = 20 * 1024
CONTEXT_LIMIT = 4096
REPORT_LIMIT = 128 * 1024
INPUTS = ('listing', 'document', 'context')
LIMITS = (saved.MAX_INPUT_BYTES, DOCUMENT_LIMIT, CONTEXT_LIMIT)
CONTEXT_FIELDS = {'schema_version', 'scope', 'account', 'bucket', 'captured_at'}
STATEMENT_FIELDS = {'Sid', 'Effect', 'Principal', 'NotPrincipal', 'Action', 'NotAction',
                    'Resource', 'NotResource', 'Condition'}


def _strings(value):
    values = [value] if type(value) is str else value
    if (type(values) is not list or not 1 <= len(values) <= 128 or
            any(type(v) is not str or not 1 <= len(v) <= 2048 or
                any(ord(c) < 32 for c in v) for v in values)):
        raise ValueError('bounded nonempty string or string array required')
    return values


def _principal(value):
    if value == '*':
        return True
    if type(value) is not dict or not value:
        raise ValueError('principal wildcard or nonempty principal object required')
    for key, item in value.items():
        _strings(key)
        _strings(item)
    return 'AWS' in value and '*' in _strings(value['AWS'])


def _statement(statement, position, arn):
    if (type(statement) is not dict or statement.get('Effect') not in ('Allow', 'Deny')):
        raise ValueError('statement object and literal effect required')
    if 'Sid' in statement:
        _strings(statement['Sid'])
        if type(statement['Sid']) is not str:
            raise ValueError('statement identifier must be a string')
    manual = sorted(set(statement) - STATEMENT_FIELDS)
    wildcard = False
    resources = []
    for positive, negative in (('Principal', 'NotPrincipal'), ('Action', 'NotAction'),
                               ('Resource', 'NotResource')):
        if (positive in statement) == (negative in statement):
            raise ValueError('exactly one element from each policy pair required')
        key = positive if positive in statement else negative
        if key == negative:
            manual.append(key)
        if positive == 'Principal':
            supplied_wildcard = _principal(statement[key])
            wildcard = supplied_wildcard if key == positive else False
        else:
            values = _strings(statement[key])
            if key == 'Resource':
                resources = values
    if 'Condition' in statement:
        if type(statement['Condition']) is not dict or not statement['Condition']:
            raise ValueError('nonempty condition object required')
        manual.append('Condition')
    relations = []
    for resource in resources:
        if resource == '*':
            relation = 'all_resources_literal'
        elif '${' in resource or any(c in resource.split(':::')[-1].split('/')[0] for c in '*?'):
            relation = 'pattern_requires_review'
            manual.append('ResourcePattern')
        elif resource == arn:
            relation = 'selected_bucket_literal'
        elif resource.startswith(arn + '/'):
            relation = 'selected_bucket_object_expression'
        else:
            relation = 'other_resource_literal'
        relations.append(dict(resource=resource, relation=relation))
    # This is a syntactic review queue. Conditions, denies and all other policy
    # layers must be evaluated separately against an actual request context.
    candidate = statement['Effect'] == 'Allow' and wildcard
    return dict(statement_record=position, statement=statement,
                wildcard_principal_allow=candidate, resource_relations=relations,
                manual_review_elements=sorted(set(manual)),
                authorization_evaluated=False)


def review_document(listing_data, document_data, context_data, *, scope, **pins):
    if set(pins) != {'expected_' + name + '_sha256' for name in INPUTS}:
        raise ValueError('all independent input pins required')
    for name, data, limit in zip(INPUTS, (listing_data, document_data, context_data), LIMITS):
        saved._pin(data, pins['expected_' + name + '_sha256'], limit)
    context = saved._json(context_data)
    if (type(context) is not dict or set(context) != CONTEXT_FIELDS or
            type(context['schema_version']) is not int or context['schema_version'] != 1 or
            scope not in ALLOWED_SCOPES or context['scope'] != scope or
            type(context['captured_at']) is not str or not 1 <= len(context['captured_at']) <= 64 or
            type(context['bucket']) is not str):
        raise ValueError('exact scoped capture context required')
    instant = datetime.fromisoformat(context['captured_at'].replace('Z', '+00:00'))
    if instant.tzinfo is None:
        raise ValueError('timezone-aware capture claim required')
    converted = convert_export(listing_data, scope=scope, account=context['account'])
    arn = 'arn:aws:s3:::' + context['bucket']
    identifier = context['account'] + '/' + arn
    refs = [r for r in converted['import_metadata']['source_records']
            if r['source_record_id'] == identifier]
    if len(refs) != 1:
        raise ValueError('selected bucket must occur in exact listing')
    document = saved._json(document_data)
    if (type(document) is not dict or 'Statement' not in document or
            set(document) - {'Version', 'Id', 'Statement'}):
        raise ValueError('direct saved policy document required, not a CLI envelope')
    for key in ('Version', 'Id'):
        if key in document and (type(document[key]) is not str or not 1 <= len(document[key]) <= 2048):
            raise ValueError('bounded policy metadata required')
    statements = document['Statement']
    if type(statements) is dict:
        statements = [statements]
    if type(statements) is not list or not 1 <= len(statements) <= 128:
        raise ValueError('one to 128 policy statements required')
    rows = [_statement(s, i, arn) for i, s in enumerate(statements, 1)]
    model = dict(native_model=saved._model(), document_model=saved._digest(Path(__file__).read_bytes()))
    binding = dict(**{name + '_sha256': pins['expected_' + name + '_sha256'] for name in INPUTS},
                   model_sha256=saved._digest(saved._canonical(model)))
    report = dict(schema_version=1, report_type='saved-s3-policy-document-review', scope=scope,
        context=context, bucket_arn=arn, listing_reference=refs[0], binding=binding,
        policy_metadata={k: document[k] for k in ('Version', 'Id') if k in document},
        statement_count=len(rows), statements=rows,
        wildcard_principal_allow_records=[r['statement_record'] for r in rows if r['wildcard_principal_allow']],
        deny_records=[r['statement_record'] for r in rows if r['statement']['Effect'] == 'Deny'],
        manual_review_records=[r['statement_record'] for r in rows if r['manual_review_elements']],
        authorization_evaluated=False, effective_exposure_verified=False, source_truth_verified=False,
        interpretation='Syntactic statement inventory only. Wildcard-principal Allow statements remain '
            'review candidates even beside conditions and explicit denies. Resource relations describe '
            'text, not action applicability or resource matching. No IAM validity, IsPublic value, '
            'effective access, collection truth, completeness or current state is established. '
            'No finding, score or remediation is generated or suppressed.')
    if len(saved._canonical(report)) + 1 > REPORT_LIMIT:
        raise ValueError('policy document report exceeds bound')
    return report


def verify_document(report_data, *inputs, expected_report_sha256, **options):
    saved._pin(report_data, expected_report_sha256, REPORT_LIMIT)
    report = review_document(*inputs, **options)
    if saved._canonical(saved._json(report_data)) != saved._canonical(report):
        raise ValueError('complete policy document review did not reproduce')
    return dict(status='s3_policy_document_reproduced', report_sha256=expected_report_sha256,
                statement_count=report['statement_count'], authorization_evaluated=False,
                effective_exposure_verified=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', help='temporary synthetic create and replay exercise')
    for name in ('create', 'verify'):
        command = commands.add_parser(name, allow_abbrev=False)
        for field in INPUTS:
            command.add_argument(field, type=Path)
            command.add_argument('--expected-' + field + '-sha256', required=True)
        command.add_argument('--scope', choices=sorted(ALLOWED_SCOPES), required=True)
        if name == 'create':
            command.add_argument('--output', type=Path, required=True)
        else:
            command.add_argument('--report', type=Path, required=True)
            command.add_argument('--expected-report-sha256', required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_s3_policy_document import exercise
            result = exercise()
        else:
            inputs = [saved._read_input(getattr(args, name), limit) for name, limit in zip(INPUTS, LIMITS)]
            options = dict(scope=args.scope, **{'expected_' + name + '_sha256':
                           getattr(args, 'expected_' + name + '_sha256') for name in INPUTS})
            if args.command == 'verify':
                result = verify_document(saved._read_input(args.report, REPORT_LIMIT), *inputs,
                    expected_report_sha256=args.expected_report_sha256, **options)
            else:
                report = review_document(*inputs, **options)
                data = saved._canonical(report) + b'\n'
                saved._publish(args.output, data.decode())
                result = dict(status='s3_policy_document_created', report_sha256=saved._digest(data),
                    statement_count=report['statement_count'], authorization_evaluated=False)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, UnicodeError,
            RecursionError, OverflowError):
        print('error: saved policy review failed; check originals, pins, context and new private output',
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
