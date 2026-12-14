"""Link supplied osquery FQDN and UUID claims to original rows after full replay."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile
import uuid

from database.inventory_assessment_verify import _snapshot, verify_assessment
from database.inventory_export_cli import export_inventory
from engine.discovery.osquery_collector import SOURCE, _publish, _read, _unique_fields, convert_system_info

MAX_REPORT_BYTES = 8 * 1024 * 1024


def review_identity(database, export_data, *, expected_database_sha256):
    """Describe supplied claims without changing correlation or establishing host identity."""
    if type(expected_database_sha256) is not str or not re.fullmatch('[0-9a-f]{64}', expected_database_sha256):
        raise ValueError('independently retained lowercase database pin required')
    with tempfile.TemporaryDirectory(prefix='identity-review-') as temporary:
        snapshot = Path(temporary) / 'assessment.sqlite'
        _snapshot(database, snapshot)
        if hashlib.sha256(snapshot.read_bytes()).hexdigest() != expected_database_sha256:
            raise ValueError('assessment differs from independent pin')
        verified = verify_assessment(snapshot, export_data, require_model_binding=True)
        inventory = export_inventory(snapshot, export_data=export_data)
        receipt = inventory['import_reconciliation']['receipt']
        if receipt['source'] != SOURCE:
            raise ValueError('identity review supports osquery system_info only')
        converted = convert_system_info(export_data, scope=receipt['scope'])
        canonical = {item['source_record_id']: item for item in converted['assets']}
        rows = json.loads(export_data.decode('utf-8'), object_pairs_hook=_unique_fields)
        originals = {}
        for position, row in enumerate(rows, 1):
            identifier = str(uuid.UUID(row['uuid'].strip()))
            encoded = json.dumps(row, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()
            originals[identifier] = dict(original_row=position, parsed_row_sha256=hashlib.sha256(encoded).hexdigest())
        groups = {}
        not_compared = []
        linked = set()
        for item in inventory['assets']:
            for observation in item['observations']:
                identifier = observation['source_record_id']
                if observation['source'] != SOURCE or identifier in linked or identifier not in originals:
                    raise ValueError('observation cannot be linked uniquely to original export')
                linked.add(identifier)
                hostname = canonical[identifier]['hostname']
                if observation['payload']['hostname'] != hostname:
                    raise ValueError('retained hostname differs from original claim')
                reference = dict(originals[identifier], source_record_id=identifier,
                    observation_id=observation['observation_id'], asset_id=item['asset']['asset_id'])
                if '.' not in hostname:
                    not_compared.append(dict(reference, hostname=hostname, status='short_hostname_not_compared'))
                else:
                    groups.setdefault(hostname, []).append(reference)
        if linked != set(originals):
            raise ValueError('not every original row was linked')
    comparisons = []
    for hostname, references in sorted(groups.items()):
        references.sort(key=lambda item: item['original_row'])
        count = len({item['source_record_id'] for item in references})
        comparisons.append(dict(hostname=hostname, distinct_uuid_count=count,
            status='multiple_uuid_claims' if count > 1 else 'single_uuid_claim',
            retained_asset_ids=sorted({item['asset_id'] for item in references}), references=references))
    not_compared.sort(key=lambda item: item['original_row'])
    return dict(schema_version=1, report_type='verified-osquery-identity-review',
        database_sha256=expected_database_sha256, original_export_sha256=hashlib.sha256(export_data).hexdigest(),
        assessment_status=verified['status'], model_status=verified['model_binding']['status'],
        inventory_asset_count=inventory['asset_count'], linked_row_count=len(linked),
        fqdn_group_count=len(comparisons), multiple_uuid_group_count=sum(item['distinct_uuid_count'] > 1 for item in comparisons),
        short_hostname_not_compared_count=len(not_compared), fqdn_groups=comparisons, not_compared=not_compared,
        source_identity_verified=False, physical_identity_verified=False, correlation_changed=False, automatic_action=False,
        interpretation='Original rows are one-based JSON array positions. Parsed-row hashes cover canonical parsed '
            'objects, not byte offsets. Multiple UUIDs sharing a normalized supplied FQDN need review; reinstall, '
            'UUID rotation or shared labels can explain them. A single UUID is not proof of identity. Short '
            'hostnames are not compared. Current correlation may retain several claims in one asset. '
            'No assets are split or merged, and no finding, ownership or remediation decision is changed.')


def export_review(database, export_data, output, *, expected_database_sha256):
    result = review_identity(database, export_data, expected_database_sha256=expected_database_sha256)
    rendered = json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n'
    if len(rendered.encode()) > MAX_REPORT_BYTES:
        raise ValueError('identity review exceeds 8 MiB; output was not truncated')
    _publish(Path(output), rendered)
    return dict(status='identity_review_exported', linked_row_count=result['linked_row_count'],
        fqdn_group_count=result['fqdn_group_count'], multiple_uuid_group_count=result['multiple_uuid_group_count'],
        short_hostname_not_compared_count=result['short_hostname_not_compared_count'],
        output_sha256=hashlib.sha256(rendered.encode()).hexdigest(), automatic_action=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('demo', help='run the fixed synthetic native SQLite exercise')
    create = commands.add_parser('create', help='write a new private review from a closed assessment')
    create.add_argument('database', type=Path)
    create.add_argument('--export', required=True, type=Path)
    create.add_argument('--expected-database-sha256', required=True)
    create.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == 'demo':
            from engine.demo_identity_review import exercise
            result = exercise()
        else:
            result = export_review(args.database, _read(args.export), args.output,
                expected_database_sha256=args.expected_database_sha256)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError, RecursionError, OverflowError):
        print('error: identity review failed; check closed evidence, original export, independent pin and new output', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
