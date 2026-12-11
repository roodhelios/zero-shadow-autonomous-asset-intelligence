"""Export a verified dated assessment as a private CSV for local review."""

import argparse
import csv
from datetime import date
import hashlib
import io
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from database.inventory_assessment_queue import build_queues
from database.inventory_assessment_verify import _snapshot
from database.inventory_export_cli import export_inventory
from engine.discovery.osquery_collector import _publish, _read

MAX_TABLE_BYTES = 32*1024*1024
COLUMNS = (
    'row_kind', 'asset_id', 'finding_id', 'claimed_scope', 'review_as_of', 'retained_as_of',
    'current_priority', 'previous_priority', 'overdue', 'previous_overdue',
    'date_changed', 'opened_on', 'due_date', 'risk_score', 'risk_band', 'identity_confidence',
    'routing_status', 'proposed_team_id', 'candidate_teams_json', 'matched_rules_json',
    'risk_factors_json', 'priority_factors_json', 'proposed_actions_json',
    'database_sha256', 'original_export_sha256', 'inventory_batch_sha256', 'limitations',
)


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False, separators=(',', ':'))


class _CsvBuffer(io.StringIO):
    def __init__(self):
        super().__init__(newline='')
        self.byte_count = 0

    def write(self, text):
        size = len(text.encode('utf-8'))
        if self.byte_count+size > MAX_TABLE_BYTES:
            raise ValueError('table exceeds 32 MiB')
        self.byte_count += size
        return super().write(text)


def _cell(value):
    """Expose controls as escapes and prefix formula-like supplied strings."""
    if value is None:
        return ''
    if type(value) is bool:
        return 'true' if value else 'false'
    raw = str(value)
    # Keep records on physical lines while leaving nested JSON cells parseable.
    escaped = ''.join(f'\\u{ord(char):04x}' if ord(char) < 32 or ord(char) == 127 else char
                      for char in raw)
    if raw.lstrip().startswith(('=', '+', '-', '@')) or raw.startswith(('\t', '\r', '\n')):
        escaped = "'"+escaped
    return escaped


def _rows(document, inventory, export_sha256):
    queue = document['queue_document']
    changes = {item['finding_id']: item for item in queue['priority_comparison']['changes']}
    items = [item for team in queue['queues']['queues'] for item in team['items']]
    items += queue['queues']['unassigned']
    # Keep unresolved routing visible and sort all proposed work by urgency first.
    items.sort(key=lambda item: (item['priority'], item['due_date'], item['finding_id']))
    common = dict(review_as_of=queue['queues']['as_of'], retained_as_of=document['retained_as_of'],
        claimed_scope=inventory['import_reconciliation']['receipt']['scope'],
        database_sha256=document['database_sha256'], original_export_sha256=export_sha256,
        inventory_batch_sha256=queue['inventory_binding']['batch_sha256'])
    assessed = set()
    for item in items:
        assessed.add(item['asset_id'])
        change = changes.get(item['finding_id'])
        risk, owner = item['risk_assessment'], item['ownership_resolution']
        yield common | dict(row_kind='finding', asset_id=item['asset_id'], finding_id=item['finding_id'],
            current_priority=item['priority'], previous_priority=change['previous_priority'] if change else item['priority'],
            overdue=item['overdue'], previous_overdue=change['previous_overdue'] if change else item['overdue'],
            date_changed=change is not None, opened_on=item['opened_on'], due_date=item['due_date'],
            risk_score=risk['score'], risk_band=risk['band'], identity_confidence=risk['identity_confidence'],
            routing_status=owner['status'],
            proposed_team_id=owner['team_id'], candidate_teams_json=_json(owner['candidate_team_ids']),
            matched_rules_json=_json(owner['matched_rule_ids']), risk_factors_json=_json(risk['factors']),
            priority_factors_json=_json(item['priority_factors']), proposed_actions_json=_json(item['actions']),
            limitations='Supplied claims and proposed work. No accepted ownership or completed remediation.')
    all_assets = {item['asset']['asset_id'] for item in inventory['assets']}
    if len(all_assets-assessed) != queue['inventory_binding']['assets_without_supplied_findings']:
        raise ValueError('unassessed coverage differs from verified queue')
    for asset_id in sorted(all_assets-assessed):
        yield common | dict(row_kind='unassessed_asset', asset_id=asset_id,
            limitations='No supplied finding. Not evidence that this asset is clean or remediated.')


def export_table(database, export_data, output, *, expected_database_sha256, as_of):
    """Reproduce the complete assessment, then publish a new display-only table."""
    if type(expected_database_sha256) is not str or re.fullmatch('[0-9a-f]{64}', expected_database_sha256) is None:
        raise ValueError('independent lowercase database SHA-256 required')
    if type(as_of) is not date:
        raise ValueError('explicit review date required')
    with tempfile.TemporaryDirectory(prefix='assessment-table-') as directory:
        snapshot = Path(directory)/'assessment.sqlite'
        _snapshot(database, snapshot)
        if hashlib.sha256(snapshot.read_bytes()).hexdigest() != expected_database_sha256:
            raise ValueError('database differs from independent pin')
        # Every downstream read sees this same captured original, even if its public path changes.
        document = build_queues(snapshot, export_data,
            expected_database_sha256=expected_database_sha256, as_of=as_of)
        inventory = export_inventory(snapshot, export_data=export_data)
        stream = _CsvBuffer()
        writer = csv.DictWriter(stream, fieldnames=COLUMNS, lineterminator='\n')
        writer.writeheader()
        counts = dict(finding=0, unassessed_asset=0)
        for row in _rows(document, inventory, hashlib.sha256(export_data).hexdigest()):
            writer.writerow({key: _cell(row.get(key)) for key in COLUMNS})
            counts[row['row_kind']] += 1
        text = stream.getvalue()
    _publish(Path(output), text)
    return dict(status='assessment_review_table_exported', as_of=as_of.isoformat(),
        finding_row_count=counts['finding'], unassessed_asset_row_count=counts['unassessed_asset'],
        changed_item_count=document['queue_document']['priority_comparison']['changed_item_count'],
        output_sha256=hashlib.sha256(text.encode('utf-8')).hexdigest(),
        accepted_ownership=False, remediation_performed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('database', type=Path)
    parser.add_argument('--export', type=Path, required=True, help='original saved osquery or S3 export')
    parser.add_argument('--expected-database-sha256', required=True)
    parser.add_argument('--as-of', required=True)
    parser.add_argument('--output', type=Path, required=True, help='new private CSV path')
    args = parser.parse_args(argv)
    try:
        result = export_table(args.database, _read(args.export), args.output,
            expected_database_sha256=args.expected_database_sha256, as_of=date.fromisoformat(args.as_of))
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError,
            UnicodeError, RecursionError, OverflowError):
        print('error: assessment table was not exported; check closed evidence, pin, date and new output', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
