"""Find candidate retained IDs by hostname or exact source record after complete assessment replay."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from database.inventory_assessment_verify import _snapshot, verify_assessment
from database.inventory_export_cli import export_inventory
from engine.discovery.osquery_collector import _publish, _read

MAX_CANDIDATES = 1000
MAX_REPORT_BYTES = 1024 * 1024


def _label(value, limit):
    return (type(value) is str and 1 <= len(value) <= limit
            and value == value.strip() and value.isprintable())


def lookup_candidates(database, export_data, *, expected_database_sha256, hostname=None,
                      source=None, source_record_id=None):
    """Return literal matches without selecting or merging an asset."""
    if hostname is not None:
        if not _label(hostname, 253) or source is not None or source_record_id is not None:
            raise ValueError('select an exact hostname or a source and record ID')
        query = dict(field='primary_hostname', comparison='exact_retained_string', value=hostname)
    else:
        if not _label(source, 128) or not _label(source_record_id, 512):
            raise ValueError('exact source and source record ID required')
        query = dict(field='source_record_id', comparison='exact_retained_pair',
                     source=source, value=source_record_id)
    if type(expected_database_sha256) is not str or not re.fullmatch('[0-9a-f]{64}', expected_database_sha256):
        raise ValueError('independently retained lowercase database pin required')
    with tempfile.TemporaryDirectory(prefix='inventory-lookup-') as temporary:
        snapshot=Path(temporary)/'assessment.sqlite'
        _snapshot(database,snapshot)
        if hashlib.sha256(snapshot.read_bytes()).hexdigest() != expected_database_sha256:
            raise ValueError('assessment differs from independent pin')
        # Verify every retained decision, including nonmatching assets, before filtering.
        verified=verify_assessment(snapshot,export_data,require_model_binding=True)
        inventory=export_inventory(snapshot,export_data=export_data)
        candidates=[]
        for item in inventory['assets']:
            asset=item['asset']
            matching = sorted(obs['observation_id'] for obs in item['observations']
                              if hostname is None and
                              (obs['source'], obs['source_record_id']) == (source, source_record_id))
            matched = (asset['primary_hostname'] == hostname) if hostname is not None else bool(matching)
            if matched:
                if len(candidates) == MAX_CANDIDATES:
                    raise ValueError('too many candidates; selection was not truncated')
                candidate = dict(asset_id=asset['asset_id'],
                    observation_count=len(item['observations']), finding_count=len(item['findings']),
                    unassessed=not item['findings'])
                if hostname is None:
                    candidate['matched_observation_ids'] = matching
                candidates.append(candidate)
    candidates.sort(key=lambda item:item['asset_id'])
    state='no_candidates' if not candidates else ('one_candidate' if len(candidates)==1 else 'ambiguous_candidates')
    return dict(schema_version=1,report_type=('verified-hostname-candidates' if hostname is not None else 'verified-source-record-candidates'),
        match_status=state, query=query,
        database_sha256=expected_database_sha256,original_export_sha256=hashlib.sha256(export_data).hexdigest(),
        assessment_status=verified['status'],model_status=verified['model_binding']['status'],
        inventory_asset_count=inventory['asset_count'],candidate_count=len(candidates),candidates=candidates,
        asset_selected=False,source_identity_verified=False,accepted_ownership=False,remediation_performed=False,
        interpretation='All retained assessment decisions reproduced before lookup. ' + (
            'Hostnames are supplied ' if hostname is not None else 'Source record IDs are supplied ') +
            'labels, not asset identity. Review the candidate evidence and explicitly select an exact asset ID '
            'for investigation. No case folding, DNS resolution, wildcard matching, merging or automatic choice. '
            'Existing correlation can merge supplied FQDN claims; one candidate does not prove one physical asset. '
            'Missing findings mean unassessed, not clean.')


def export_candidates(database,export_data,output,*,expected_database_sha256,**selection):
    result=lookup_candidates(database,export_data,expected_database_sha256=expected_database_sha256,**selection)
    text=json.dumps(result,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n'
    if len(text.encode()) > MAX_REPORT_BYTES:
        raise ValueError('candidate report exceeds 1 MiB')
    _publish(Path(output),text)
    return dict(status='asset_candidates_exported',match_status=result['match_status'],
        candidate_count=result['candidate_count'],output_sha256=hashlib.sha256(text.encode()).hexdigest(),
        asset_selected=False,source_identity_verified=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('database',type=Path)
    parser.add_argument('--export',required=True,type=Path,help='exact original saved export')
    parser.add_argument('--expected-database-sha256',required=True)
    query=parser.add_mutually_exclusive_group(required=True)
    query.add_argument('--hostname',help='exact retained primary hostname')
    query.add_argument('--source-record-id',help='exact retained record ID, requires --source')
    parser.add_argument('--source',help='exact retained source, paired with --source-record-id')
    parser.add_argument('--output',required=True,type=Path,help='new private candidate JSON file')
    args=parser.parse_args(argv)
    try:
        result=export_candidates(args.database,_read(args.export),args.output,
            expected_database_sha256=args.expected_database_sha256,hostname=args.hostname,
            source=args.source,source_record_id=args.source_record_id)
    except (OSError,ValueError,TypeError,KeyError,sqlite3.DatabaseError,UnicodeError,RecursionError,OverflowError):
        print('error: candidate lookup failed; check closed evidence, independent pin, exact label and new output',file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=='__main__':raise SystemExit(main())
