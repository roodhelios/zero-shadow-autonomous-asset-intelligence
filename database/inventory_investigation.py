"""Trace one retained asset from supplied observations to dated proposed work."""

import argparse
from datetime import date
import hashlib
from html import escape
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

MAX_REPORT_BYTES = 32 * 1024 * 1024


def _display(value):
    # JSON exposes controls and non-ASCII direction markers. HTML escaping keeps
    # supplied strings as text, including apparent URLs, tags and entity syntax.
    return escape(json.dumps(value, sort_keys=True, indent=2,
                             ensure_ascii=True, allow_nan=False), quote=True)


def _record(title, value, *, expanded=False):
    return ('<details open>' if expanded else '<details>') + (
        '<summary>' + title + '</summary><pre>' + _display(value) + '</pre></details>')


def _facts(values):
    return '<dl>' + ''.join('<dt>' + label + '</dt><dd>' + _display(value) + '</dd>'
                           for label, value in values) + '</dl>'


def _render(snapshot, dated, *, export_sha256, observation_id=None, focus_finding_id=None):
    queue = dated['queue_document']
    asset_id = snapshot['asset']['asset_id']
    items = [item for team in queue['queues']['queues'] for item in team['items']]
    items += queue['queues']['unassigned']
    selected = sorted((item for item in items if item['asset_id'] == asset_id),
        key=lambda item: (item['priority'], item['due_date'], item['finding_id']))
    findings = {item['finding_id']: item for item in snapshot['findings']}
    plans = {item['finding_id']: item for item in snapshot['remediation_plans']}
    if {item['finding_id'] for item in selected} != set(findings) or set(plans) != set(findings):
        raise ValueError('selected finding lineage differs from dated queue')
    if focus_finding_id is not None and focus_finding_id not in findings:
        raise ValueError('exact finding not found under selected asset')
    changes = {item['finding_id']: item for item in queue['priority_comparison']['changes']}
    parts = ['<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<title>Retained asset investigation</title>',
        '<style>body{font:16px system-ui,sans-serif;max-width:72rem;margin:2rem auto;padding:0 1rem;'
        'line-height:1.5;color:#18232d;background:#fff}pre{white-space:pre-wrap;overflow-wrap:anywhere;'
        'padding:1rem;background:#f1f4f6;border:1px solid #ccd5df}section{border-top:2px solid #ccd5df;'
        'margin-top:2rem}h1,h2,h3{line-height:1.25}dt{font-weight:600}dd{margin:0 0 .5rem;'
        'overflow-wrap:anywhere}summary{cursor:pointer;padding:.5rem 0}</style></head><body><main>',
        '<h1>Retained asset investigation</h1>',
        '<p>Private local review. Supplied claims and proposed work only. No accepted ownership, '
        'verified source truth, complete coverage or completed remediation is established.</p>',
        '<h2>Selection and verified inputs</h2>',
        _record('Exact selection', dict(asset_id=asset_id,
            review_as_of=queue['queues']['as_of'], retained_as_of=dated['retained_as_of'],
            database_sha256=dated['database_sha256'], original_export_sha256=export_sha256,
            inventory_batch_sha256=queue['inventory_binding']['batch_sha256'],
            snapshot_sha256=snapshot['snapshot_sha256'],
            assessment_status=dated['assessment_verification']['status'],
            model_status=dated['assessment_verification']['model_binding']['status'],
            inventory_asset_count=queue['inventory_binding']['asset_count'],
            selected_finding_count=len(selected))),
        '<p>The complete retained assessment reproduced before asset selection. Other assets '
        'are omitted from this view. Digests check consistency, not authenticity or freshness.</p>',
        '<h2>Retained asset identity</h2>',
        _facts([('Retained ID', asset_id), ('Claimed hostname', snapshot['asset']['primary_hostname']),
                ('Asset kinds', snapshot['asset']['kinds'])]),
        _record('Complete identity claims', snapshot['asset']),
        '<h2>Source observations</h2>',
        '<p>These imported fields and source row identifiers describe supplied observations. '
        'They do not prove that a finding applies to the asset.</p>']
    if observation_id is not None:
        parts.append('<p><a href="#focused-observation">Jump to the selected observation</a></p>')
    for number, observation in enumerate(snapshot['observations'], 1):
        title = 'Observation ' + str(number)
        if observation_id is not None and observation['observation_id'] == observation_id:
            parts.append('<details id="focused-observation" open><summary>' + title
                         + ' (selected)</summary><pre>' + _display(observation) + '</pre></details>')
        else:
            parts.append(_record(title, observation))
    parts.append('<h2>Findings and dated review work</h2>')
    if focus_finding_id is not None:
        parts.append('<p><a href="#focused-finding">Jump to the selected finding</a></p>')
    if not selected:
        parts.append('<p>No supplied findings for this asset. It is unassessed, '
                     'not evidence that the asset is clean, assigned or remediated.</p>')
    for number, item in enumerate(selected, 1):
        finding_id = item['finding_id']
        routing = item['ownership_resolution']
        focused = finding_id == focus_finding_id
        section = '<section id="focused-finding">' if focused else '<section>'
        title = 'Finding ' + str(number) + (' (selected)' if focused else '')
        parts.extend([section + '<h2>' + title + '</h2>',
            _facts([('Finding ID', finding_id), ('Supplied description', findings[finding_id]['description']),
                    ('Review priority', item['priority']), ('Technical risk score', item['risk_assessment']['score']),
                    ('Technical risk band', item['risk_assessment']['band']), ('Due date', item['due_date']),
                    ('Overdue at review date', item['overdue']),
                    ('Routing status', routing['status']),
                    ('Proposed team', routing['team_id'] or 'None proposed'),
                    ('Routing explanation', routing['explanation']),
                    ('Candidate teams', routing['candidate_team_ids']),
                    ('Matched rules', routing['matched_rule_ids']),
                    ('Proposed actions', item['actions'])]),
            _record('Retained finding and supplied evidence', findings[finding_id], expanded=focused),
            _record('Retained plan at the assessment date', plans[finding_id]),
            _record('Proposed work at the selected review date', item),
            _record('Date comparison', changes.get(finding_id, dict(
                finding_id=finding_id, asset_id=asset_id, date_changed=False,
                previous_priority=plans[finding_id]['priority'], current_priority=item['priority'],
                previous_overdue=plans[finding_id]['overdue'], current_overdue=item['overdue']))),
            '</section>'])
    parts.append('<p>Routing, risk and proposed actions retain the reviewed input claims. '
        'This page creates no ticket and applies no change. Keep it outside Git and share '
        'only with authorized reviewers. Rebuild from independently selected inputs to check it.</p>'
        '</main></body></html>\n')
    rendered = ''.join(parts)
    if len(rendered.encode('utf-8')) > MAX_REPORT_BYTES:
        raise ValueError('investigation report exceeds 32 MiB')
    return rendered, len(selected)


def export_investigation(database, export_data, output, *, expected_database_sha256, asset_id, as_of,
                         observation_id=None, finding_id=None):
    """Publish one self-contained display after exact-pin and complete model replay."""
    if type(expected_database_sha256) is not str or not re.fullmatch('[0-9a-f]{64}', expected_database_sha256):
        raise ValueError('independent lowercase database SHA-256 required')
    if type(asset_id) is not str or not asset_id or len(asset_id) > 256:
        raise ValueError('exact retained asset ID required')
    if observation_id is not None and finding_id is not None:
        raise ValueError('choose only one evidence focus')
    if observation_id is not None and (type(observation_id) is not str
                                       or not observation_id or len(observation_id) > 256):
        raise ValueError('exact retained observation ID required')
    if finding_id is not None and (type(finding_id) is not str or not finding_id):
        raise ValueError('exact retained finding ID required')
    if type(as_of) is not date:
        raise ValueError('explicit review date required')
    with tempfile.TemporaryDirectory(prefix='asset-investigation-') as directory:
        snapshot = Path(directory)/'assessment.sqlite'
        _snapshot(database, snapshot)
        if hashlib.sha256(snapshot.read_bytes()).hexdigest() != expected_database_sha256:
            raise ValueError('assessment differs from independent pin')
        dated = build_queues(snapshot, export_data,
            expected_database_sha256=expected_database_sha256, as_of=as_of)
        inventory = export_inventory(snapshot, export_data=export_data)
        matches = [item for item in inventory['assets'] if item['asset']['asset_id'] == asset_id]
        if len(matches) != 1:
            raise ValueError('exact asset selection not found')
        observations = matches[0]['observations']
        if observation_id is not None and sum(
            observation['observation_id'] == observation_id for observation in observations
        ) != 1:
            raise ValueError('exact observation not found under selected asset')
        rendered, finding_count = _render(matches[0], dated,
            export_sha256=hashlib.sha256(export_data).hexdigest(), observation_id=observation_id,
            focus_finding_id=finding_id)
    _publish(Path(output), rendered)
    return dict(status='asset_investigation_exported', as_of=as_of.isoformat(),
        finding_count=finding_count, observation_count=len(matches[0]['observations']),
        unassessed=finding_count == 0, output_sha256=hashlib.sha256(rendered.encode('utf-8')).hexdigest(),
        accepted_ownership=False, remediation_performed=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('database', type=Path)
    parser.add_argument('--export', required=True, type=Path, help='original saved osquery or S3 export')
    parser.add_argument('--expected-database-sha256', required=True)
    parser.add_argument('--asset-id', required=True, help='exact retained ID, never a hostname guess')
    focus = parser.add_mutually_exclusive_group()
    focus.add_argument('--observation-id',
                        help='open one exact observation under the selected asset and keep the others')
    focus.add_argument('--finding-id',
                       help='open one exact finding under the selected asset and keep the others')
    parser.add_argument('--as-of', required=True)
    parser.add_argument('--output', required=True, type=Path, help='new private self-contained HTML file')
    args = parser.parse_args(argv)
    try:
        result = export_investigation(args.database, _read(args.export), args.output,
            expected_database_sha256=args.expected_database_sha256, asset_id=args.asset_id,
            as_of=date.fromisoformat(args.as_of), observation_id=args.observation_id,
            finding_id=args.finding_id)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError,
            UnicodeError, RecursionError, OverflowError):
        print('error: asset investigation was not exported; check closed evidence, pin, selection, date and new output',
              file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
