"""Exercise saved inventory import, assessment retention and strict replay locally."""

import json
import hashlib
import sqlite3
import sys
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

from database.inventory_cli import store_export
from database.inventory_assessment_cli import retain_assessment
from database.inventory_assessment_verify import verify_assessment
from database.inventory_assessment_queue import build_queues
from database.inventory_assessment_queue_verify import verify_queues
from database.inventory_assessment_table import export_table
from database.inventory_investigation import export_investigation
from database.inventory_lookup import export_candidates

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def exercise():
    export = EXAMPLES / "osquery-system-info-expanded.json"
    with tempfile.TemporaryDirectory(prefix="inventory-demo-") as directory:
        root = Path(directory)
        discovery, assessed = root / "discovery.sqlite", root / "assessed.sqlite"
        store_export(export, discovery, scope="synthetic",
                     observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        original = discovery.read_bytes()
        retained = retain_assessment(discovery,
            (EXAMPLES / "inventory-findings.jsonl").read_bytes(),
            (EXAMPLES / "ownership-directory.json").read_bytes(), assessed,
            as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc),
            export_data=export.read_bytes())
        if discovery.read_bytes() != original:
            raise ValueError("discovery changed during assessment")
        discovery.unlink()
        before = assessed.read_bytes()
        verified = verify_assessment(assessed, export.read_bytes(), require_model_binding=True)
        if assessed.read_bytes() != before or verified["status"] != "assessment_reproduced":
            raise ValueError("assessment did not reproduce without mutation")
        if verified["model_binding"] != retained["model_binding"]:
            raise ValueError("model binding changed")
        queued = build_queues(assessed, export.read_bytes(),
            expected_database_sha256=hashlib.sha256(before).hexdigest(), as_of=date(2026, 11, 15))
        comparison = queued['queue_document']['priority_comparison']
        if comparison['changed_item_count'] != 1 or not comparison['changes'][0]['current_overdue']:
            raise ValueError('retained finding did not become overdue in the later review')
        if assessed.read_bytes() != before:
            raise ValueError('dated queue planning changed the retained assessment')
        queue_data = json.dumps(queued, sort_keys=True).encode()
        received = verify_queues(queue_data, assessed, export.read_bytes(),
            expected_report_sha256=hashlib.sha256(queue_data).hexdigest(),
            expected_database_sha256=hashlib.sha256(before).hexdigest(), as_of=date(2026, 11, 15))
        table = export_table(assessed, export.read_bytes(), root/'review.csv',
            expected_database_sha256=hashlib.sha256(before).hexdigest(), as_of=date(2026, 11, 15))
        if table['finding_row_count'] != 1 or table['unassessed_asset_row_count'] != 1:
            raise ValueError('table lost findings or unassessed inventory')
        selected_asset = json.loads((EXAMPLES/'inventory-findings.jsonl').read_text())['finding']['asset_id']
        lookup = export_candidates(assessed,export.read_bytes(),root/'candidates.json',
            expected_database_sha256=hashlib.sha256(before).hexdigest(),hostname='checkout.example.test')
        candidates=json.loads((root/'candidates.json').read_text())
        if lookup['candidate_count'] != 1 or candidates['candidates'][0]['asset_id'] != selected_asset or lookup['asset_selected']:
            raise ValueError('candidate lookup changed the explicit fixture selection')
        investigation = export_investigation(assessed, export.read_bytes(), root/'asset.html',
            expected_database_sha256=hashlib.sha256(before).hexdigest(),
            asset_id=selected_asset, as_of=date(2026, 11, 15))
        if investigation['finding_count'] != 1 or investigation['observation_count'] != 1:
            raise ValueError('investigation lost selected evidence')
        if assessed.read_bytes() != before:
            raise ValueError('investigation changed retained evidence')
        try:
            verify_assessment(assessed, export.read_bytes() + b"\n", require_model_binding=True)
        except ValueError:
            pass
        else:
            raise ValueError("changed original export was accepted")
    return {"status": "inventory_exercise_passed", "scope": "synthetic",
            "asset_count": verified["asset_count"], "finding_count": verified["finding_count"],
            "model_status": verified["model_binding"]["status"],
            "assessment_status": verified["status"], "changed_export": "rejected",
            "dated_queue_assigned_items": queued['queue_document']['queues']['assigned_item_count'],
            "dated_queue_changed_items": comparison['changed_item_count'],
            "recipient_queue_status": received['status'],
            "table_finding_rows": table['finding_row_count'],
            "table_unassessed_asset_rows": table['unassessed_asset_row_count'],
            "investigation_findings": investigation['finding_count'],
            "investigation_observations": investigation['observation_count'],
            "lookup_candidates": lookup['candidate_count'],
            "lookup_selected_asset": lookup['asset_selected'],
            "interpretation": "Fixed fixture dates and supplied finding/ownership claims. "
            "Local replay does not establish live discovery, accepted ownership or remediation."}


def main():
    try:
        result = exercise()
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError):
        print("error: local inventory exercise did not complete", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
