"""Reproduce distinct ownership proposal outcomes with temporary retained evidence."""

import csv
from datetime import date, datetime, timezone
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import tempfile

from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from database.inventory_export_cli import export_inventory
from database.inventory_routing_compare import compare_routing, render_verified_table
from database.inventory_routing_preview import _render

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def exercise():
    original = EXAMPLES / "osquery-system-info-expanded.json"
    export = original.read_bytes()
    retained = (EXAMPLES / "ownership-directory.json").read_bytes()
    changed = json.loads(retained)
    rule = next(row for row in changed["rules"] if row["rule_id"] == "production-cloud-platform")
    rule["team_id"] = "application-security"
    moved = json.dumps(changed).encode()
    tied = json.loads(retained)
    tied["rules"].append(dict(rule, rule_id="synthetic-equal-strength"))
    ambiguous = json.dumps(tied).encode()
    empty = json.loads(retained)
    empty["rules"] = [dict(rule, match_tags={"environment": "synthetic-absent"})]
    unmatched = json.dumps(empty).encode()
    outcomes = []
    with tempfile.TemporaryDirectory(prefix="routing-review-") as temporary:
        root = Path(temporary)
        discovery, database = root / "discovery.sqlite", root / "assessment.sqlite"
        store_export(original, discovery, scope="synthetic",
                     observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, (EXAMPLES / "inventory-findings.jsonl").read_bytes(),
            retained, database, as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=export)
        saved = database.read_bytes()
        for label, left, right, expected in (
                ("new_ambiguity", retained, ambiguous, ("resolved", "ambiguous")),
                ("ambiguity_removed", ambiguous, moved, ("ambiguous", "resolved")),
                ("same_status_team_change", retained, moved, ("resolved", "resolved")),
                ("no_matching_rule", retained, unmatched, ("resolved", "unmatched"))):
            options = dict(database=database, export=export, left=left, right=right,
                expected_database_sha256=sha256(saved).hexdigest(), expected_export_sha256=sha256(export).hexdigest(),
                expected_left_sha256=sha256(left).hexdigest(), expected_right_sha256=sha256(right).hexdigest())
            report = compare_routing(**options)
            raw = _render(report).encode("ascii")
            table, summary = render_verified_table(raw, expected_report_sha256=sha256(raw).hexdigest(),
                                                   ambiguity_first=True, **options)
            rows = list(csv.DictReader(StringIO(table)))
            if len(rows) != 1 or (rows[0]["left_status"], rows[0]["right_status"]) != expected:
                raise ValueError("routing outcome differs")
            if rows[0]["comparison_row"] != "1" or summary["differing_finding_count"] != 1:
                raise ValueError("original row reference differs")
            outcomes.append(dict(scenario=label, left=expected[0], right=expected[1],
                                 selected_team_changed=rows[0]["selected_team_changed"] == "true"))
            try:
                render_verified_table(raw + b" ", expected_report_sha256=sha256(raw+b" ").hexdigest(),
                                      ambiguity_first=True, **options)
            except ValueError:
                pass
            else:
                raise ValueError("edited report accepted")
        asset_ids = sorted(item["asset"]["asset_id"] for item in export_inventory(discovery, export_data=export)["assets"])
        if len(asset_ids) != 2:
            raise ValueError("expected two fixture assets")
        base = json.loads((EXAMPLES / "inventory-findings.jsonl").read_text())
        findings = []
        for index, asset_id in enumerate(asset_ids):
            finding = dict(base["finding"], asset_id=asset_id, finding_id=f"routing-row-{index}")
            findings.append(dict(base, finding=finding, asset_tags={"review_group": str(index)}))
        finding_bytes = ("\n".join(json.dumps(row) for row in findings) + "\n").encode()
        directory = json.loads(retained)
        directory["rules"] = [dict(rule_id=f"row-{index}", team_id="cloud-platform",
                                  match_tags={"review_group": str(index)}) for index in range(2)]
        left = json.dumps(directory).encode()
        directory["rules"][0]["team_id"] = "application-security"
        directory["rules"].append(dict(directory["rules"][1], rule_id="row-1-tie",
                                       team_id="application-security"))
        right = json.dumps(directory).encode()
        multi = root / "multi-assessment.sqlite"
        retain_assessment(discovery, finding_bytes, left, multi, as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=export)
        multi_saved = multi.read_bytes()
        options = dict(database=multi, export=export, left=left, right=right,
            expected_database_sha256=sha256(multi_saved).hexdigest(), expected_export_sha256=sha256(export).hexdigest(),
            expected_left_sha256=sha256(left).hexdigest(), expected_right_sha256=sha256(right).hexdigest())
        report = compare_routing(**options)
        raw = _render(report).encode("ascii")
        references = []
        for ranked in (False, True):
            table, _ = render_verified_table(raw, expected_report_sha256=sha256(raw).hexdigest(),
                                             ambiguity_first=ranked, **options)
            references.append([int(row["comparison_row"]) for row in csv.DictReader(StringIO(table))])
        if references != [[1, 2], [2, 1]] or multi.read_bytes() != multi_saved:
            raise ValueError("ranked rows lost original references or changed the assessment")
        if database.read_bytes() != saved:
            raise ValueError("retained assessment changed")
    return dict(status="routing_review_exercise_passed", outcomes=outcomes,
                reports_reproduced=4, repinned_edits_rejected=4, assessment_unchanged=True,
                ownership_accepted=False, multi_asset_count=2,
                default_row_references=references[0], ranked_row_references=references[1])


if __name__ == "__main__":
    print(json.dumps(exercise(), sort_keys=True))
