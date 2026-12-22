"""Compare two pinned ownership proposals against one reproduced assessment."""

import argparse
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
import sys

from database.inventory_assessment_queue_verify import MAX_REPORT_BYTES, _read_report
from database.inventory_routing_preview import _pinned_digest, _render, _replayed_inputs
from engine.discovery.osquery_collector import _publish, _read
from engine.inventory_queue_cli import MAX_BYTES, _json
from engine.ownership import OwnershipDirectory
from engine.risk import FindingEvidence


def _candidate(data, pin):
    if len(data) > MAX_BYTES:
        raise ValueError("candidate directory exceeds 4 MiB")
    return _pinned_digest(data, pin, "candidate"), OwnershipDirectory.from_dict(_json(data))


def compare_routing(database, export, left, right, *, expected_database_sha256,
                    expected_export_sha256, expected_left_sha256, expected_right_sha256):
    left_pin, left_directory = _candidate(left, expected_left_sha256)
    right_pin, right_directory = _candidate(right, expected_right_sha256)
    findings, baseline, as_of, db_pin, export_pin, verification = _replayed_inputs(
        database, export, expected_database_sha256, expected_export_sha256)
    differences = []
    transitions = Counter()
    seen = 0
    for line in findings.splitlines():
        if not line.strip():
            continue
        record = _json(line.encode())
        tags = record["asset_tags"]
        old, new = left_directory.resolve(tags), right_directory.resolve(tags)
        seen += 1
        if old == new:
            continue
        transitions[f"{old.status}_to_{new.status}"] += 1
        finding = FindingEvidence.from_dict(record["finding"])
        differences.append(dict(asset_id=finding.asset_id, finding_id=finding.finding_id,
                                retained=baseline.resolve(tags).to_dict(),
                                left=old.to_dict(), right=new.to_dict()))
    if seen != verification["finding_count"]:
        raise ValueError("comparison did not cover all retained findings")
    return dict(schema_version=1, report_type="verified-assessment-routing-comparison",
        retained_as_of=as_of, database_sha256=db_pin, export_sha256=export_pin,
        left_directory_sha256=left_pin, right_directory_sha256=right_pin,
        assessment_verification=verification,
        differing_finding_count=len(differences), matching_finding_count=seen-len(differences),
        differing_status_transitions=dict(transitions),
        differences=sorted(differences, key=lambda row: (row["asset_id"], row["finding_id"])),
        interpretation="Left and right are proposals over the same retained findings and tags. "
            "A matching status can still hide a changed team or rule. No ownership was accepted "
            "and no retained record was changed.")


def _replay_comparison(received, *, expected_report_sha256, **options):
    """Reproduce a received report without obtaining any input or setting from it."""
    if type(received) is not bytes or not 0 < len(received) <= MAX_REPORT_BYTES:
        raise ValueError("expected bounded private comparison bytes")
    digest = _pinned_digest(received, expected_report_sha256, "routing comparison")
    report = compare_routing(**options)
    if received != _render(report).encode("ascii"):
        raise ValueError("complete routing comparison did not reproduce")
    return report, digest


def verify_comparison(received, *, expected_report_sha256, **options):
    report, digest = _replay_comparison(received, expected_report_sha256=expected_report_sha256, **options)
    return _summary(report, "routing_comparison_reproduced", digest)


def _ambiguity_rank(difference):
    left, right = (difference[side]["status"] == "ambiguous" for side in ("left", "right"))
    if right:
        return 1 if left else 0
    return 2 if left else 3


def render_verified_table(received, *, expected_report_sha256, ambiguity_first=False, **options):
    """Project only fixed labels, flags, and private report row numbers after replay."""
    report, digest = _replay_comparison(received, expected_report_sha256=expected_report_sha256, **options)
    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("comparison_row", "retained_status", "left_status", "right_status",
                     "selected_team_changed", "matched_rules_changed", "candidate_teams_changed"))
    rows = enumerate(report["differences"], 1)
    if ambiguity_first:
        rows = sorted(rows, key=lambda item: _ambiguity_rank(item[1]))
    for row_number, difference in rows:
        left, right = difference["left"], difference["right"]
        writer.writerow((row_number, difference["retained"]["status"], left["status"], right["status"],
            *(str(left[field] != right[field]).lower() for field in
              ("team_id", "matched_rule_ids", "candidate_team_ids"))))
    table = output.getvalue()
    if len(table) > MAX_BYTES:
        raise ValueError("routing comparison table exceeds bounds")
    summary = _summary(report, "routing_comparison_table_written", digest)
    return table, dict(summary, table_sha256=sha256(table.encode("ascii")).hexdigest())


def _summary(report, status, digest):
    return dict(status=status,
        differing_finding_count=report["differing_finding_count"],
        matching_finding_count=report["matching_finding_count"],
        differing_status_transitions=report["differing_status_transitions"],
        report_sha256=digest)


def _command(argv, *, verify):
    parser = argparse.ArgumentParser(
        description="Replay a received two-proposal comparison." if verify else __doc__, allow_abbrev=False)
    if verify:
        parser.add_argument("report", type=Path)
        parser.add_argument("--expected-report-sha256", required=True)
        parser.add_argument("--table-output", type=Path, help="write a new minimized private CSV after replay")
        parser.add_argument("--ambiguity-first", action="store_true",
                            help="rank rows by ambiguity in the right proposal")
    parser.add_argument("database", type=Path)
    for role in ("export", "left", "right"):
        parser.add_argument("--" + role, type=Path, required=True)
    for role in ("database", "export", "left", "right"):
        parser.add_argument(f"--expected-{role}-sha256", required=True)
    if not verify:
        parser.add_argument("--output", type=Path, required=True, help="new private JSON report")
    args = vars(parser.parse_args(argv))
    ambiguity_first = args.pop("ambiguity_first", False)
    if ambiguity_first and args["table_output"] is None:
        parser.error("--ambiguity-first requires --table-output")
    try:
        for role in ("export", "left", "right"):
            args[role] = _read(args[role])
        if verify:
            received = _read_report(args.pop("report"))
            table_dest = args.pop("table_output")
            if table_dest is None:
                summary = verify_comparison(received, **args)
            else:
                table, summary = render_verified_table(received, ambiguity_first=ambiguity_first, **args)
                _publish(table_dest, table)
        else:
            dest = args.pop("output")
            report = compare_routing(**args)
            rendered = _render(report)
            _publish(dest, rendered)
            summary = _summary(report, "routing_comparison_written", sha256(rendered.encode("ascii")).hexdigest())
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, RecursionError, OverflowError):
        print("error: routing comparison failed; check private inputs and all independent pins",
              file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


def main(argv=None):
    return _command(argv, verify=False)


def verify_main(argv=None):
    return _command(argv, verify=True)


if __name__ == "__main__":
    raise SystemExit(main())
