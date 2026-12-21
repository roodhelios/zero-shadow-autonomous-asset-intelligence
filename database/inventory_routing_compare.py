"""Compare two pinned ownership proposals against one reproduced assessment."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("database", type=Path)
    for role in ("export", "left", "right"):
        parser.add_argument("--" + role, type=Path, required=True)
    for role in ("database", "export", "left", "right"):
        parser.add_argument(f"--expected-{role}-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private JSON report")
    args = vars(parser.parse_args(argv))
    dest = args.pop("output")
    try:
        for role in ("export", "left", "right"):
            args[role] = _read(args[role])
        report = compare_routing(**args)
        rendered = _render(report)
        _publish(dest, rendered)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, RecursionError, OverflowError):
        print("error: routing comparison failed; check the private inputs, pins and new output path",
              file=sys.stderr)
        return 2
    print(json.dumps(dict(status="routing_comparison_written",
        differing_finding_count=report["differing_finding_count"],
        matching_finding_count=report["matching_finding_count"],
        differing_status_transitions=report["differing_status_transitions"],
        report_sha256=sha256(rendered.encode("ascii")).hexdigest()), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
