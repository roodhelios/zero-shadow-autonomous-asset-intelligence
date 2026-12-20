"""Preview a candidate ownership directory against reproduced retained findings."""

import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import tempfile

from database.inventory_assessment_verify import _snapshot, verify_assessment
from engine.discovery.osquery_collector import _publish, _read
from engine.inventory_queue_cli import MAX_BYTES, _json
from engine.ownership import OwnershipDirectory
from engine.risk import FindingEvidence


def _pinned_digest(data, expected, label):
    if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError(f"an independently retained {label} SHA-256 is required")
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected:
        raise ValueError(f"{label} differs from its independently retained pin")
    return digest


def preview_routing(database, export_data, candidate_data, *, expected_database_sha256,
                    expected_export_sha256, expected_candidate_sha256):
    """Keep findings and reviewed tags fixed while comparing ownership proposals."""
    if len(candidate_data) > MAX_BYTES:
        raise ValueError("candidate directory exceeds 4 MiB")
    candidate_digest = _pinned_digest(candidate_data, expected_candidate_sha256, "candidate")
    export_digest = _pinned_digest(export_data, expected_export_sha256, "saved export")
    candidate = OwnershipDirectory.from_dict(_json(candidate_data))

    with tempfile.TemporaryDirectory(prefix="routing-preview-") as directory:
        snapshot = Path(directory) / "assessment.sqlite"
        _snapshot(database, snapshot)
        database_digest = _pinned_digest(snapshot.read_bytes(), expected_database_sha256, "assessment")
        verified = verify_assessment(snapshot, export_data, require_model_binding=True)
        with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro", uri=True)) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA trusted_schema=OFF")
            findings, retained, as_of = connection.execute(
                "SELECT findings_jsonl, ownership_directory_json, as_of FROM inventory_assessment_input"
            ).fetchone()

    baseline = OwnershipDirectory.from_dict(_json(retained.encode()))
    changes = []
    finding_count = 0
    for line in findings.splitlines():
        if not line.strip():
            continue
        record = _json(line.encode())
        finding_count += 1
        previous = baseline.resolve(record["asset_tags"])
        proposed = candidate.resolve(record["asset_tags"])
        if previous != proposed:
            finding = FindingEvidence.from_dict(record["finding"])
            changes.append({
                "asset_id": finding.asset_id,
                "finding_id": finding.finding_id,
                "retained": previous.to_dict(),
                "proposed": proposed.to_dict(),
            })
    if finding_count != verified["finding_count"]:
        raise ValueError("routing preview does not cover all retained findings")
    return {
        "schema_version": 1,
        "report_type": "verified-assessment-routing-preview",
        "retained_as_of": as_of,
        "database_sha256": database_digest,
        "export_sha256": export_digest,
        "candidate_directory_sha256": candidate_digest,
        "assessment_verification": verified,
        "changed_finding_count": len(changes),
        "unchanged_finding_count": finding_count - len(changes),
        "changes": sorted(changes, key=lambda row: (row["asset_id"], row["finding_id"])),
        "interpretation": (
            "Only ownership proposals for retained findings were compared. Reviewed tags remain "
            "caller claims. Rules or candidate teams can change without changing the selected team. "
            "No ownership was accepted, risk or priority recalculated, or retained evidence changed."
        ),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("database", type=Path)
    parser.add_argument("--export", type=Path, required=True, help="original saved osquery or S3 export")
    parser.add_argument("--candidate", type=Path, required=True, help="proposed ownership directory JSON")
    for evidence in ("database", "export", "candidate"):
        parser.add_argument(f"--expected-{evidence}-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private JSON output file")
    args = parser.parse_args(argv)
    try:
        result = preview_routing(args.database, _read(args.export), _read(args.candidate),
            expected_database_sha256=args.expected_database_sha256,
            expected_export_sha256=args.expected_export_sha256,
            expected_candidate_sha256=args.expected_candidate_sha256)
        rendered = json.dumps(result, sort_keys=True, indent=2, allow_nan=False) + "\n"
        _publish(args.output, rendered)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError,
            RecursionError, OverflowError):
        print("error: routing preview was not written; check retained evidence, pins, candidate and new output path",
              file=sys.stderr)
        return 2
    print(json.dumps({
        "status": "routing_preview_written",
        "changed_finding_count": result["changed_finding_count"],
        "unchanged_finding_count": result["unchanged_finding_count"],
        "output_sha256": hashlib.sha256(rendered.encode()).hexdigest(),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
