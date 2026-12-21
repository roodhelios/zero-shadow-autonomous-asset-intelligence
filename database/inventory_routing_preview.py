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

from database.inventory_assessment_queue_verify import MAX_REPORT_BYTES, _read_report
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


def _replayed_inputs(database, export_data, expected_database_sha256, expected_export_sha256):
    export_digest = _pinned_digest(export_data, expected_export_sha256, "saved export")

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
    return findings, baseline, as_of, database_digest, export_digest, verified


def preview_routing(database, export_data, candidate_data, *, expected_database_sha256,
                    expected_export_sha256, expected_candidate_sha256):
    """Keep findings and reviewed tags fixed while comparing ownership proposals."""
    if len(candidate_data) > MAX_BYTES:
        raise ValueError("candidate directory exceeds 4 MiB")
    candidate_digest = _pinned_digest(candidate_data, expected_candidate_sha256, "candidate")
    candidate = OwnershipDirectory.from_dict(_json(candidate_data))
    findings, baseline, as_of, database_digest, export_digest, verified = _replayed_inputs(
        database, export_data, expected_database_sha256, expected_export_sha256)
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


def _render(result):
    rendered = json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    if len(rendered) > MAX_REPORT_BYTES:
        raise ValueError("routing preview exceeds 32 MiB")
    return rendered


def verify_preview(report, database, export_data, candidate_data, *, expected_report_sha256, **pins):
    """Reproduce sender bytes without deriving inputs or settings from the report."""
    if type(report) is not bytes or not 0 < len(report) <= MAX_REPORT_BYTES:
        raise ValueError("expected a bounded private report")
    digest = _pinned_digest(report, expected_report_sha256, "routing preview")
    result = preview_routing(database, export_data, candidate_data, **pins)
    if report != _render(result).encode("ascii"):
        raise ValueError("complete routing preview did not reproduce")
    return _summary(result, "routing_preview_reproduced", digest)


def _summary(result, status, digest):
    return {
        "status": status,
        "changed_finding_count": result["changed_finding_count"],
        "unchanged_finding_count": result["unchanged_finding_count"],
        "output_sha256": digest,
    }


def _command(argv, *, verify):
    parser = argparse.ArgumentParser(
        description="Reproduce an independently pinned routing preview." if verify else __doc__,
        allow_abbrev=False)
    if verify:
        parser.add_argument("report", type=Path, help="received private preview JSON")
        parser.add_argument("--expected-report-sha256", required=True)
    parser.add_argument("database", type=Path)
    parser.add_argument("--export", type=Path, required=True, help="original saved osquery or S3 export")
    parser.add_argument("--candidate", type=Path, required=True, help="proposed ownership directory JSON")
    for evidence in ("database", "export", "candidate"):
        parser.add_argument(f"--expected-{evidence}-sha256", required=True)
    if not verify:
        parser.add_argument("--output", type=Path, required=True, help="new private JSON output file")
    args = parser.parse_args(argv)
    try:
        pins = dict(expected_database_sha256=args.expected_database_sha256,
                    expected_export_sha256=args.expected_export_sha256,
                    expected_candidate_sha256=args.expected_candidate_sha256)
        if verify:
            report = _read_report(args.report)
            summary = verify_preview(report, args.database, _read(args.export), _read(args.candidate),
                expected_report_sha256=args.expected_report_sha256, **pins)
        else:
            result = preview_routing(args.database, _read(args.export), _read(args.candidate), **pins)
            rendered = _render(result)
            _publish(args.output, rendered)
            summary = _summary(result, "routing_preview_written", hashlib.sha256(rendered.encode()).hexdigest())
    except (OSError, ValueError, TypeError, KeyError, sqlite3.DatabaseError, UnicodeError,
            RecursionError, OverflowError):
        action = "did not reproduce" if verify else "was not written"
        print(f"error: routing preview {action}; check private inputs and independent pins", file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


def main(argv=None):
    return _command(argv, verify=False)


def verify_main(argv=None):
    return _command(argv, verify=True)


if __name__ == "__main__":
    raise SystemExit(main())
