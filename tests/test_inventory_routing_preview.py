"""Exercise candidate routing with real retained SQLite evidence."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import date, datetime, timezone
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from database.inventory_assessment_cli import retain_assessment
from database.inventory_cli import store_export
from database.inventory_routing_compare import compare_routing, verify_comparison
from database.inventory_routing_preview import _render, preview_routing, verify_preview
from engine.__main__ import main


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@unittest.skipUnless(os.name == "posix", "private assessment evidence requires POSIX")
class RoutingPreviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.database = self.root / "assessed.sqlite"
        discovery = self.root / "discovery.sqlite"
        self.original = EXAMPLES / "osquery-system-info-expanded.json"
        self.export = self.original.read_bytes()
        self.retained = (EXAMPLES / "ownership-directory.json").read_bytes()
        store_export(self.original, discovery, scope="synthetic",
                     observed_at=datetime(2026, 10, 23, tzinfo=timezone.utc))
        retain_assessment(discovery, (EXAMPLES / "inventory-findings.jsonl").read_bytes(),
            self.retained, self.database, as_of=date(2026, 10, 23),
            assessed_at=datetime(2026, 10, 23, 1, tzinfo=timezone.utc), export_data=self.export)
        discovery.unlink()
        self.database_bytes = self.database.read_bytes()

    def candidate(self, *, ambiguous=False):
        directory = json.loads(self.retained)
        rule = next(rule for rule in directory["rules"] if rule["rule_id"] == "production-cloud-platform")
        changed = dict(rule, team_id="application-security")
        if ambiguous:
            directory["rules"].append(dict(changed, rule_id="proposed-tie"))
        else:
            rule.update(changed)
        return json.dumps(directory).encode()

    def preview(self, candidate, **pins):
        defaults = dict(expected_database_sha256=sha256(self.database_bytes).hexdigest(),
                        expected_export_sha256=sha256(self.export).hexdigest(),
                        expected_candidate_sha256=sha256(candidate).hexdigest())
        return preview_routing(self.database, self.export, candidate, **(defaults | pins))

    def test_reassignment_preserves_database_and_other_assessment_evidence(self):
        candidate = self.candidate()
        with patch("socket.socket", side_effect=AssertionError("no network")):
            result = self.preview(candidate)
        self.assertEqual(result["assessment_verification"]["status"], "assessment_reproduced")
        self.assertEqual((result["changed_finding_count"], result["unchanged_finding_count"]), (1, 0))
        change, = result["changes"]
        self.assertEqual(change["finding_id"], "synthetic-checkout-review")
        self.assertEqual(change["retained"]["team_id"], "cloud-platform")
        self.assertEqual(change["proposed"]["team_id"], "application-security")
        self.assertEqual(self.database.read_bytes(), self.database_bytes)
        self.assertEqual(result, self.preview(candidate))

    def test_equal_strength_stays_ambiguous_and_display_only_changes_are_not_reroutes(self):
        change, = self.preview(self.candidate(ambiguous=True))["changes"]
        self.assertEqual(change["proposed"]["status"], "ambiguous")
        self.assertIsNone(change["proposed"]["team_id"])
        self.assertEqual(change["proposed"]["candidate_team_ids"], ["application-security", "cloud-platform"])
        directory = json.loads(self.retained)
        directory["teams"][0]["display_name"] = "Renamed label"
        result = self.preview(json.dumps(directory).encode())
        self.assertEqual(result["changes"], [])
        self.assertEqual((result["changed_finding_count"], result["unchanged_finding_count"]), (0, 1))

    def test_bad_pins_stop_before_replay(self):
        with patch("database.inventory_routing_preview.verify_assessment",
                   side_effect=AssertionError("must not replay mismatched evidence")):
            for role in ("database", "export", "candidate"):
                with self.subTest(role=role), self.assertRaises(ValueError):
                    self.preview(self.retained, **{f"expected_{role}_sha256": "0" * 64})

    def test_changed_retained_decision_fails_even_with_matching_pin(self):
        with sqlite3.connect(self.database) as connection:
            connection.execute("DROP TRIGGER remediation_plans_no_update")
            connection.execute("UPDATE remediation_plans SET priority = 'P3'")
        with self.assertRaisesRegex(ValueError, "did not reproduce"):
            self.preview(self.retained, expected_database_sha256=sha256(self.database.read_bytes()).hexdigest())

    def test_public_cli_publishes_private_report_without_disclosing_details_or_overwriting(self):
        candidate = self.root / "candidate.json"
        candidate.write_bytes(self.candidate())
        report = self.root / "preview.json"
        common = [str(self.database), "--export", str(self.original), "--candidate", str(candidate),
                  "--expected-database-sha256", sha256(self.database_bytes).hexdigest(),
                  "--expected-export-sha256", sha256(self.export).hexdigest(),
                  "--expected-candidate-sha256", sha256(candidate.read_bytes()).hexdigest()]
        args = ["inventory", "routing-preview", *common, "--output", str(report)]
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            self.assertEqual(main(args), 0)
        summary = json.loads(stdout.getvalue())
        self.assertEqual(summary["status"], "routing_preview_written")
        self.assertEqual(summary["changed_finding_count"], 1)
        before = report.read_bytes()
        self.assertEqual(summary["output_sha256"], sha256(before).hexdigest())
        self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        for private in (str(self.root), "cloud-platform", "synthetic-checkout-review"):
            self.assertNotIn(private, stdout.getvalue() + stderr.getvalue())
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            self.assertEqual(main(args), 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn(str(self.root), stderr.getvalue())
        self.assertEqual(report.read_bytes(), before)
        self.assertEqual(self.database.read_bytes(), self.database_bytes)
        verify_args = ["inventory", "verify-routing-preview", str(report), *common,
                       "--expected-report-sha256", summary["output_sha256"]]
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            self.assertEqual(main(verify_args), 0)
        received = json.loads(stdout.getvalue())
        self.assertEqual(received, dict(summary, status="routing_preview_reproduced"))
        self.assertNotIn(str(self.root), stdout.getvalue() + stderr.getvalue())
        link = self.root / "alias.json"
        link.symlink_to(report)
        verify_args[2] = str(link)
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            self.assertEqual(main(verify_args), 2)
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn(str(self.root), stderr.getvalue())

    def test_recipient_replays_exact_bytes_and_rejects_a_repinned_report_edit(self):
        candidate = self.candidate()
        data = _render(self.preview(candidate)).encode()
        pins = dict(expected_database_sha256=sha256(self.database_bytes).hexdigest(),
                    expected_export_sha256=sha256(self.export).hexdigest(),
                    expected_candidate_sha256=sha256(candidate).hexdigest())
        result = verify_preview(data, self.database, self.export, candidate,
            expected_report_sha256=sha256(data).hexdigest(), **pins)
        self.assertEqual(result["status"], "routing_preview_reproduced")
        self.assertEqual(result["changed_finding_count"], 1)
        edited = data.replace(b'"changed_finding_count": 1', b'"changed_finding_count": 0')
        self.assertNotEqual(edited, data)
        for mismatched in (edited, data + b"\n"):
            with self.assertRaisesRegex(ValueError, "did not reproduce"):
                verify_preview(mismatched, self.database, self.export, candidate,
                    expected_report_sha256=sha256(mismatched).hexdigest(), **pins)
        self.assertEqual(self.database.read_bytes(), self.database_bytes)

    def test_recipient_checks_report_pin_before_assessment_replay(self):
        with patch("database.inventory_routing_preview.preview_routing",
                   side_effect=AssertionError("must not replay unmatched report")):
            with self.assertRaises(ValueError):
                verify_preview(b"received private bytes", self.database, self.export, self.retained,
                               expected_report_sha256="0" * 64)

    def compare_proposals(self, left, right, **overrides):
        pins = dict(expected_database_sha256=sha256(self.database_bytes).hexdigest(),
                    expected_export_sha256=sha256(self.export).hexdigest(),
                    expected_left_sha256=sha256(left).hexdigest(),
                    expected_right_sha256=sha256(right).hexdigest())
        return compare_routing(self.database, self.export, left, right, **(pins | overrides))

    def test_compare_replays_once_and_preserves_ambiguous_and_retained_routes(self):
        from database.inventory_routing_preview import verify_assessment

        with patch("database.inventory_routing_preview.verify_assessment", wraps=verify_assessment) as replay:
            report = self.compare_proposals(self.candidate(ambiguous=True), self.candidate())
        replay.assert_called_once()
        self.assertEqual(report["differing_status_transitions"], {"ambiguous_to_resolved": 1})
        row, = report["differences"]
        self.assertEqual(row["retained"]["team_id"], "cloud-platform")
        self.assertIsNone(row["left"]["team_id"])
        self.assertEqual(row["right"]["team_id"], "application-security")
        self.assertEqual(self.database.read_bytes(), self.database_bytes)

    def test_compare_agreement_and_same_status_team_change(self):
        stable = self.compare_proposals(self.retained, self.retained + b"\n")
        self.assertEqual((stable["matching_finding_count"], stable["differences"]), (1, []))
        self.assertNotEqual(stable["left_directory_sha256"], stable["right_directory_sha256"])
        moved = self.compare_proposals(self.retained, self.candidate())
        self.assertEqual(moved["differing_status_transitions"], {"resolved_to_resolved": 1})

    def test_compare_requires_each_pin_and_publishes_only_private_results(self):
        left = self.root / "left.json"
        right = self.root / "right.json"
        dest = self.root / "comparison.json"
        left.write_bytes(self.candidate(ambiguous=True))
        right.write_bytes(self.candidate())
        command = ["inventory", "routing-compare", str(self.database), "--output", str(dest),
                   "--export", str(self.original), "--left", str(left), "--right", str(right)]
        for role, raw in (("database", self.database_bytes), ("export", self.export),
                          ("left", left.read_bytes()), ("right", right.read_bytes())):
            command.extend(["--expected-" + role + "-sha256", sha256(raw).hexdigest()])
        for role in ("left", "right"):
            bad = command.copy()
            bad[bad.index("--expected-" + role + "-sha256") + 1] = "0" * 64
            with patch("database.inventory_routing_compare._replayed_inputs",
                       side_effect=AssertionError("bad candidate pin must stop before replay")):
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(main(bad), 2)
            self.assertFalse(dest.exists())
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn(str(self.root), err.getvalue())
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(main(command), 0)
        summary = json.loads(out.getvalue())
        self.assertNotIn("synthetic-checkout-review", out.getvalue())
        self.assertEqual(summary["differing_finding_count"], 1)
        self.assertEqual(dest.stat().st_mode & 0o777, 0o600)
        exact = dest.read_bytes()
        self.assertEqual(summary["report_sha256"], sha256(exact).hexdigest())
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(main(command), 2)
        self.assertEqual(dest.read_bytes(), exact)
        verify = ["inventory", "verify-routing-compare", str(dest), str(self.database), *command[5:],
                  "--expected-report-sha256", summary["report_sha256"]]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(main(verify), 0)
        self.assertEqual(json.loads(out.getvalue()), dict(summary, status="routing_comparison_reproduced"))
        table = self.root / "comparison.csv"
        table_args = [*verify, "--table-output", str(table)]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(main(table_args), 0)
        receipt = json.loads(out.getvalue())
        self.assertEqual(receipt["status"], "routing_comparison_table_written")
        expected = ("comparison_row,retained_status,left_status,right_status,"
                    "selected_team_changed,matched_rules_changed,candidate_teams_changed\n"
                    "1,resolved,ambiguous,resolved,true,true,true\n")
        self.assertEqual(table.read_bytes(), expected.encode("ascii"))
        self.assertEqual(receipt["table_sha256"], sha256(expected.encode("ascii")).hexdigest())
        self.assertEqual(table.stat().st_mode & 0o777, 0o600)
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(main(table_args), 2)
        self.assertEqual(table.read_text(), expected)
        table.unlink()
        with redirect_stdout(StringIO()):
            self.assertEqual(main([*table_args, "--ambiguity-first"]), 0)
        self.assertEqual(table.read_text(), expected)
        table.unlink()
        edited = exact.replace(b'"differing_finding_count": 1', b'"differing_finding_count": 0')
        self.assertNotEqual(edited, exact)
        dest.write_bytes(edited)
        table_args[table_args.index("--expected-report-sha256") + 1] = sha256(edited).hexdigest()
        with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
            self.assertEqual(main([*table_args, "--ambiguity-first"]), 2)
        self.assertFalse(table.exists())
        dest.write_bytes(exact)
        link = self.root / "alias.json"
        link.symlink_to(dest)
        verify[2] = str(link)
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as errors:
            self.assertEqual(main(verify), 2)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn(str(self.root), errors.getvalue())
        self.assertEqual(dest.read_bytes(), exact)

    def test_compare_recipient_rejects_repinned_edit_and_swapped_candidates(self):
        left, right = self.candidate(ambiguous=True), self.candidate()
        data = _render(self.compare_proposals(left, right)).encode("ascii")
        options = dict(database=self.database, export=self.export, left=left, right=right,
                       expected_database_sha256=sha256(self.database_bytes).hexdigest(),
                       expected_export_sha256=sha256(self.export).hexdigest(),
                       expected_left_sha256=sha256(left).hexdigest(),
                       expected_right_sha256=sha256(right).hexdigest())
        self.assertEqual(verify_comparison(data, expected_report_sha256=sha256(data).hexdigest(),
                                          **options)["differing_finding_count"], 1)
        edited = data.replace(b'"differing_finding_count": 1', b'"differing_finding_count": 0')
        self.assertNotEqual(edited, data)
        for changed in (edited, data + b"\n"):
            with self.assertRaisesRegex(ValueError, "did not reproduce"):
                verify_comparison(changed, expected_report_sha256=sha256(changed).hexdigest(), **options)
        swapped = options | dict(left=right, right=left,
                                 expected_left_sha256=sha256(right).hexdigest(),
                                 expected_right_sha256=sha256(left).hexdigest())
        with self.assertRaisesRegex(ValueError, "did not reproduce"):
            verify_comparison(data, expected_report_sha256=sha256(data).hexdigest(), **swapped)

    def test_ambiguity_first_keeps_original_row_references_and_stable_ties(self):
        import csv
        from database.inventory_routing_compare import render_verified_table

        def proposal(status):
            return dict(status=status, team_id=None, matched_rule_ids=[], candidate_team_ids=[])

        def difference(left, right):
            return dict(retained=proposal("resolved"), left=proposal(left), right=proposal(right))

        report = self.compare_proposals(self.retained, self.candidate())
        report["differences"] = [difference(left, right) for left, right in (
            ("resolved", "unmatched"), ("ambiguous", "resolved"),
            ("unmatched", "ambiguous"), ("ambiguous", "ambiguous"), ("resolved", "ambiguous"),
        )]
        with patch("database.inventory_routing_compare._replay_comparison", return_value=(report, "0"*64)):
            ordinary, _ = render_verified_table(b"private fixture", expected_report_sha256="0"*64)
            ranked, _ = render_verified_table(b"private fixture", expected_report_sha256="0"*64,
                                               ambiguity_first=True)
        ids = lambda table: [item["comparison_row"] for item in csv.DictReader(StringIO(table))]
        self.assertEqual(ids(ordinary), ["1", "2", "3", "4", "5"])
        self.assertEqual(ids(ranked), ["3", "5", "4", "2", "1"])

    def test_documented_routing_outcome_exercise_uses_real_retained_evidence(self):
        from engine.demo_routing_review import exercise
        with patch("socket.socket", side_effect=AssertionError("no network")):
            result = exercise()
        self.assertEqual(result["status"], "routing_review_exercise_passed")
        self.assertEqual(result["reports_reproduced"], 4)
        self.assertEqual(result["repinned_edits_rejected"], 4)
        self.assertTrue(result["assessment_unchanged"])
        self.assertFalse(result["ownership_accepted"])
        self.assertEqual(result["multi_asset_count"], 2)
        self.assertEqual(result["default_row_references"], [1, 2])
        self.assertEqual(result["ranked_row_references"], [2, 1])
        self.assertEqual([(x["left"], x["right"]) for x in result["outcomes"]],
                         [("resolved", "ambiguous"), ("ambiguous", "resolved"),
                          ("resolved", "resolved"), ("resolved", "unmatched")])
        self.assertTrue(result["outcomes"][2]["selected_team_changed"])

    def test_comparison_report_pin_rejected_before_replay(self):
        with patch("database.inventory_routing_compare.compare_routing", side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError, "independently retained pin"):
                verify_comparison(b"received private bytes", expected_report_sha256="0"*64)
