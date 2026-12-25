"""Tests for structured logging and consolidated report generation."""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.logger import StructuredLogger
from src.models import (
    INTEGRITY_CHANGES_DETECTED,
    ChangeRecord,
    IntegrityResult,
    MonitoringSessionSummary,
    SuspiciousFinding,
)
from src.report_generator import generate_reports


class TestLoggingAndReporting(unittest.TestCase):
    def _build_session(self) -> MonitoringSessionSummary:
        change = ChangeRecord(
            timestamp="2026-01-01T00:00:05+00:00",
            hive="HKEY_CURRENT_USER",
            key_path="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            value_name="ExampleStartup",
            change_type="added",
            old_value=None,
            new_value='"C:\\Program Files\\Example\\app.exe"',
            old_type=None,
            new_type="REG_SZ",
            category="Autorun",
            source="synthetic",
            details=["New REG_SZ value observed."],
        )
        finding = SuspiciousFinding(
            timestamp=change.timestamp,
            category="Autorun persistence",
            severity="Medium",
            rule_id="RULE-AR-003",
            rule_name="New Autorun Entry Observed",
            hive=change.hive,
            key_path=change.key_path,
            value_name=change.value_name,
            change_type=change.change_type,
            evidence={"new_value": change.new_value},
            reason="New startup entry observed.",
            recommended_action="Verify publisher.",
            status="Potentially suspicious",
            source="synthetic",
        )
        integrity = IntegrityResult(
            checked_at="2026-01-01T00:00:06+00:00",
            status=INTEGRITY_CHANGES_DETECTED,
            baseline_path="data/baselines/trusted_baseline.json",
            baseline_created_at="2026-01-01T00:00:00+00:00",
            baseline_hash="abc",
            current_hash="def",
            hash_match=False,
            changes=[change],
            inspected_keys=["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
            successful_keys=["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"],
            summary="1 change detected.",
        )
        return MonitoringSessionSummary(
            project_name="Windows Registry Change Monitoring System",
            session_id="test_session_01",
            mode="demo",
            start_time="2026-01-01T00:00:00+00:00",
            end_time="2026-01-01T00:00:06+00:00",
            duration_seconds=6.0,
            cycles_completed=2,
            terminated_reason="Completed",
            source="synthetic",
            categories=["Autorun"],
            inspected_locations=integrity.inspected_keys,
            successful_locations=integrity.successful_keys,
            missing_locations=[],
            inaccessible_locations=[],
            error_locations=[],
            changes=[change],
            findings=[finding],
            alerts=[],
            duplicate_alerts_suppressed=1,
            integrity_result=integrity,
            collection_errors=["Sample collection error"],
        )

    def test_json_text_and_csv_reports_generated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = generate_reports(self._build_session(), report_dir=tmp)
            self.assertIn("json", paths)
            self.assertIn("text", paths)
            self.assertIn("csv", paths)

            data = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(data["metrics"]["total_changes"], 1)
            self.assertEqual(data["metrics"]["added_count"], 1)
            self.assertEqual(data["metrics"]["suspicious_finding_count"], 1)
            self.assertEqual(data["metrics"]["severity_distribution"]["Medium"], 1)
            self.assertEqual(data["integrity_status"], INTEGRITY_CHANGES_DETECTED)
            self.assertEqual(data["collection_errors"], ["Sample collection error"])

            txt = paths["text"].read_text(encoding="utf-8")
            self.assertIn("ExampleStartup", txt)
            self.assertIn("Changes detected", txt)
            self.assertIn("Sample collection error", txt)

            with paths["csv"].open("r", encoding="utf-8", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["value_name"], "ExampleStartup")

    def test_structured_logger_separates_errors_and_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logger = StructuredLogger(tmp)
            session = self._build_session()
            try:
                logger.log_change(session.changes[0])
                logger.log_finding(session.findings[0])
                logger.error("Key access denied", event_type="collection_access_denied")
            finally:
                logger.close()

            lines = [json.loads(l) for l in logger.structured_log_path.read_text(encoding="utf-8").splitlines()]
            classes = {l["record_class"] for l in lines}
            self.assertIn("registry_change", classes)
            self.assertIn("security_finding", classes)
            self.assertIn("error", classes)
            self.assertIn("Key access denied", logger.error_log_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
