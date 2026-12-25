"""End-to-end integration tests across the full monitoring and demo workflows."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from demo.synthetic_data import run_synthetic_demo
from main import main as cli_main
from src.config_manager import load_config


class TestIntegrationWorkflow(unittest.TestCase):
    def test_full_synthetic_demo_workflow_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "project_name": "Windows Registry Change Monitoring System",
                        "monitoring": {"polling_interval_seconds": 0.1, "default_cycles": 2},
                        "paths": {
                            "baseline_file": "data/baselines/trusted_baseline.json",
                            "previous_snapshot_file": "data/snapshots/previous.json",
                            "log_dir": "logs",
                            "report_dir": "reports",
                        },
                        "logging": {"console_alerts": False},
                        "targets": [
                            {
                                "hive": "HKEY_CURRENT_USER",
                                "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                "category": "Autorun",
                                "enabled": True,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(cfg_path)
            lines: list[str] = []
            summary, report_paths = run_synthetic_demo(cfg, output_fn=lines.append, write_reports=True)

            self.assertEqual(summary.source, "synthetic")
            self.assertGreaterEqual(len(summary.changes), 9)
            self.assertGreaterEqual(summary.duplicate_alerts_suppressed, 1)
            self.assertEqual(summary.integrity_result.status, "Changes detected")
            # Confirm distinct LegacyUpdater transitions v1->v2 and v2->v3 both recorded
            updater_changes = [c for c in summary.changes if c.value_name == "LegacyUpdater"]
            self.assertEqual(len(updater_changes), 2)
            self.assertIn("--v1", str(updater_changes[0].old_value))
            self.assertIn("--v2", str(updater_changes[0].new_value))
            self.assertIn("--v2", str(updater_changes[1].old_value))
            self.assertIn("--v3", str(updater_changes[1].new_value))
            # Confirm simulated access-denied key produced zero fake deletion changes
            secret_changes = [c for c in summary.changes if "RestrictedExample" in c.key_path]
            self.assertEqual(secret_changes, [])
            # Confirm report artifacts exist and JSON is valid
            self.assertTrue(Path(report_paths["json"]).exists())
            self.assertTrue(Path(report_paths["text"]).exists())
            self.assertTrue(Path(report_paths["csv"]).exists())
            report_json = json.loads(Path(report_paths["json"]).read_text(encoding="utf-8"))
            self.assertEqual(report_json["source"], "synthetic")

    def test_cli_demo_and_missing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "project_name": "CLI Test Monitor",
                        "monitoring": {"polling_interval_seconds": 0.1, "default_cycles": 1},
                        "paths": {
                            "baseline_file": "data/baselines/trusted_baseline.json",
                            "previous_snapshot_file": "data/snapshots/previous.json",
                            "log_dir": "logs",
                            "report_dir": "reports",
                        },
                        "logging": {"console_alerts": False},
                        "targets": [
                            {
                                "hive": "HKEY_CURRENT_USER",
                                "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                "category": "Autorun",
                                "enabled": True,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            exit_code = cli_main(["--config", str(cfg_path), "demo"])
            self.assertEqual(exit_code, 0)
            self.assertTrue((Path(tmp) / "reports").exists())
            self.assertTrue(list((Path(tmp) / "reports").glob("registry_report_demo_*.json")))

            bad_code = cli_main(["--config", str(Path(tmp) / "missing.json"), "demo"])
            self.assertEqual(bad_code, 2)


if __name__ == "__main__":
    unittest.main()
