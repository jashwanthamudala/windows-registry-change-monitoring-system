"""Tests for centralized configuration loading and validation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from src.config_manager import ConfigurationError, load_config, validate_config_dict


def _valid_config_dict() -> dict:
    return {
        "project_name": "Test Registry Monitor",
        "schema_version": "1.0",
        "monitoring": {"polling_interval_seconds": 1.5, "default_cycles": 2},
        "paths": {
            "baseline_file": "data/baselines/base.json",
            "previous_snapshot_file": "data/snapshots/prev.json",
            "log_dir": "logs",
            "report_dir": "reports",
        },
        "targets": [
            {
                "hive": "HKCU",
                "key_path": "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "category": "Autorun",
                "enabled": True,
            },
            {
                "hive": "HKEY_LOCAL_MACHINE",
                "key_path": "SOFTWARE\\Example",
                "category": "Test",
                "enabled": False,
            },
        ],
    }


class TestConfigManager(unittest.TestCase):
    def test_valid_config_loads_and_normalizes_hives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            cfg_path.write_text(json.dumps(_valid_config_dict()), encoding="utf-8")
            cfg = load_config(cfg_path)
            self.assertEqual(cfg.monitoring.polling_interval_seconds, 1.5)
            self.assertEqual(cfg.targets[0].hive, "HKEY_CURRENT_USER")
            self.assertEqual(len(cfg.enabled_targets), 1)
            self.assertEqual(cfg.paths.baseline_file, (Path(tmp) / "data/baselines/base.json").resolve())

    def test_missing_config_file(self) -> None:
        with self.assertRaises(ConfigurationError):
            load_config("nonexistent_config_xyz.json")

    def test_invalid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "bad.json"
            cfg_path.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ConfigurationError):
                load_config(cfg_path)

    def test_unsupported_hive(self) -> None:
        raw = _valid_config_dict()
        raw["targets"][0]["hive"] = "HKEY_FAKE_HIVE"
        with self.assertRaises(ConfigurationError):
            validate_config_dict(raw, Path("."))

    def test_invalid_polling_interval(self) -> None:
        raw = _valid_config_dict()
        raw["monitoring"]["polling_interval_seconds"] = 0
        with self.assertRaises(ConfigurationError):
            validate_config_dict(raw, Path("."))

    def test_missing_required_field(self) -> None:
        raw = _valid_config_dict()
        del raw["targets"]
        with self.assertRaises(ConfigurationError):
            validate_config_dict(raw, Path("."))

    def test_duplicate_target_rejected(self) -> None:
        raw = _valid_config_dict()
        raw["targets"].append(dict(raw["targets"][0]))
        with self.assertRaises(ConfigurationError):
            validate_config_dict(raw, Path("."))

    def test_invalid_severity_rejected(self) -> None:
        raw = _valid_config_dict()
        raw["alerting"] = {"minimum_console_severity": "Extreme"}
        with self.assertRaises(ConfigurationError):
            validate_config_dict(raw, Path("."))


if __name__ == "__main__":
    unittest.main()
