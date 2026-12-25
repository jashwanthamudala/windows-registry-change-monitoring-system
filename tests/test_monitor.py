"""Tests for polling monitor engine, duplicate suppression, and distinct transitions."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.alert_manager import AlertManager
from src.baseline_manager import BaselineManager
from src.config_manager import validate_config_dict
from src.logger import StructuredLogger
from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_OK,
    ChangeRecord,
    KeyCollectionResult,
    RegistrySnapshot,
    RegistryValue,
)
from src.monitor import RegistryMonitor
from src.rule_engine import RuleEngine


def _make_config(tmp: str):
    return validate_config_dict(
        {
            "project_name": "Test Monitor",
            "monitoring": {"polling_interval_seconds": 0.01, "default_cycles": 3},
            "paths": {
                "baseline_file": "data/baselines/baseline.json",
                "previous_snapshot_file": "data/snapshots/previous.json",
                "log_dir": "logs",
                "report_dir": "reports",
            },
            "logging": {"console_alerts": False},
            "targets": [
                {
                    "hive": "HKEY_CURRENT_USER",
                    "key_path": "Software\\TestApp",
                    "category": "ApplicationConfig",
                    "enabled": True,
                }
            ],
        },
        base_dir=Path(tmp),
    )


def _snap(val: str, status: str = COLLECTION_STATUS_OK) -> RegistrySnapshot:
    return RegistrySnapshot(
        keys={
            "HKEY_CURRENT_USER\\Software\\TestApp": KeyCollectionResult(
                hive="HKEY_CURRENT_USER",
                key_path="Software\\TestApp",
                category="ApplicationConfig",
                status=status,
                values={} if status != COLLECTION_STATUS_OK else {"Setting": RegistryValue("Setting", val, "REG_SZ", 1)},
                error_message="denied" if status != COLLECTION_STATUS_OK else None,
            )
        },
        source="synthetic",
    )


class TestAlertDuplicateSuppression(unittest.TestCase):
    def test_suppresses_identical_and_preserves_distinct_changes(self) -> None:
        engine = RuleEngine()
        mgr = AlertManager(console_alerts=False, enable_duplicate_suppression=True)

        c_ab = ChangeRecord(
            timestamp="2026-01-01T00:00:01+00:00",
            hive="HKEY_CURRENT_USER",
            key_path="Software\\TestApp",
            value_name="Setting",
            change_type="modified",
            old_value="A",
            new_value="B",
            old_type="REG_SZ",
            new_type="REG_SZ",
            category="ApplicationConfig",
            source="synthetic",
        )
        c_bc = ChangeRecord(
            timestamp="2026-01-01T00:00:02+00:00",
            hive="HKEY_CURRENT_USER",
            key_path="Software\\TestApp",
            value_name="Setting",
            change_type="modified",
            old_value="B",
            new_value="C",
            old_type="REG_SZ",
            new_type="REG_SZ",
            category="ApplicationConfig",
            source="synthetic",
        )

        # Emit A -> B, replay A -> B (suppressed), emit B -> C (preserved)
        self.assertIsNotNone(mgr.process_change(c_ab, engine.analyze_change(c_ab)))
        self.assertIsNone(mgr.process_change(c_ab, engine.analyze_change(c_ab)))
        self.assertIsNotNone(mgr.process_change(c_bc, engine.analyze_change(c_bc)))

        self.assertEqual(len(mgr.emitted_alerts), 2)
        self.assertEqual(mgr.suppressed_count, 1)
        self.assertEqual(mgr.emitted_alerts[0].new_value, "B")
        self.assertEqual(mgr.emitted_alerts[1].new_value, "C")


class TestRegistryMonitor(unittest.TestCase):
    def test_controlled_polling_transitions_and_error_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(tmp)
            mgr = BaselineManager(cfg.paths.baseline_file, cfg.paths.previous_snapshot_file)
            mgr.save_baseline(_snap("A"))

            sequence = iter([
                _snap("A"),  # cycle 1: matches baseline
                _snap("B"),  # cycle 2: A -> B
                _snap("B", status=COLLECTION_STATUS_ACCESS_DENIED),  # cycle 3: error, no fake delete
                _snap("C"),  # cycle 4: B -> C (because last good A->B state preserved)
            ])

            class SeqCollector:
                source = "synthetic"

                def collect_snapshot(self, targets, metadata=None):
                    return next(sequence)

            logger = StructuredLogger(cfg.paths.log_dir)
            try:
                monitor = RegistryMonitor(
                    config=cfg,
                    collector=SeqCollector(),  # type: ignore[arg-type]
                    baseline_manager=mgr,
                    logger=logger,
                    sleep_fn=lambda _: None,
                    output_fn=lambda _: None,
                )
                summary = monitor.run(cycles=4, interval_seconds=0.0)
            finally:
                logger.close()

            self.assertEqual(summary.cycles_completed, 4)
            self.assertEqual(len(summary.changes), 2)
            self.assertEqual((summary.changes[0].old_value, summary.changes[0].new_value), ("A", "B"))
            self.assertEqual((summary.changes[1].old_value, summary.changes[1].new_value), ("B", "C"))
            self.assertEqual(len(summary.collection_errors), 1)
            self.assertEqual(summary.integrity_result.status, "Changes detected")
            # Ensure trusted baseline remained completely untouched!
            self.assertEqual(
                mgr.load_baseline().keys["HKEY_CURRENT_USER\\Software\\TestApp"].values["Setting"].data,
                "A",
            )

    def test_keyboard_interrupt_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _make_config(tmp)
            mgr = BaselineManager(cfg.paths.baseline_file, cfg.paths.previous_snapshot_file)
            mgr.save_baseline(_snap("A"))

            class FixedCollector:
                source = "synthetic"

                def collect_snapshot(self, targets, metadata=None):
                    return _snap("A")

            def raise_interrupt(_seconds: float) -> None:
                raise KeyboardInterrupt()

            logger = StructuredLogger(cfg.paths.log_dir)
            try:
                monitor = RegistryMonitor(
                    config=cfg,
                    collector=FixedCollector(),  # type: ignore[arg-type]
                    baseline_manager=mgr,
                    logger=logger,
                    sleep_fn=raise_interrupt,
                    output_fn=lambda _: None,
                )
                summary = monitor.run(cycles=None, interval_seconds=0.01)
            finally:
                logger.close()

            self.assertEqual(summary.cycles_completed, 1)
            self.assertIn("KeyboardInterrupt", summary.terminated_reason)


if __name__ == "__main__":
    unittest.main()
