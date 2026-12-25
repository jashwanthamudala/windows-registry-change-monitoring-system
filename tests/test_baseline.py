"""Tests for trusted baseline snapshot saving, loading, validation, and protection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.baseline_manager import (
    BaselineExistsError,
    BaselineManager,
    BaselineNotFoundError,
    BaselineValidationError,
)
from src.models import COLLECTION_STATUS_OK, KeyCollectionResult, RegistrySnapshot, RegistryValue


def _sample_snapshot(value_data: str = "alpha") -> RegistrySnapshot:
    return RegistrySnapshot(
        keys={
            "HKEY_CURRENT_USER\\Software\\Test": KeyCollectionResult(
                hive="HKEY_CURRENT_USER",
                key_path="Software\\Test",
                category="Test",
                status=COLLECTION_STATUS_OK,
                values={
                    "Item": RegistryValue(name="Item", data=value_data, value_type="REG_SZ", raw_type_id=1),
                    "Bytes": RegistryValue(
                        name="Bytes", data="0a0b", value_type="REG_BINARY", raw_type_id=3, encoding="hex"
                    ),
                },
            )
        },
        created_at="2026-01-01T00:00:00+00:00",
        source="synthetic",
    )


class TestBaselineManager(unittest.TestCase):
    def test_save_load_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = BaselineManager(Path(tmp) / "base.json", Path(tmp) / "prev.json")
            snap = _sample_snapshot("hello")
            mgr.save_baseline(snap)
            loaded = mgr.load_baseline()
            self.assertEqual(loaded.schema_version, snap.schema_version)
            val = loaded.keys["HKEY_CURRENT_USER\\Software\\Test"].values["Item"]
            self.assertEqual(val.data, "hello")
            self.assertEqual(val.value_type, "REG_SZ")
            bval = loaded.keys["HKEY_CURRENT_USER\\Software\\Test"].values["Bytes"]
            self.assertEqual(bval.encoding, "hex")
            self.assertEqual(bval.data, "0a0b")

    def test_prevents_accidental_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = BaselineManager(Path(tmp) / "base.json")
            mgr.save_baseline(_sample_snapshot("original"))
            with self.assertRaises(BaselineExistsError):
                mgr.save_baseline(_sample_snapshot("replacement"))
            loaded = mgr.load_baseline()
            self.assertEqual(loaded.keys["HKEY_CURRENT_USER\\Software\\Test"].values["Item"].data, "original")

    def test_explicit_overwrite_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = BaselineManager(Path(tmp) / "base.json")
            mgr.save_baseline(_sample_snapshot("original"))
            mgr.save_baseline(_sample_snapshot("updated"), allow_overwrite=True)
            loaded = mgr.load_baseline()
            self.assertEqual(loaded.keys["HKEY_CURRENT_USER\\Software\\Test"].values["Item"].data, "updated")

    def test_missing_baseline_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = BaselineManager(Path(tmp) / "missing.json")
            with self.assertRaises(BaselineNotFoundError):
                mgr.load_baseline()

    def test_corrupted_json_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "corrupt.json"
            p.write_text("{corrupt", encoding="utf-8")
            mgr = BaselineManager(p)
            with self.assertRaises(BaselineValidationError):
                mgr.load_baseline()

    def test_invalid_schema_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "invalid.json"
            p.write_text('{"schema_version": "1.0"}', encoding="utf-8")
            mgr = BaselineManager(p)
            with self.assertRaises(BaselineValidationError):
                mgr.load_baseline()

    def test_previous_snapshot_kept_separate_from_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mgr = BaselineManager(Path(tmp) / "base.json", Path(tmp) / "prev.json")
            mgr.save_baseline(_sample_snapshot("trusted"))
            mgr.save_previous_snapshot(_sample_snapshot("latest"))
            self.assertEqual(
                mgr.load_baseline().keys["HKEY_CURRENT_USER\\Software\\Test"].values["Item"].data,
                "trusted",
            )
            self.assertEqual(
                mgr.load_previous_snapshot().keys["HKEY_CURRENT_USER\\Software\\Test"].values["Item"].data,
                "latest",
            )


if __name__ == "__main__":
    unittest.main()
