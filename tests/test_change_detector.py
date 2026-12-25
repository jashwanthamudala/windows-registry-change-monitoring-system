"""Tests for snapshot-to-snapshot registry change detection."""

from __future__ import annotations

import unittest

from src.change_detector import detect_changes
from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_OK,
    KeyCollectionResult,
    RegistrySnapshot,
    RegistryValue,
)


def _make_snapshot(values_by_key: dict[str, dict[str, RegistryValue]], status: str = COLLECTION_STATUS_OK) -> RegistrySnapshot:
    keys = {}
    for key_id, vals in values_by_key.items():
        hive, path = key_id.split("\\", 1)
        keys[key_id] = KeyCollectionResult(
            hive=hive,
            key_path=path,
            category="Test",
            status=status,
            values=vals,
        )
    return RegistrySnapshot(keys=keys, created_at="2026-01-01T00:00:00+00:00", source="synthetic")


class TestChangeDetector(unittest.TestCase):
    def test_added_modified_deleted_detected(self) -> None:
        prev = _make_snapshot(
            {
                "HKEY_CURRENT_USER\\Software\\App": {
                    "Keep": RegistryValue("Keep", "same", "REG_SZ", 1),
                    "Mod": RegistryValue("Mod", "old", "REG_SZ", 1),
                    "Gone": RegistryValue("Gone", 1, "REG_DWORD", 4),
                }
            }
        )
        curr = _make_snapshot(
            {
                "HKEY_CURRENT_USER\\Software\\App": {
                    "Keep": RegistryValue("Keep", "same", "REG_SZ", 1),
                    "Mod": RegistryValue("Mod", "new", "REG_SZ", 1),
                    "Added": RegistryValue("Added", "hello", "REG_SZ", 1),
                }
            }
        )
        res = detect_changes(prev, curr)
        by_name = {c.value_name: c for c in res.changes}
        self.assertEqual(set(by_name.keys()), {"Added", "Mod", "Gone"})
        self.assertEqual(by_name["Added"].change_type, "added")
        self.assertEqual(by_name["Mod"].change_type, "modified")
        self.assertEqual(by_name["Mod"].old_value, "old")
        self.assertEqual(by_name["Mod"].new_value, "new")
        self.assertEqual(by_name["Gone"].change_type, "deleted")

    def test_empty_previous_and_current_snapshots(self) -> None:
        empty = _make_snapshot({"HKEY_CURRENT_USER\\Software\\App": {}})
        populated = _make_snapshot(
            {"HKEY_CURRENT_USER\\Software\\App": {"A": RegistryValue("A", 1, "REG_DWORD", 4)}}
        )
        self.assertEqual(detect_changes(empty, populated).changes[0].change_type, "added")
        self.assertEqual(detect_changes(populated, empty).changes[0].change_type, "deleted")

    def test_data_type_and_binary_changes_detected(self) -> None:
        prev = _make_snapshot(
            {
                "HKEY_CURRENT_USER\\Software\\App": {
                    "TypeSwap": RegistryValue("TypeSwap", "1", "REG_SZ", 1),
                    "Blob": RegistryValue("Blob", "0102", "REG_BINARY", 3, encoding="hex"),
                }
            }
        )
        curr = _make_snapshot(
            {
                "HKEY_CURRENT_USER\\Software\\App": {
                    "TypeSwap": RegistryValue("TypeSwap", 1, "REG_DWORD", 4),
                    "Blob": RegistryValue("Blob", "0103", "REG_BINARY", 3, encoding="hex"),
                }
            }
        )
        res = detect_changes(prev, curr)
        by_name = {c.value_name: c for c in res.changes}
        self.assertEqual(by_name["TypeSwap"].old_type, "REG_SZ")
        self.assertEqual(by_name["TypeSwap"].new_type, "REG_DWORD")
        self.assertEqual(by_name["Blob"].old_value, "0102")
        self.assertEqual(by_name["Blob"].new_value, "0103")

    def test_equivalent_different_ordering_no_changes(self) -> None:
        prev = _make_snapshot(
            {
                "HKEY_CURRENT_USER\\Software\\B": {"Y": RegistryValue("Y", 2, "REG_DWORD", 4), "X": RegistryValue("X", 1, "REG_DWORD", 4)},
                "HKEY_CURRENT_USER\\Software\\A": {"Z": RegistryValue("Z", "ok", "REG_SZ", 1)},
            }
        )
        curr = _make_snapshot(
            {
                "HKEY_CURRENT_USER\\Software\\A": {"Z": RegistryValue("Z", "ok", "REG_SZ", 1)},
                "HKEY_CURRENT_USER\\Software\\B": {"X": RegistryValue("X", 1, "REG_DWORD", 4), "Y": RegistryValue("Y", 2, "REG_DWORD", 4)},
            }
        )
        self.assertEqual(detect_changes(prev, curr).changes, [])

    def test_inaccessible_or_missing_key_not_treated_as_deleted(self) -> None:
        prev = _make_snapshot(
            {"HKEY_LOCAL_MACHINE\\SOFTWARE\\Secret": {"Val": RegistryValue("Val", 1, "REG_DWORD", 4)}}
        )
        denied = _make_snapshot({"HKEY_LOCAL_MACHINE\\SOFTWARE\\Secret": {}}, status=COLLECTION_STATUS_ACCESS_DENIED)
        missing = _make_snapshot({"HKEY_LOCAL_MACHINE\\SOFTWARE\\Secret": {}}, status=COLLECTION_STATUS_MISSING)

        res_denied = detect_changes(prev, denied)
        self.assertEqual(res_denied.changes, [])
        self.assertIn("HKEY_LOCAL_MACHINE\\SOFTWARE\\Secret", res_denied.skipped_keys)

        res_missing = detect_changes(prev, missing)
        self.assertEqual(res_missing.changes, [])
        self.assertIn("HKEY_LOCAL_MACHINE\\SOFTWARE\\Secret", res_missing.skipped_keys)


if __name__ == "__main__":
    unittest.main()
