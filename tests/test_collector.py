"""Tests for the read-only RegistryCollector and value normalization."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_ERROR,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_OK,
    MonitoringTarget,
)
from src.registry_collector import RegistryCollector, normalize_registry_value


class TestRegistryCollector(unittest.TestCase):
    def _target(self, key_path: str = "Software\\TestKey") -> MonitoringTarget:
        return MonitoringTarget(
            hive="HKEY_CURRENT_USER",
            key_path=key_path,
            category="Test",
            enabled=True,
        )

    def test_collect_multiple_types_and_binary(self) -> None:
        def fake_reader(hive: str, key_path: str):
            return [
                ("StrVal", "hello", 1),
                ("ExpVal", "%PATH%", 2),
                ("BinVal", b"\xde\xad\xbe\xef", 3),
                ("DwordVal", 42, 4),
                ("MultiVal", ["a", "b"], 7),
                ("QwordVal", 9999999999, 11),
                ("UnknownVal", object(), 99),
            ]

        collector = RegistryCollector(key_reader=fake_reader)
        res = collector.collect_target(self._target())
        self.assertEqual(res.status, COLLECTION_STATUS_OK)
        self.assertEqual(res.values["StrVal"].value_type, "REG_SZ")
        self.assertEqual(res.values["ExpVal"].value_type, "REG_EXPAND_SZ")
        self.assertEqual(res.values["BinVal"].value_type, "REG_BINARY")
        self.assertEqual(res.values["BinVal"].data, "deadbeef")
        self.assertEqual(res.values["BinVal"].encoding, "hex")
        self.assertEqual(res.values["DwordVal"].data, 42)
        self.assertEqual(res.values["MultiVal"].data, ["a", "b"])
        self.assertEqual(res.values["QwordVal"].value_type, "REG_QWORD")
        self.assertEqual(res.values["UnknownVal"].value_type, "REG_UNKNOWN_99")
        self.assertEqual(res.values["UnknownVal"].encoding, "repr")

    def test_empty_registry_key(self) -> None:
        collector = RegistryCollector(key_reader=lambda h, k: [])
        res = collector.collect_target(self._target())
        self.assertEqual(res.status, COLLECTION_STATUS_OK)
        self.assertEqual(res.values, {})

    def test_missing_key(self) -> None:
        def missing_reader(h, k):
            raise FileNotFoundError("Key missing")

        collector = RegistryCollector(key_reader=missing_reader)
        res = collector.collect_target(self._target())
        self.assertEqual(res.status, COLLECTION_STATUS_MISSING)
        self.assertIsNotNone(res.error_message)

    def test_access_denied(self) -> None:
        def denied_reader(h, k):
            raise PermissionError("Access denied")

        collector = RegistryCollector(key_reader=denied_reader)
        res = collector.collect_target(self._target())
        self.assertEqual(res.status, COLLECTION_STATUS_ACCESS_DENIED)

    def test_unexpected_collection_error(self) -> None:
        def broken_reader(h, k):
            raise RuntimeError("boom")

        collector = RegistryCollector(key_reader=broken_reader)
        res = collector.collect_target(self._target())
        self.assertEqual(res.status, COLLECTION_STATUS_ERROR)
        self.assertIn("RuntimeError", res.error_message or "")

    def test_winreg_reader_uses_key_read_only(self) -> None:
        class FakeHandle:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeWinreg:
            HKEY_CURRENT_USER = 1
            HKEY_LOCAL_MACHINE = 2
            HKEY_USERS = 3
            HKEY_CLASSES_ROOT = 4
            HKEY_CURRENT_CONFIG = 5
            KEY_READ = 0x20019

            def __init__(self) -> None:
                self.opened_access: list[int] = []

            def OpenKey(self, hive, sub_key, reserved, access):
                self.opened_access.append(access)
                return FakeHandle()

            def QueryInfoKey(self, handle):
                return (0, 1, 0)

            def EnumValue(self, handle, index):
                return ("DemoValue", "DemoData", 1)

        fake = FakeWinreg()
        with patch("src.registry_collector.winreg", fake), patch(
            "src.registry_collector.HIVE_HANDLES",
            {"HKEY_CURRENT_USER": fake.HKEY_CURRENT_USER},
        ):
            collector = RegistryCollector()
            res = collector.collect_target(self._target())
            self.assertEqual(res.status, COLLECTION_STATUS_OK)
            self.assertEqual(fake.opened_access, [fake.KEY_READ])
            self.assertEqual(res.values["DemoValue"].data, "DemoData")

    def test_binary_normalization_deterministic(self) -> None:
        a = normalize_registry_value("b", b"\x00\x0f\xff", 3)
        b = normalize_registry_value("b", bytearray([0, 15, 255]), 3)
        self.assertEqual(a.data, b.data)
        self.assertEqual(a.data, "000fff")

    def test_disabled_targets_skipped_in_snapshot(self) -> None:
        targets = [
            MonitoringTarget("HKEY_CURRENT_USER", "Software\\On", "Test", enabled=True),
            MonitoringTarget("HKEY_CURRENT_USER", "Software\\Off", "Test", enabled=False),
        ]
        collector = RegistryCollector(key_reader=lambda h, k: [("v", 1, 4)])
        snap = collector.collect_snapshot(targets)
        self.assertEqual(len(snap.keys), 1)
        self.assertIn("HKEY_CURRENT_USER\\Software\\On", snap.keys)

    def test_source_tree_contains_no_registry_write_calls(self) -> None:
        forbidden = [
            "SetValueEx",
            "SetValue(",
            "DeleteValue",
            "DeleteKey",
            "CreateKey",
            "KEY_WRITE",
            "KEY_SET_VALUE",
            "KEY_ALL_ACCESS",
        ]
        src_dir = Path(__file__).resolve().parent.parent / "src"
        for py_file in src_dir.glob("*.py"):
            content = py_file.read_text(encoding="utf-8")
            for token in forbidden:
                # Ignore docstring mentions in registry_collector.py comment lines
                code_lines = [
                    line for line in content.splitlines()
                    if not line.strip().startswith("#") and token in line
                ]
                if py_file.name == "registry_collector.py":
                    code_lines = [l for l in code_lines if "never calls" not in l and "SetValueEx, DeleteValue" not in l]
                self.assertEqual(code_lines, [], f"Forbidden token '{token}' found in {py_file.name}: {code_lines}")


if __name__ == "__main__":
    unittest.main()
