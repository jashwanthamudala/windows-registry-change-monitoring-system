"""Tests for deterministic hashing and registry integrity verification."""

from __future__ import annotations

import unittest

from src.integrity_checker import compute_snapshot_hash, verify_integrity_against_baseline
from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_OK,
    INTEGRITY_BASELINE_INVALID,
    INTEGRITY_CHANGES_DETECTED,
    INTEGRITY_INCOMPLETE,
    INTEGRITY_NO_CHANGES,
    KeyCollectionResult,
    RegistrySnapshot,
    RegistryValue,
)


def _snap(data: str = "A", ts: str = "2026-01-01T00:00:00+00:00", reverse: bool = False) -> RegistrySnapshot:
    vals_list = [
        ("First", RegistryValue("First", data, "REG_SZ", 1)),
        ("Second", RegistryValue("Second", 1, "REG_DWORD", 4)),
    ]
    if reverse:
        vals_list.reverse()
    return RegistrySnapshot(
        keys={
            "HKEY_CURRENT_USER\\Software\\App": KeyCollectionResult(
                hive="HKEY_CURRENT_USER",
                key_path="Software\\App",
                category="Test",
                status=COLLECTION_STATUS_OK,
                values=dict(vals_list),
                collected_at=ts,
            )
        },
        created_at=ts,
        source="synthetic",
    )


class TestIntegrityChecker(unittest.TestCase):
    def test_deterministic_hash_ignores_timestamps_and_order(self) -> None:
        s1 = _snap("A", ts="2026-01-01T00:00:00+00:00", reverse=False)
        s2 = _snap("A", ts="2026-02-02T12:34:56+00:00", reverse=True)
        self.assertEqual(compute_snapshot_hash(s1), compute_snapshot_hash(s2))

    def test_matching_baseline(self) -> None:
        res = verify_integrity_against_baseline(_snap("A"), _snap("A", ts="2026-01-02T00:00:00+00:00"))
        self.assertEqual(res.status, INTEGRITY_NO_CHANGES)
        self.assertTrue(res.hash_match)
        self.assertEqual(res.changes, [])

    def test_mismatched_baseline_identifies_change(self) -> None:
        res = verify_integrity_against_baseline(_snap("A"), _snap("B"))
        self.assertEqual(res.status, INTEGRITY_CHANGES_DETECTED)
        self.assertFalse(res.hash_match)
        self.assertEqual(len(res.changes), 1)
        self.assertEqual(res.changes[0].value_name, "First")

    def test_invalid_or_missing_baseline(self) -> None:
        res = verify_integrity_against_baseline(None, _snap("A"), baseline_error="File missing")
        self.assertEqual(res.status, INTEGRITY_BASELINE_INVALID)
        self.assertIsNone(res.hash_match)

    def test_incomplete_verification_never_claims_no_changes(self) -> None:
        base = _snap("A")
        curr = _snap("A")
        curr.keys["HKEY_LOCAL_MACHINE\\SECURITY\\Test"] = KeyCollectionResult(
            hive="HKEY_LOCAL_MACHINE",
            key_path="SECURITY\\Test",
            category="SecurityPolicy",
            status=COLLECTION_STATUS_ACCESS_DENIED,
            values={},
            error_message="Access denied",
        )
        res = verify_integrity_against_baseline(base, curr)
        self.assertEqual(res.status, INTEGRITY_INCOMPLETE)
        self.assertNotEqual(res.status, INTEGRITY_NO_CHANGES)


if __name__ == "__main__":
    unittest.main()
