"""Registry integrity verification using baseline comparison and deterministic SHA-256 hashing."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from src.baseline_manager import BaselineError, BaselineManager
from src.change_detector import detect_changes
from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_ERROR,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_OK,
    INTEGRITY_BASELINE_INVALID,
    INTEGRITY_CHANGES_DETECTED,
    INTEGRITY_INCOMPLETE,
    INTEGRITY_NO_CHANGES,
    IntegrityResult,
    RegistrySnapshot,
    utc_now_iso,
)


def canonicalize_snapshot_for_hash(snapshot: RegistrySnapshot) -> dict[str, Any]:
    """Produce a deterministic, ordering-independent structure representing registry state.

    Timestamps (`created_at`, `collected_at`) and runtime metadata are excluded so
    two snapshots with identical registry content always produce the exact same hash.
    """
    keys_payload: dict[str, Any] = {}
    for key_id in sorted(snapshot.keys.keys()):
        key_res = snapshot.keys[key_id]
        values_payload: dict[str, Any] = {}
        for val_name in sorted(key_res.values.keys()):
            val = key_res.values[val_name]
            values_payload[val_name] = {
                "data": val.data,
                "encoding": val.encoding,
                "raw_type_id": val.raw_type_id,
                "value_type": val.value_type,
            }
        keys_payload[key_id] = {
            "category": key_res.category,
            "hive": key_res.hive,
            "key_path": key_res.key_path,
            "status": key_res.status,
            "values": values_payload,
        }
    return {
        "schema_version": snapshot.schema_version,
        "keys": keys_payload,
    }


def compute_snapshot_hash(snapshot: RegistrySnapshot) -> str:
    """Compute a deterministic SHA-256 checksum over a normalized RegistrySnapshot."""
    canonical = canonicalize_snapshot_for_hash(snapshot)
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def verify_integrity_against_baseline(
    baseline: RegistrySnapshot | None,
    current: RegistrySnapshot,
    baseline_path: str = "",
    baseline_error: str | None = None,
) -> IntegrityResult:
    """Compare current snapshot against a trusted baseline and report integrity accurately."""
    checked_at = utc_now_iso()
    inspected_keys = sorted(current.keys.keys())
    successful_keys = sorted(k for k, v in current.keys.items() if v.status == COLLECTION_STATUS_OK)
    missing_keys = sorted(k for k, v in current.keys.items() if v.status == COLLECTION_STATUS_MISSING)
    inaccessible_keys = sorted(k for k, v in current.keys.items() if v.status == COLLECTION_STATUS_ACCESS_DENIED)
    error_keys = sorted(k for k, v in current.keys.items() if v.status == COLLECTION_STATUS_ERROR)

    collection_errors: list[str] = []
    for k in sorted(current.keys.keys()):
        res = current.keys[k]
        if res.status != COLLECTION_STATUS_OK and res.error_message:
            collection_errors.append(f"{k} [{res.status}]: {res.error_message}")

    current_hash = compute_snapshot_hash(current)

    if baseline is None:
        err_msg = baseline_error or "Trusted baseline snapshot is missing or invalid."
        return IntegrityResult(
            checked_at=checked_at,
            status=INTEGRITY_BASELINE_INVALID,
            baseline_path=baseline_path,
            baseline_created_at=None,
            baseline_hash=None,
            current_hash=current_hash,
            hash_match=None,
            changes=[],
            inspected_keys=inspected_keys,
            successful_keys=successful_keys,
            missing_keys=missing_keys,
            inaccessible_keys=inaccessible_keys,
            error_keys=error_keys,
            errors=[err_msg, *collection_errors],
            summary=f"{INTEGRITY_BASELINE_INVALID}: {err_msg}",
        )

    baseline_hash = compute_snapshot_hash(baseline)
    hash_match = baseline_hash == current_hash
    diff = detect_changes(baseline, current, timestamp=checked_at)

    incomplete_reasons: list[str] = []
    for skipped_key, reason in sorted(diff.skipped_keys.items()):
        incomplete_reasons.append(f"{skipped_key}: {reason}")
    for err in collection_errors:
        if err not in incomplete_reasons:
            incomplete_reasons.append(err)

    has_incomplete = bool(diff.skipped_keys or missing_keys or inaccessible_keys or error_keys)

    if diff.changes:
        status = INTEGRITY_CHANGES_DETECTED
        if has_incomplete:
            summary = (
                f"{INTEGRITY_CHANGES_DETECTED}: {len(diff.changes)} change(s) detected relative to "
                f"trusted baseline. Note: verification was incomplete because "
                f"{len(diff.skipped_keys)} key(s) could not be compared."
            )
        else:
            summary = (
                f"{INTEGRITY_CHANGES_DETECTED}: {len(diff.changes)} change(s) detected relative to trusted baseline."
            )
    elif has_incomplete or not hash_match:
        status = INTEGRITY_INCOMPLETE
        if has_incomplete:
            summary = (
                f"{INTEGRITY_INCOMPLETE}: No value changes detected in readable keys, "
                f"but {len(diff.skipped_keys)} key(s) could not be fully compared against the trusted baseline."
            )
        else:
            summary = (
                f"{INTEGRITY_INCOMPLETE}: Snapshot checksum mismatch detected without comparable value diffs."
            )
    else:
        status = INTEGRITY_NO_CHANGES
        summary = (
            f"{INTEGRITY_NO_CHANGES}: All {len(diff.compared_keys)} configured registry key(s) "
            "match the trusted baseline (SHA-256 verified)."
        )

    return IntegrityResult(
        checked_at=checked_at,
        status=status,
        baseline_path=baseline_path,
        baseline_created_at=baseline.created_at,
        baseline_hash=baseline_hash,
        current_hash=current_hash,
        hash_match=hash_match,
        changes=diff.changes,
        inspected_keys=inspected_keys,
        successful_keys=successful_keys,
        missing_keys=missing_keys,
        inaccessible_keys=inaccessible_keys,
        error_keys=error_keys,
        errors=incomplete_reasons,
        summary=summary,
    )


def verify_with_baseline_manager(
    baseline_manager: BaselineManager,
    current: RegistrySnapshot,
) -> IntegrityResult:
    """Load the trusted baseline via BaselineManager and perform integrity verification."""
    try:
        baseline = baseline_manager.load_baseline()
        return verify_integrity_against_baseline(
            baseline=baseline,
            current=current,
            baseline_path=str(baseline_manager.baseline_path),
        )
    except BaselineError as exc:
        return verify_integrity_against_baseline(
            baseline=None,
            current=current,
            baseline_path=str(baseline_manager.baseline_path),
            baseline_error=str(exc),
        )
