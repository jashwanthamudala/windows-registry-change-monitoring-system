"""Pure snapshot-to-snapshot Windows Registry change detection engine."""

from __future__ import annotations

from dataclasses import dataclass, field

from src.models import (
    COLLECTION_STATUS_OK,
    ChangeRecord,
    RegistrySnapshot,
    RegistryValue,
    utc_now_iso,
)


@dataclass
class ChangeDetectionResult:
    """Detailed output of comparing two registry snapshots."""

    changes: list[ChangeRecord] = field(default_factory=list)
    skipped_keys: dict[str, str] = field(default_factory=dict)
    compared_keys: list[str] = field(default_factory=list)


def _describe_modification(old_val: RegistryValue, new_val: RegistryValue) -> list[str]:
    details: list[str] = []
    if old_val.value_type != new_val.value_type or old_val.raw_type_id != new_val.raw_type_id:
        details.append(
            f"Registry data type changed from {old_val.value_type} ({old_val.raw_type_id}) "
            f"to {new_val.value_type} ({new_val.raw_type_id})."
        )
    if old_val.encoding != new_val.encoding:
        details.append(
            f"Value representation encoding changed from '{old_val.encoding}' to '{new_val.encoding}'."
        )
    if old_val.data != new_val.data or type(old_val.data) is not type(new_val.data):
        details.append("Registry value data changed.")
    return details


def _values_equal(old_val: RegistryValue, new_val: RegistryValue) -> bool:
    return (
        old_val.value_type == new_val.value_type
        and old_val.raw_type_id == new_val.raw_type_id
        and old_val.encoding == new_val.encoding
        and type(old_val.data) is type(new_val.data)
        and old_val.data == new_val.data
    )


def detect_changes(
    previous: RegistrySnapshot,
    current: RegistrySnapshot,
    timestamp: str | None = None,
) -> ChangeDetectionResult:
    """Compare two RegistrySnapshots and return structured added/modified/deleted records.

    Safety guarantee:
    Collection errors, access-denied keys, and missing keys are NEVER translated
    into deleted (or added) registry values. Uncomparable keys are recorded in
    `skipped_keys` with a clear explanation.
    """
    event_time = timestamp or current.created_at or utc_now_iso()
    source = current.source or previous.source or "live"
    result = ChangeDetectionResult()

    all_key_ids = sorted(set(previous.keys.keys()) | set(current.keys.keys()))
    for key_id in all_key_ids:
        prev_key = previous.keys.get(key_id)
        curr_key = current.keys.get(key_id)

        if prev_key is None and curr_key is not None:
            result.skipped_keys[key_id] = (
                "Key is present in current snapshot but absent from baseline/previous snapshot; "
                "cannot reliably compute value-level diff."
            )
            continue

        if curr_key is None and prev_key is not None:
            result.skipped_keys[key_id] = (
                "Key is present in baseline/previous snapshot but was not inspected in current snapshot; "
                "not classified as deleted."
            )
            continue

        assert prev_key is not None and curr_key is not None

        if prev_key.status != COLLECTION_STATUS_OK or curr_key.status != COLLECTION_STATUS_OK:
            result.skipped_keys[key_id] = (
                f"Skipped value comparison due to non-ok collection status "
                f"(previous={prev_key.status}, current={curr_key.status}). "
                "Collection/access/missing states are never treated as value deletions."
            )
            continue

        result.compared_keys.append(key_id)
        category = curr_key.category or prev_key.category
        all_value_names = sorted(set(prev_key.values.keys()) | set(curr_key.values.keys()))

        for value_name in all_value_names:
            old_val = prev_key.values.get(value_name)
            new_val = curr_key.values.get(value_name)

            if old_val is None and new_val is not None:
                result.changes.append(
                    ChangeRecord(
                        timestamp=event_time,
                        hive=curr_key.hive,
                        key_path=curr_key.key_path,
                        value_name=value_name,
                        change_type="added",
                        old_value=None,
                        new_value=new_val.data,
                        old_type=None,
                        new_type=new_val.value_type,
                        category=category,
                        source=source,
                        details=[f"New {new_val.value_type} value observed."],
                    )
                )
            elif old_val is not None and new_val is None:
                result.changes.append(
                    ChangeRecord(
                        timestamp=event_time,
                        hive=curr_key.hive,
                        key_path=curr_key.key_path,
                        value_name=value_name,
                        change_type="deleted",
                        old_value=old_val.data,
                        new_value=None,
                        old_type=old_val.value_type,
                        new_type=None,
                        category=category,
                        source=source,
                        details=[f"Previously observed {old_val.value_type} value is no longer present."],
                    )
                )
            elif old_val is not None and new_val is not None and not _values_equal(old_val, new_val):
                result.changes.append(
                    ChangeRecord(
                        timestamp=event_time,
                        hive=curr_key.hive,
                        key_path=curr_key.key_path,
                        value_name=value_name,
                        change_type="modified",
                        old_value=old_val.data,
                        new_value=new_val.data,
                        old_type=old_val.value_type,
                        new_type=new_val.value_type,
                        category=category,
                        source=source,
                        details=_describe_modification(old_val, new_val),
                    )
                )

    return result
