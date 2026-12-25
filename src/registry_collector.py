"""Read-only Windows Registry collection engine using Python's winreg module.

Security guarantee:
This module exclusively opens registry keys with winreg.KEY_READ and never calls
any registry-writing API (SetValueEx, DeleteValue, CreateKey, DeleteKey, etc.).
"""

from __future__ import annotations

import errno
import sys
from typing import Any, Callable

from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_ERROR,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_OK,
    KeyCollectionResult,
    MonitoringTarget,
    RegistrySnapshot,
    RegistryValue,
    normalize_hive,
    utc_now_iso,
)

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - non-Windows fallback
    winreg = None  # type: ignore[assignment]


REGISTRY_TYPE_NAMES: dict[int, str] = {
    0: "REG_NONE",
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN",
    6: "REG_LINK",
    7: "REG_MULTI_SZ",
    8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR",
    10: "REG_RESOURCE_REQUIREMENTS_LIST",
    11: "REG_QWORD",
}

if winreg is not None:
    HIVE_HANDLES: dict[str, int] = {
        "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER,
        "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
        "HKEY_USERS": winreg.HKEY_USERS,
        "HKEY_CLASSES_ROOT": winreg.HKEY_CLASSES_ROOT,
        "HKEY_CURRENT_CONFIG": winreg.HKEY_CURRENT_CONFIG,
    }
else:
    HIVE_HANDLES = {}

# Type alias for injectable read-only reader used in safe automated tests.
# Returns list of (value_name, raw_data, raw_type_id) tuples.
KeyReaderFn = Callable[[str, str], list[tuple[str, Any, int]]]


def registry_type_name(raw_type_id: int) -> str:
    """Map a Windows registry numeric value type ID to a readable type name."""
    if not isinstance(raw_type_id, int):
        return f"REG_UNKNOWN_{raw_type_id}"
    return REGISTRY_TYPE_NAMES.get(raw_type_id, f"REG_UNKNOWN_{raw_type_id}")


def normalize_registry_value(name: str, raw_data: Any, raw_type_id: int) -> RegistryValue:
    """Convert raw winreg value data into a deterministic JSON-serializable RegistryValue."""
    type_name = registry_type_name(raw_type_id)
    safe_name = str(name) if name is not None else ""

    if raw_data is None:
        return RegistryValue(
            name=safe_name,
            data=None,
            value_type=type_name,
            raw_type_id=int(raw_type_id),
            encoding="plain",
        )

    if isinstance(raw_data, (bytes, bytearray, memoryview)):
        hex_data = bytes(raw_data).hex()
        return RegistryValue(
            name=safe_name,
            data=hex_data,
            value_type=type_name,
            raw_type_id=int(raw_type_id),
            encoding="hex",
        )

    if type_name == "REG_MULTI_SZ":
        if isinstance(raw_data, (list, tuple)):
            items = [str(item) for item in raw_data]
        else:
            items = [str(raw_data)]
        return RegistryValue(
            name=safe_name,
            data=items,
            value_type=type_name,
            raw_type_id=int(raw_type_id),
            encoding="list",
        )

    if type_name in ("REG_DWORD", "REG_DWORD_BIG_ENDIAN", "REG_QWORD"):
        if isinstance(raw_data, bool):
            normalized: Any = int(raw_data)
            encoding = "plain"
        elif isinstance(raw_data, int):
            normalized = raw_data
            encoding = "plain"
        else:
            try:
                normalized = int(raw_data)
                encoding = "plain"
            except (TypeError, ValueError):
                normalized = repr(raw_data)
                encoding = "repr"
        return RegistryValue(
            name=safe_name,
            data=normalized,
            value_type=type_name,
            raw_type_id=int(raw_type_id),
            encoding=encoding,
        )

    if type_name in ("REG_SZ", "REG_EXPAND_SZ", "REG_LINK"):
        return RegistryValue(
            name=safe_name,
            data=str(raw_data),
            value_type=type_name,
            raw_type_id=int(raw_type_id),
            encoding="plain",
        )

    if isinstance(raw_data, (str, int, float, bool)):
        return RegistryValue(
            name=safe_name,
            data=raw_data,
            value_type=type_name,
            raw_type_id=int(raw_type_id),
            encoding="plain",
        )

    if isinstance(raw_data, (list, tuple)):
        return RegistryValue(
            name=safe_name,
            data=[str(x) if not isinstance(x, (int, float, bool, type(None))) else x for x in raw_data],
            value_type=type_name,
            raw_type_id=int(raw_type_id),
            encoding="list",
        )

    return RegistryValue(
        name=safe_name,
        data=repr(raw_data),
        value_type=type_name,
        raw_type_id=int(raw_type_id),
        encoding="repr",
    )


def _classify_os_error(exc: OSError) -> str:
    """Classify an OSError from winreg into missing, access_denied, or error."""
    winerr = getattr(exc, "winerror", None)
    if isinstance(exc, FileNotFoundError) or winerr in (2, 3) or exc.errno == errno.ENOENT:
        return COLLECTION_STATUS_MISSING
    if isinstance(exc, PermissionError) or winerr == 5 or exc.errno in (errno.EACCES, errno.EPERM):
        return COLLECTION_STATUS_ACCESS_DENIED
    return COLLECTION_STATUS_ERROR


def _default_winreg_reader(hive: str, key_path: str) -> list[tuple[str, Any, int]]:
    """Open a registry key strictly read-only and enumerate all its values."""
    if winreg is None:
        raise RuntimeError(
            f"winreg is unavailable on platform '{sys.platform}'. Live registry collection requires Windows."
        )
    canonical_hive = normalize_hive(hive)
    if canonical_hive not in HIVE_HANDLES:
        raise ValueError(f"Unsupported registry hive '{hive}'.")

    hive_handle = HIVE_HANDLES[canonical_hive]
    items: list[tuple[str, Any, int]] = []
    # Strictly read-only access mask: winreg.KEY_READ.
    with winreg.OpenKey(hive_handle, key_path, 0, winreg.KEY_READ) as key_handle:
        _subkey_count, value_count, _last_modified = winreg.QueryInfoKey(key_handle)
        for index in range(value_count):
            name, data, raw_type_id = winreg.EnumValue(key_handle, index)
            items.append((name, data, raw_type_id))
    return items


class RegistryCollector:
    """Collects point-in-time read-only snapshots of configured Windows Registry keys."""

    def __init__(self, key_reader: KeyReaderFn | None = None, source: str = "live") -> None:
        self._reader: KeyReaderFn = key_reader if key_reader is not None else _default_winreg_reader
        self.source = source

    def collect_target(self, target: MonitoringTarget) -> KeyCollectionResult:
        """Collect all values from a single monitoring target without modifying the registry."""
        collected_at = utc_now_iso()
        try:
            canonical_hive = normalize_hive(target.hive)
        except ValueError as exc:
            return KeyCollectionResult(
                hive=target.hive,
                key_path=target.key_path,
                category=target.category,
                status=COLLECTION_STATUS_ERROR,
                values={},
                error_message=str(exc),
                collected_at=collected_at,
            )

        try:
            raw_values = self._reader(canonical_hive, target.key_path)
            normalized_values: dict[str, RegistryValue] = {}
            for name, raw_data, raw_type_id in raw_values:
                val = normalize_registry_value(name, raw_data, raw_type_id)
                normalized_values[val.name] = val
            return KeyCollectionResult(
                hive=canonical_hive,
                key_path=target.key_path,
                category=target.category,
                status=COLLECTION_STATUS_OK,
                values=normalized_values,
                error_message=None,
                collected_at=collected_at,
            )
        except FileNotFoundError as exc:
            return KeyCollectionResult(
                hive=canonical_hive,
                key_path=target.key_path,
                category=target.category,
                status=COLLECTION_STATUS_MISSING,
                values={},
                error_message=f"Registry key not found: {exc}",
                collected_at=collected_at,
            )
        except PermissionError as exc:
            return KeyCollectionResult(
                hive=canonical_hive,
                key_path=target.key_path,
                category=target.category,
                status=COLLECTION_STATUS_ACCESS_DENIED,
                values={},
                error_message=f"Read access denied (least-privilege mode): {exc}",
                collected_at=collected_at,
            )
        except OSError as exc:
            status = _classify_os_error(exc)
            return KeyCollectionResult(
                hive=canonical_hive,
                key_path=target.key_path,
                category=target.category,
                status=status,
                values={},
                error_message=f"OS error collecting registry key ({status}): {exc}",
                collected_at=collected_at,
            )
        except Exception as exc:  # Defensive boundary so one key never breaks the session
            return KeyCollectionResult(
                hive=canonical_hive,
                key_path=target.key_path,
                category=target.category,
                status=COLLECTION_STATUS_ERROR,
                values={},
                error_message=f"Unexpected error collecting registry key: {type(exc).__name__}: {exc}",
                collected_at=collected_at,
            )

    def collect_snapshot(
        self,
        targets: list[MonitoringTarget],
        metadata: dict[str, Any] | None = None,
    ) -> RegistrySnapshot:
        """Collect a complete point-in-time snapshot across enabled monitoring targets."""
        results: dict[str, KeyCollectionResult] = {}
        for target in targets:
            if not target.enabled:
                continue
            result = self.collect_target(target)
            results[result.key_id] = result
        meta = dict(metadata or {})
        meta.setdefault("read_only", True)
        meta.setdefault("platform", sys.platform)
        meta.setdefault("target_count", len(results))
        return RegistrySnapshot(
            keys=results,
            created_at=utc_now_iso(),
            source=self.source,
            metadata=meta,
        )
