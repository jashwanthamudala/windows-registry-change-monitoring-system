"""Trusted baseline snapshot persistence, validation, and overwrite protection."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_ERROR,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_OK,
    RegistrySnapshot,
)

_VALID_STATUSES = {
    COLLECTION_STATUS_OK,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_ERROR,
}


class BaselineError(Exception):
    """Base exception for baseline management errors."""


class BaselineNotFoundError(BaselineError):
    """Raised when a required trusted baseline file does not exist."""


class BaselineExistsError(BaselineError):
    """Raised when attempting to overwrite an existing trusted baseline without explicit approval."""


class BaselineValidationError(BaselineError):
    """Raised when a baseline snapshot file is corrupted or fails schema validation."""


def validate_snapshot(snapshot: RegistrySnapshot) -> None:
    """Validate internal consistency of a RegistrySnapshot."""
    if not isinstance(snapshot, RegistrySnapshot):
        raise BaselineValidationError("Snapshot must be a RegistrySnapshot instance.")
    if not snapshot.schema_version or not isinstance(snapshot.schema_version, str):
        raise BaselineValidationError("Snapshot schema_version must be a non-empty string.")
    if not snapshot.created_at or not isinstance(snapshot.created_at, str):
        raise BaselineValidationError("Snapshot created_at must be a non-empty ISO timestamp string.")
    if not isinstance(snapshot.keys, dict):
        raise BaselineValidationError("Snapshot keys must be a dictionary.")

    for key_id, key_result in snapshot.keys.items():
        if key_result.status not in _VALID_STATUSES:
            raise BaselineValidationError(
                f"Invalid collection status '{key_result.status}' for key '{key_id}'."
            )
        if not isinstance(key_result.values, dict):
            raise BaselineValidationError(f"Key '{key_id}' values must be a dictionary.")
        for val_name, val in key_result.values.items():
            if not isinstance(val.raw_type_id, int):
                raise BaselineValidationError(
                    f"Value '{val_name}' in '{key_id}' has non-integer raw_type_id."
                )
            if not isinstance(val.value_type, str) or not val.value_type:
                raise BaselineValidationError(
                    f"Value '{val_name}' in '{key_id}' has invalid value_type."
                )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically using a temporary file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False)
    try:
        tmp_path.write_text(text, encoding="utf-8")
        tmp_path.replace(path)
    except OSError as exc:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise BaselineError(f"Failed to write snapshot file '{path}': {exc}") from exc


def load_snapshot(path: str | Path) -> RegistrySnapshot:
    """Load and validate a RegistrySnapshot from a JSON file."""
    file_path = Path(path)
    if not file_path.exists():
        raise BaselineNotFoundError(f"Snapshot file not found: {file_path}")
    if not file_path.is_file():
        raise BaselineValidationError(f"Snapshot path is not a file: {file_path}")
    try:
        content = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineValidationError(f"Unable to read snapshot file '{file_path}': {exc}") from exc
    try:
        raw = json.loads(content)
    except json.JSONDecodeError as exc:
        raise BaselineValidationError(f"Corrupted JSON in snapshot file '{file_path}': {exc}") from exc
    try:
        snapshot = RegistrySnapshot.from_dict(raw)
        validate_snapshot(snapshot)
    except (ValueError, TypeError, KeyError) as exc:
        raise BaselineValidationError(f"Invalid snapshot structure in '{file_path}': {exc}") from exc
    return snapshot


class BaselineManager:
    """Manages trusted baseline snapshots and separate previous monitoring snapshots."""

    def __init__(self, baseline_path: str | Path, previous_snapshot_path: str | Path | None = None) -> None:
        self.baseline_path = Path(baseline_path)
        self.previous_snapshot_path = (
            Path(previous_snapshot_path) if previous_snapshot_path is not None else None
        )

    def baseline_exists(self) -> bool:
        return self.baseline_path.exists()

    def save_baseline(self, snapshot: RegistrySnapshot, allow_overwrite: bool = False) -> Path:
        """Persist a trusted baseline snapshot.

        Refuses to overwrite an existing baseline unless allow_overwrite=True.
        """
        validate_snapshot(snapshot)
        if self.baseline_path.exists() and not allow_overwrite:
            raise BaselineExistsError(
                f"Trusted baseline already exists at '{self.baseline_path}'. "
                "Use an explicit baseline update operation (--update) to replace it."
            )
        _atomic_write_json(self.baseline_path, snapshot.to_dict())
        return self.baseline_path

    def load_baseline(self) -> RegistrySnapshot:
        """Load and validate the trusted baseline snapshot."""
        return load_snapshot(self.baseline_path)

    def save_previous_snapshot(self, snapshot: RegistrySnapshot) -> Path | None:
        """Persist the latest monitoring snapshot separately from the trusted baseline."""
        if self.previous_snapshot_path is None:
            return None
        validate_snapshot(snapshot)
        _atomic_write_json(self.previous_snapshot_path, snapshot.to_dict())
        return self.previous_snapshot_path

    def load_previous_snapshot(self) -> RegistrySnapshot | None:
        """Load the previous monitoring snapshot if available and valid."""
        if self.previous_snapshot_path is None or not self.previous_snapshot_path.exists():
            return None
        return load_snapshot(self.previous_snapshot_path)
