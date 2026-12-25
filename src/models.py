"""Shared data models and constants for the Windows Registry Change Monitoring System."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SCHEMA_VERSION = "1.0"

SUPPORTED_HIVES: tuple[str, ...] = (
    "HKEY_CURRENT_USER",
    "HKEY_LOCAL_MACHINE",
    "HKEY_USERS",
    "HKEY_CLASSES_ROOT",
    "HKEY_CURRENT_CONFIG",
)

HIVE_ALIASES: dict[str, str] = {
    "HKCU": "HKEY_CURRENT_USER",
    "HKEY_CURRENT_USER": "HKEY_CURRENT_USER",
    "HKLM": "HKEY_LOCAL_MACHINE",
    "HKEY_LOCAL_MACHINE": "HKEY_LOCAL_MACHINE",
    "HKU": "HKEY_USERS",
    "HKEY_USERS": "HKEY_USERS",
    "HKCR": "HKEY_CLASSES_ROOT",
    "HKEY_CLASSES_ROOT": "HKEY_CLASSES_ROOT",
    "HKCC": "HKEY_CURRENT_CONFIG",
    "HKEY_CURRENT_CONFIG": "HKEY_CURRENT_CONFIG",
}

SEVERITY_ORDER: dict[str, int] = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
}

COLLECTION_STATUS_OK = "ok"
COLLECTION_STATUS_MISSING = "missing"
COLLECTION_STATUS_ACCESS_DENIED = "access_denied"
COLLECTION_STATUS_ERROR = "error"

INTEGRITY_NO_CHANGES = "No detected changes"
INTEGRITY_CHANGES_DETECTED = "Changes detected"
INTEGRITY_INCOMPLETE = "Verification incomplete"
INTEGRITY_BASELINE_INVALID = "Baseline unavailable or invalid"

DEFAULT_LIMITATIONS: list[str] = [
    "Polling-based monitoring can miss short-lived registry changes created and reverted between polling intervals.",
    "Read-only least-privilege execution cannot inspect protected keys that deny read access to the current user.",
    "Suspicious rule matches are heuristic indicators for defensive review and do not by themselves confirm malware.",
    "Only explicitly configured registry paths are inspected; unconfigured hives, subkeys, or values are outside scope.",
    "Binary and unknown registry value types are normalized deterministically for comparison and may require external decoding during triage.",
]


def utc_now_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def normalize_hive(hive: str) -> str:
    """Normalize a registry hive alias or name to its canonical HKEY_* form."""
    if not isinstance(hive, str):
        raise ValueError(f"Registry hive must be a string, got {type(hive).__name__}.")
    key = hive.strip().upper()
    if key not in HIVE_ALIASES:
        raise ValueError(
            f"Unsupported registry hive '{hive}'. Supported hives: {', '.join(SUPPORTED_HIVES)}."
        )
    return HIVE_ALIASES[key]


def make_key_id(hive: str, key_path: str) -> str:
    """Build a canonical identifier combining hive and registry key path."""
    cleaned_path = key_path.strip("\\/")
    return f"{normalize_hive(hive)}\\{cleaned_path}"


@dataclass
class MonitoringTarget:
    """Configuration entry representing a single approved registry key to monitor."""

    hive: str
    key_path: str
    category: str
    enabled: bool = True
    description: str = ""

    @property
    def key_id(self) -> str:
        return make_key_id(self.hive, self.key_path)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MonitoringTarget:
        return cls(
            hive=normalize_hive(raw["hive"]),
            key_path=str(raw["key_path"]).strip("\\/"),
            category=str(raw["category"]).strip(),
            enabled=bool(raw.get("enabled", True)),
            description=str(raw.get("description", "")),
        )


@dataclass
class RegistryValue:
    """Normalized, JSON-serializable representation of a single registry value."""

    name: str
    data: Any
    value_type: str
    raw_type_id: int
    encoding: str = "plain"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RegistryValue:
        if not isinstance(raw, dict):
            raise ValueError("RegistryValue entry must be a JSON object.")
        for req in ("name", "value_type", "raw_type_id"):
            if req not in raw:
                raise ValueError(f"RegistryValue missing required field '{req}'.")
        return cls(
            name=str(raw["name"]),
            data=raw.get("data"),
            value_type=str(raw["value_type"]),
            raw_type_id=int(raw["raw_type_id"]),
            encoding=str(raw.get("encoding", "plain")),
        )


@dataclass
class KeyCollectionResult:
    """Collection outcome for a single registry key."""

    hive: str
    key_path: str
    category: str
    status: str
    values: dict[str, RegistryValue] = field(default_factory=dict)
    error_message: str | None = None
    collected_at: str = field(default_factory=utc_now_iso)

    @property
    def key_id(self) -> str:
        return make_key_id(self.hive, self.key_path)

    @property
    def succeeded(self) -> bool:
        return self.status == COLLECTION_STATUS_OK

    def to_dict(self) -> dict[str, Any]:
        return {
            "hive": self.hive,
            "key_path": self.key_path,
            "category": self.category,
            "status": self.status,
            "values": {name: val.to_dict() for name, val in sorted(self.values.items())},
            "error_message": self.error_message,
            "collected_at": self.collected_at,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KeyCollectionResult:
        if not isinstance(raw, dict):
            raise ValueError("KeyCollectionResult entry must be a JSON object.")
        for req in ("hive", "key_path", "category", "status", "values"):
            if req not in raw:
                raise ValueError(f"KeyCollectionResult missing required field '{req}'.")
        if not isinstance(raw["values"], dict):
            raise ValueError("KeyCollectionResult 'values' must be a JSON object.")
        values = {
            str(name): RegistryValue.from_dict(val)
            for name, val in raw["values"].items()
        }
        return cls(
            hive=normalize_hive(raw["hive"]),
            key_path=str(raw["key_path"]).strip("\\/"),
            category=str(raw["category"]),
            status=str(raw["status"]),
            values=values,
            error_message=raw.get("error_message"),
            collected_at=str(raw.get("collected_at", "")),
        )


@dataclass
class RegistrySnapshot:
    """Point-in-time snapshot across all configured monitoring targets."""

    keys: dict[str, KeyCollectionResult]
    created_at: str = field(default_factory=utc_now_iso)
    schema_version: str = SCHEMA_VERSION
    source: str = "live"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "source": self.source,
            "metadata": self.metadata,
            "keys": {kid: result.to_dict() for kid, result in sorted(self.keys.items())},
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> RegistrySnapshot:
        if not isinstance(raw, dict):
            raise ValueError("Snapshot must be a JSON object.")
        for req in ("schema_version", "created_at", "keys"):
            if req not in raw:
                raise ValueError(f"Snapshot missing required field '{req}'.")
        if not isinstance(raw["keys"], dict):
            raise ValueError("Snapshot 'keys' must be a JSON object.")
        keys: dict[str, KeyCollectionResult] = {}
        for kid, key_raw in raw["keys"].items():
            parsed = KeyCollectionResult.from_dict(key_raw)
            keys[make_key_id(parsed.hive, parsed.key_path)] = parsed
        return cls(
            schema_version=str(raw["schema_version"]),
            created_at=str(raw["created_at"]),
            source=str(raw.get("source", "live")),
            metadata=dict(raw.get("metadata", {})) if isinstance(raw.get("metadata", {}), dict) else {},
            keys=keys,
        )


@dataclass
class ChangeRecord:
    """Structured record describing a single detected registry value change."""

    timestamp: str
    hive: str
    key_path: str
    value_name: str
    change_type: str  # "added" | "modified" | "deleted"
    old_value: Any
    new_value: Any
    old_type: str | None
    new_type: str | None
    category: str
    source: str = "live"
    details: list[str] = field(default_factory=list)

    @property
    def key_id(self) -> str:
        return make_key_id(self.hive, self.key_path)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SuspiciousFinding:
    """Explainable defensive rule evaluation result for a change record."""

    timestamp: str
    category: str
    severity: str  # "Informational" | "Low" | "Medium" | "High"
    rule_id: str
    rule_name: str
    hive: str
    key_path: str
    value_name: str
    change_type: str
    evidence: dict[str, Any]
    reason: str
    recommended_action: str
    status: str = "Potentially suspicious"
    source: str = "live"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AlertRecord:
    """Timestamped alert emitted for a detected change and analysis outcome."""

    timestamp: str
    alert_id: str
    fingerprint: str
    hive: str
    key_path: str
    value_name: str
    change_type: str
    old_value: Any
    new_value: Any
    old_type: str | None
    new_type: str | None
    suspicion_category: str
    severity: str
    reason: str
    rule_id: str
    rule_name: str
    recommended_action: str
    status: str
    source: str = "live"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IntegrityResult:
    """Outcome of verifying a current snapshot against a trusted baseline."""

    checked_at: str
    status: str
    baseline_path: str
    baseline_created_at: str | None
    baseline_hash: str | None
    current_hash: str | None
    hash_match: bool | None
    changes: list[ChangeRecord] = field(default_factory=list)
    inspected_keys: list[str] = field(default_factory=list)
    successful_keys: list[str] = field(default_factory=list)
    missing_keys: list[str] = field(default_factory=list)
    inaccessible_keys: list[str] = field(default_factory=list)
    error_keys: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["changes"] = [c.to_dict() for c in self.changes]
        return data


@dataclass
class MonitoringSessionSummary:
    """Consolidated record produced after monitoring, integrity, or demo runs."""

    project_name: str
    session_id: str
    mode: str
    start_time: str
    end_time: str
    duration_seconds: float
    cycles_completed: int
    terminated_reason: str
    source: str
    categories: list[str]
    inspected_locations: list[str]
    successful_locations: list[str]
    missing_locations: list[str]
    inaccessible_locations: list[str]
    error_locations: list[str]
    changes: list[ChangeRecord] = field(default_factory=list)
    findings: list[SuspiciousFinding] = field(default_factory=list)
    alerts: list[AlertRecord] = field(default_factory=list)
    duplicate_alerts_suppressed: int = 0
    integrity_result: IntegrityResult | None = None
    collection_errors: list[str] = field(default_factory=list)
    operational_errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=lambda: list(DEFAULT_LIMITATIONS))
    recommendations: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_name": self.project_name,
            "session_id": self.session_id,
            "mode": self.mode,
            "source": self.source,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": round(self.duration_seconds, 4),
            "cycles_completed": self.cycles_completed,
            "terminated_reason": self.terminated_reason,
            "categories": self.categories,
            "inspected_locations": self.inspected_locations,
            "successful_locations": self.successful_locations,
            "missing_locations": self.missing_locations,
            "inaccessible_locations": self.inaccessible_locations,
            "error_locations": self.error_locations,
            "changes": [c.to_dict() for c in self.changes],
            "findings": [f.to_dict() for f in self.findings],
            "alerts": [a.to_dict() for a in self.alerts],
            "duplicate_alerts_suppressed": self.duplicate_alerts_suppressed,
            "integrity_result": self.integrity_result.to_dict() if self.integrity_result else None,
            "collection_errors": self.collection_errors,
            "operational_errors": self.operational_errors,
            "limitations": self.limitations,
            "recommendations": self.recommendations,
            "notes": self.notes,
        }
