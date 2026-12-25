"""Centralized configuration loading and validation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.models import MonitoringTarget, SEVERITY_ORDER, normalize_hive


class ConfigurationError(ValueError):
    """Raised when the configuration file is missing, malformed, or invalid."""


@dataclass
class MonitoringSettings:
    polling_interval_seconds: float = 2.0
    default_cycles: int = 3
    continuous_default: bool = False
    stop_on_interrupt: bool = True


@dataclass
class PathSettings:
    base_dir: Path
    baseline_file: Path
    previous_snapshot_file: Path
    log_dir: Path
    report_dir: Path


@dataclass
class LoggingSettings:
    level: str = "INFO"
    console_alerts: bool = True
    structured_log_file: str = "registry_events.jsonl"
    application_log_file: str = "application.log"
    error_log_file: str = "errors.log"


@dataclass
class AlertSettings:
    enable_duplicate_suppression: bool = True
    minimum_console_severity: str = "Informational"


@dataclass
class ReportingSettings:
    generate_json: bool = True
    generate_text: bool = True
    generate_csv: bool = True


@dataclass
class AppConfig:
    project_name: str
    schema_version: str
    monitoring: MonitoringSettings
    paths: PathSettings
    logging: LoggingSettings
    alerting: AlertSettings
    reporting: ReportingSettings
    targets: list[MonitoringTarget] = field(default_factory=list)
    config_path: Path | None = None

    @property
    def enabled_targets(self) -> list[MonitoringTarget]:
        return [target for target in self.targets if target.enabled]


_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}


def _require_dict(data: Any, section_name: str) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ConfigurationError(f"Configuration section '{section_name}' must be a JSON object.")
    return data


def _resolve_project_path(base_dir: Path, raw_path: Any, field_name: str) -> Path:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ConfigurationError(f"Configuration field '{field_name}' must be a non-empty path string.")
    path = Path(raw_path.strip())
    if path.is_absolute():
        return path
    return (base_dir / path).resolve()


def validate_config_dict(raw: Any, base_dir: Path, config_path: Path | None = None) -> AppConfig:
    """Validate a raw configuration dictionary and return an AppConfig instance."""
    root = _require_dict(raw, "root")

    for required in ("project_name", "monitoring", "paths", "targets"):
        if required not in root:
            raise ConfigurationError(f"Missing required configuration field '{required}'.")

    project_name = root["project_name"]
    if not isinstance(project_name, str) or not project_name.strip():
        raise ConfigurationError("Configuration field 'project_name' must be a non-empty string.")

    schema_version = str(root.get("schema_version", "1.0"))

    mon_raw = _require_dict(root["monitoring"], "monitoring")
    interval = mon_raw.get("polling_interval_seconds")
    if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval <= 0:
        raise ConfigurationError(
            "Configuration field 'monitoring.polling_interval_seconds' must be a positive number."
        )
    default_cycles = mon_raw.get("default_cycles", 3)
    if isinstance(default_cycles, bool) or not isinstance(default_cycles, int) or default_cycles < 1:
        raise ConfigurationError(
            "Configuration field 'monitoring.default_cycles' must be an integer >= 1."
        )
    monitoring = MonitoringSettings(
        polling_interval_seconds=float(interval),
        default_cycles=default_cycles,
        continuous_default=bool(mon_raw.get("continuous_default", False)),
        stop_on_interrupt=bool(mon_raw.get("stop_on_interrupt", True)),
    )

    paths_raw = _require_dict(root["paths"], "paths")
    for required_path in ("baseline_file", "log_dir", "report_dir"):
        if required_path not in paths_raw:
            raise ConfigurationError(f"Missing required configuration field 'paths.{required_path}'.")
    paths = PathSettings(
        base_dir=base_dir.resolve(),
        baseline_file=_resolve_project_path(base_dir, paths_raw["baseline_file"], "paths.baseline_file"),
        previous_snapshot_file=_resolve_project_path(
            base_dir,
            paths_raw.get("previous_snapshot_file", "data/snapshots/previous_snapshot.json"),
            "paths.previous_snapshot_file",
        ),
        log_dir=_resolve_project_path(base_dir, paths_raw["log_dir"], "paths.log_dir"),
        report_dir=_resolve_project_path(base_dir, paths_raw["report_dir"], "paths.report_dir"),
    )

    log_raw = _require_dict(root.get("logging", {}), "logging")
    level = str(log_raw.get("level", "INFO")).upper()
    if level not in _VALID_LOG_LEVELS:
        raise ConfigurationError(
            f"Invalid logging.level '{level}'. Expected one of: {', '.join(sorted(_VALID_LOG_LEVELS))}."
        )
    logging_settings = LoggingSettings(
        level=level,
        console_alerts=bool(log_raw.get("console_alerts", True)),
        structured_log_file=str(log_raw.get("structured_log_file", "registry_events.jsonl")).strip(),
        application_log_file=str(log_raw.get("application_log_file", "application.log")).strip(),
        error_log_file=str(log_raw.get("error_log_file", "errors.log")).strip(),
    )
    for fname_attr in ("structured_log_file", "application_log_file", "error_log_file"):
        if not getattr(logging_settings, fname_attr):
            raise ConfigurationError(f"Configuration field 'logging.{fname_attr}' must not be empty.")

    alert_raw = _require_dict(root.get("alerting", {}), "alerting")
    min_severity = str(alert_raw.get("minimum_console_severity", "Informational"))
    if min_severity not in SEVERITY_ORDER:
        raise ConfigurationError(
            f"Invalid alerting.minimum_console_severity '{min_severity}'. "
            f"Expected one of: {', '.join(SEVERITY_ORDER.keys())}."
        )
    alerting = AlertSettings(
        enable_duplicate_suppression=bool(alert_raw.get("enable_duplicate_suppression", True)),
        minimum_console_severity=min_severity,
    )

    rep_raw = _require_dict(root.get("reporting", {}), "reporting")
    reporting = ReportingSettings(
        generate_json=bool(rep_raw.get("generate_json", True)),
        generate_text=bool(rep_raw.get("generate_text", True)),
        generate_csv=bool(rep_raw.get("generate_csv", True)),
    )

    targets_raw = root["targets"]
    if not isinstance(targets_raw, list) or not targets_raw:
        raise ConfigurationError("Configuration field 'targets' must be a non-empty list.")

    targets: list[MonitoringTarget] = []
    seen_key_ids: set[str] = set()
    for idx, entry in enumerate(targets_raw):
        if not isinstance(entry, dict):
            raise ConfigurationError(f"Target at index {idx} must be a JSON object.")
        for req in ("hive", "key_path", "category"):
            if req not in entry:
                raise ConfigurationError(f"Target at index {idx} missing required field '{req}'.")
        try:
            hive = normalize_hive(entry["hive"])
        except ValueError as exc:
            raise ConfigurationError(f"Target at index {idx}: {exc}") from exc

        key_path = str(entry["key_path"]).strip("\\/")
        if not key_path:
            raise ConfigurationError(f"Target at index {idx} has an empty 'key_path'.")
        category = str(entry["category"]).strip()
        if not category:
            raise ConfigurationError(f"Target at index {idx} has an empty 'category'.")
        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ConfigurationError(f"Target at index {idx} field 'enabled' must be a boolean.")

        target = MonitoringTarget(
            hive=hive,
            key_path=key_path,
            category=category,
            enabled=enabled,
            description=str(entry.get("description", "")),
        )
        if target.key_id.lower() in seen_key_ids:
            raise ConfigurationError(
                f"Duplicate monitoring target configured: '{target.key_id}' (index {idx})."
            )
        seen_key_ids.add(target.key_id.lower())
        targets.append(target)

    return AppConfig(
        project_name=project_name.strip(),
        schema_version=schema_version,
        monitoring=monitoring,
        paths=paths,
        logging=logging_settings,
        alerting=alerting,
        reporting=reporting,
        targets=targets,
        config_path=config_path.resolve() if config_path else None,
    )


def load_config(config_path: str | Path, base_dir: str | Path | None = None) -> AppConfig:
    """Load and validate a JSON configuration file."""
    path = Path(config_path)
    if not path.exists():
        raise ConfigurationError(f"Configuration file not found: {path}")
    if not path.is_file():
        raise ConfigurationError(f"Configuration path is not a file: {path}")
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(f"Unable to read configuration file '{path}': {exc}") from exc
    try:
        raw = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ConfigurationError(f"Invalid JSON in configuration file '{path}': {exc}") from exc

    effective_base_dir = Path(base_dir) if base_dir is not None else path.resolve().parent
    return validate_config_dict(raw, base_dir=effective_base_dir, config_path=path)
