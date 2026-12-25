"""Timestamped alert generation with duplicate suppression preserving distinct changes."""

from __future__ import annotations

import hashlib
import json
from typing import Callable

from src.logger import StructuredLogger
from src.models import AlertRecord, ChangeRecord, SEVERITY_ORDER, SuspiciousFinding


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build_change_fingerprint(change: ChangeRecord, primary_rule_id: str) -> str:
    """Create a deterministic SHA-256 fingerprint for a specific registry value transition.

    Includes old/new values and types so distinct transitions (e.g., A -> B vs B -> C)
    always produce different fingerprints.
    """
    payload = {
        "hive": change.hive,
        "key_path": change.key_path.lower(),
        "value_name": change.value_name,
        "change_type": change.change_type,
        "old_type": change.old_type,
        "old_value": change.old_value,
        "new_type": change.new_type,
        "new_value": change.new_value,
        "primary_rule_id": primary_rule_id,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()[:20]


class AlertManager:
    """Produces timestamped alerts, logs them, and suppresses consecutive duplicate observations.

    Duplicate suppression logic:
    For each (hive, key_path, value_name), the manager stores the fingerprint of the
    most recently emitted alert.
    - Repeated identical observation (e.g., A -> B observed again immediately): SUPPRESSED.
    - Distinct modification (e.g., A -> B followed by B -> C): EMITTED.
    - Reverted and re-applied change (A -> B, then B -> A, then A -> B): EMITTED, because
      the intervening B -> A transition changed the last emitted fingerprint for that value.
    """

    def __init__(
        self,
        logger: StructuredLogger | None = None,
        enable_duplicate_suppression: bool = True,
        console_alerts: bool = True,
        minimum_console_severity: str = "Informational",
        output_fn: Callable[[str], None] = print,
    ) -> None:
        self.logger = logger
        self.enable_duplicate_suppression = enable_duplicate_suppression
        self.console_alerts = console_alerts
        self.minimum_console_severity = minimum_console_severity
        self._output_fn = output_fn
        self._last_fingerprint_by_value: dict[tuple[str, str, str], str] = {}
        self._alert_counter = 0
        self.emitted_alerts: list[AlertRecord] = []
        self.suppressed_count = 0

    def reset(self) -> None:
        """Clear suppression state and collected alerts."""
        self._last_fingerprint_by_value.clear()
        self._alert_counter = 0
        self.emitted_alerts.clear()
        self.suppressed_count = 0

    def process_change(
        self,
        change: ChangeRecord,
        findings: list[SuspiciousFinding],
    ) -> AlertRecord | None:
        """Evaluate a change + its findings, suppress duplicates, log, and optionally print alert."""
        if not findings:
            return None

        ordered = sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
        primary = ordered[0]
        fingerprint = build_change_fingerprint(change, primary.rule_id)
        value_key = (change.hive, change.key_path.lower(), change.value_name)

        if self.enable_duplicate_suppression:
            last_fp = self._last_fingerprint_by_value.get(value_key)
            if last_fp == fingerprint:
                self.suppressed_count += 1
                if self.logger is not None:
                    self.logger.info(
                        f"Suppressed duplicate alert for {change.hive}\\{change.key_path} -> {change.value_name}",
                        event_type="duplicate_alert_suppressed",
                        fingerprint=fingerprint,
                    )
                return None

        self._last_fingerprint_by_value[value_key] = fingerprint
        self._alert_counter += 1
        alert = AlertRecord(
            timestamp=change.timestamp,
            alert_id=f"ALT-{self._alert_counter:04d}",
            fingerprint=fingerprint,
            hive=change.hive,
            key_path=change.key_path,
            value_name=change.value_name,
            change_type=change.change_type,
            old_value=change.old_value,
            new_value=change.new_value,
            old_type=change.old_type,
            new_type=change.new_type,
            suspicion_category=primary.category,
            severity=primary.severity,
            reason=primary.reason,
            rule_id=primary.rule_id,
            rule_name=primary.rule_name,
            recommended_action=primary.recommended_action,
            status=primary.status,
            source=change.source,
        )
        self.emitted_alerts.append(alert)

        if self.logger is not None:
            self.logger.log_change(change)
            for finding in ordered:
                self.logger.log_finding(finding)
            self.logger.log_alert(alert)

        if self.console_alerts and (
            SEVERITY_ORDER.get(alert.severity, 0)
            >= SEVERITY_ORDER.get(self.minimum_console_severity, 0)
        ):
            self._output_fn(self.format_console_alert(alert))

        return alert

    @staticmethod
    def format_console_alert(alert: AlertRecord) -> str:
        """Render a concise, readable console alert block."""
        source_label = "Synthetic demonstration" if alert.source == "synthetic" else "Live registry (read-only)"
        return (
            f"\n[{alert.alert_id}] Registry change detected ({source_label})\n"
            f"  Timestamp   : {alert.timestamp}\n"
            f"  Location    : {alert.hive}\\{alert.key_path}\n"
            f"  Value       : {alert.value_name}\n"
            f"  Change type : {alert.change_type.capitalize()}\n"
            f"  Old value   : {alert.old_value!r} ({alert.old_type})\n"
            f"  New value   : {alert.new_value!r} ({alert.new_type})\n"
            f"  Category    : {alert.suspicion_category}\n"
            f"  Severity    : {alert.severity}\n"
            f"  Rule        : {alert.rule_id} - {alert.rule_name}\n"
            f"  Status      : {alert.status}\n"
            f"  Reason      : {alert.reason}"
        )
