"""Polling-based Windows Registry monitoring engine."""

from __future__ import annotations

import copy
import time
import uuid
from datetime import datetime, timezone
from typing import Callable

from src.alert_manager import AlertManager
from src.baseline_manager import BaselineError, BaselineManager
from src.change_detector import detect_changes
from src.config_manager import AppConfig
from src.integrity_checker import verify_integrity_against_baseline
from src.logger import StructuredLogger
from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_ERROR,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_OK,
    ChangeRecord,
    MonitoringSessionSummary,
    MonitoringTarget,
    RegistrySnapshot,
    SuspiciousFinding,
    utc_now_iso,
)
from src.registry_collector import RegistryCollector
from src.rule_engine import RuleEngine


def _make_session_id(prefix: str = "mon") -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}_{ts}_{uuid.uuid4().hex[:6]}"


def _merge_last_good_snapshot(
    previous: RegistrySnapshot,
    current: RegistrySnapshot,
) -> RegistrySnapshot:
    """Update previous snapshot only for keys collected successfully.

    Prevents a transient missing/access_denied/error result from masking a real
    modification detected when the key becomes readable again on a later cycle.
    """
    merged_keys = copy.deepcopy(previous.keys)
    for key_id, key_result in current.keys.items():
        if key_result.status == COLLECTION_STATUS_OK:
            merged_keys[key_id] = copy.deepcopy(key_result)
        elif key_id not in merged_keys:
            merged_keys[key_id] = copy.deepcopy(key_result)
    return RegistrySnapshot(
        keys=merged_keys,
        created_at=current.created_at,
        schema_version=current.schema_version,
        source=current.source,
        metadata=dict(current.metadata),
    )


def _snapshot_location_buckets(
    snapshot: RegistrySnapshot | None,
) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    if snapshot is None:
        return [], [], [], [], []
    inspected = sorted(snapshot.keys.keys())
    ok = sorted(k for k, v in snapshot.keys.items() if v.status == COLLECTION_STATUS_OK)
    missing = sorted(k for k, v in snapshot.keys.items() if v.status == COLLECTION_STATUS_MISSING)
    denied = sorted(k for k, v in snapshot.keys.items() if v.status == COLLECTION_STATUS_ACCESS_DENIED)
    errors = sorted(k for k, v in snapshot.keys.items() if v.status == COLLECTION_STATUS_ERROR)
    return inspected, ok, missing, denied, errors


class RegistryMonitor:
    """Orchestrates polling collection, baseline comparison, analysis, alerts, and integrity checks."""

    def __init__(
        self,
        config: AppConfig,
        collector: RegistryCollector | None = None,
        baseline_manager: BaselineManager | None = None,
        rule_engine: RuleEngine | None = None,
        logger: StructuredLogger | None = None,
        alert_manager: AlertManager | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        output_fn: Callable[[str], None] = print,
    ) -> None:
        self.config = config
        self.collector = collector or RegistryCollector(source="live")
        self.baseline_manager = baseline_manager or BaselineManager(
            baseline_path=config.paths.baseline_file,
            previous_snapshot_path=config.paths.previous_snapshot_file,
        )
        self.rule_engine = rule_engine or RuleEngine()
        self.logger = logger or StructuredLogger(
            log_dir=config.paths.log_dir,
            level=config.logging.level,
            structured_log_file=config.logging.structured_log_file,
            application_log_file=config.logging.application_log_file,
            error_log_file=config.logging.error_log_file,
        )
        self.alert_manager = alert_manager or AlertManager(
            logger=self.logger,
            enable_duplicate_suppression=config.alerting.enable_duplicate_suppression,
            console_alerts=config.logging.console_alerts,
            minimum_console_severity=config.alerting.minimum_console_severity,
            output_fn=output_fn,
        )
        self._sleep_fn = sleep_fn
        self._output_fn = output_fn

    def _record_collection_issues(
        self,
        snapshot: RegistrySnapshot,
        collection_errors: list[str],
        seen_errors: set[str],
    ) -> None:
        for key_id in sorted(snapshot.keys.keys()):
            res = snapshot.keys[key_id]
            if res.status != COLLECTION_STATUS_OK:
                msg = f"{key_id} [{res.status}]: {res.error_message or 'Unable to collect key.'}"
                if msg not in seen_errors:
                    seen_errors.add(msg)
                    collection_errors.append(msg)
                    self.logger.error(msg, event_type=f"collection_{res.status}", key_id=key_id)

    def run(
        self,
        cycles: int | None = None,
        interval_seconds: float | None = None,
        targets: list[MonitoringTarget] | None = None,
        mode: str = "monitor",
        persist_previous: bool = True,
        session_prefix: str = "mon",
    ) -> MonitoringSessionSummary:
        """Execute a controlled or continuous polling session.

        Args:
            cycles: Number of polling cycles to execute. None means continuous until KeyboardInterrupt.
            interval_seconds: Polling wait duration between cycles.
            targets: Optional target override; defaults to enabled targets from config.
            mode: Label recorded in session summary/report.
            persist_previous: Save latest snapshot to previous_snapshot_file (never overwrites baseline).
            session_prefix: Prefix for generated session ID.
        """
        if cycles is not None and cycles < 1:
            raise ValueError("cycles must be >= 1 or None for continuous monitoring.")
        effective_interval = (
            float(interval_seconds)
            if interval_seconds is not None
            else float(self.config.monitoring.polling_interval_seconds)
        )
        if effective_interval < 0:
            raise ValueError("interval_seconds must be >= 0.")

        active_targets = targets if targets is not None else self.config.enabled_targets
        categories = sorted({t.category for t in active_targets if t.enabled})
        session_id = _make_session_id(session_prefix)
        start_time_iso = utc_now_iso()
        start_mono = time.monotonic()

        all_changes: list[ChangeRecord] = []
        all_findings: list[SuspiciousFinding] = []
        collection_errors: list[str] = []
        seen_collection_errors: set[str] = set()
        operational_errors: list[str] = []
        notes: list[str] = []

        self.logger.info(
            f"Monitoring session {session_id} started (mode={mode}, cycles={cycles}, interval={effective_interval}s).",
            event_type="session_start",
            session_id=session_id,
        )

        # Load trusted baseline read-only (never modified by monitoring).
        baseline: RegistrySnapshot | None = None
        baseline_error: str | None = None
        try:
            baseline = self.baseline_manager.load_baseline()
            self.logger.info(
                f"Trusted baseline loaded from '{self.baseline_manager.baseline_path}'.",
                event_type="baseline_loaded",
            )
            self._output_fn(f"Trusted baseline loaded: {self.baseline_manager.baseline_path}")
        except BaselineError as exc:
            baseline_error = str(exc)
            operational_errors.append(f"Baseline unavailable: {baseline_error}")
            self.logger.warning(
                f"Trusted baseline unavailable during monitoring: {baseline_error}",
                event_type="baseline_unavailable",
            )
            self._output_fn(f"Warning: Trusted baseline unavailable ({baseline_error}).")

        previous_snapshot: RegistrySnapshot | None = baseline
        latest_snapshot: RegistrySnapshot | None = None
        cycles_completed = 0
        terminated_reason = "Completed requested cycles"

        try:
            cycle_num = 0
            while cycles is None or cycle_num < cycles:
                cycle_num += 1
                current = self.collector.collect_snapshot(
                    active_targets,
                    metadata={"session_id": session_id, "cycle": cycle_num},
                )
                latest_snapshot = current
                cycles_completed += 1
                self._record_collection_issues(current, collection_errors, seen_collection_errors)

                if previous_snapshot is None:
                    previous_snapshot = current
                    notes.append(
                        "No trusted baseline was available; initial cycle established the comparison reference."
                    )
                    self.logger.info(
                        f"Cycle {cycle_num}: initial reference snapshot captured (no baseline).",
                        event_type="initial_snapshot_captured",
                        cycle=cycle_num,
                    )
                else:
                    diff = detect_changes(previous_snapshot, current, timestamp=current.created_at)
                    for skipped_key, reason in sorted(diff.skipped_keys.items()):
                        warn_msg = f"Cycle {cycle_num} skipped {skipped_key}: {reason}"
                        if warn_msg not in seen_collection_errors:
                            seen_collection_errors.add(warn_msg)
                            self.logger.warning(warn_msg, event_type="diff_skipped", key_id=skipped_key)

                    for change in diff.changes:
                        all_changes.append(change)
                        findings = self.rule_engine.analyze_change(change)
                        all_findings.extend(findings)
                        self.alert_manager.process_change(change, findings)

                    previous_snapshot = _merge_last_good_snapshot(previous_snapshot, current)

                if persist_previous:
                    try:
                        self.baseline_manager.save_previous_snapshot(previous_snapshot)
                    except BaselineError as exc:
                        err = f"Failed to persist previous monitoring snapshot: {exc}"
                        operational_errors.append(err)
                        self.logger.error(err, event_type="snapshot_persist_error")

                if cycles is None or cycle_num < cycles:
                    self._sleep_fn(effective_interval)
        except KeyboardInterrupt:
            terminated_reason = "Terminated gracefully by KeyboardInterrupt"
            self.logger.info(
                f"Monitoring session {session_id} stopped by user (KeyboardInterrupt).",
                event_type="session_interrupted",
                session_id=session_id,
            )
            self._output_fn("\nMonitoring stopped gracefully (KeyboardInterrupt).")
        except Exception as exc:
            terminated_reason = f"Stopped due to unexpected error: {type(exc).__name__}"
            err = f"Unexpected monitoring loop error: {type(exc).__name__}: {exc}"
            operational_errors.append(err)
            self.logger.error(err, event_type="monitoring_error")

        # Verify integrity against unchanged trusted baseline using the final collected snapshot.
        integrity_result = None
        if latest_snapshot is not None:
            integrity_result = verify_integrity_against_baseline(
                baseline=baseline,
                current=latest_snapshot,
                baseline_path=str(self.baseline_manager.baseline_path),
                baseline_error=baseline_error,
            )

        inspected, ok_locs, missing_locs, denied_locs, error_locs = _snapshot_location_buckets(latest_snapshot)
        operational_errors.extend(self.logger.logging_errors)

        end_time_iso = utc_now_iso()
        duration = time.monotonic() - start_mono

        summary = MonitoringSessionSummary(
            project_name=self.config.project_name,
            session_id=session_id,
            mode=mode,
            start_time=start_time_iso,
            end_time=end_time_iso,
            duration_seconds=duration,
            cycles_completed=cycles_completed,
            terminated_reason=terminated_reason,
            source=self.collector.source,
            categories=categories,
            inspected_locations=inspected,
            successful_locations=ok_locs,
            missing_locations=missing_locs,
            inaccessible_locations=denied_locs,
            error_locations=error_locs,
            changes=all_changes,
            findings=all_findings,
            alerts=list(self.alert_manager.emitted_alerts),
            duplicate_alerts_suppressed=self.alert_manager.suppressed_count,
            integrity_result=integrity_result,
            collection_errors=collection_errors,
            operational_errors=operational_errors,
            notes=notes,
        )
        self.logger.log_session_summary(summary.to_dict())
        return summary
