"""Structured JSONL, application, and error logging for registry monitoring."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from src.models import AlertRecord, ChangeRecord, SuspiciousFinding, utc_now_iso


class StructuredLogger:
    """Manages application logs, error logs, and structured JSONL security event logs.

    Operational logging failures are captured internally and never raise exceptions
    into the monitoring pipeline or trigger false registry-change reports.
    """

    def __init__(
        self,
        log_dir: str | Path,
        level: str = "INFO",
        structured_log_file: str = "registry_events.jsonl",
        application_log_file: str = "application.log",
        error_log_file: str = "errors.log",
        logger_name: str = "wrcm",
    ) -> None:
        self.log_dir = Path(log_dir)
        self.structured_log_path = self.log_dir / structured_log_file
        self.application_log_path = self.log_dir / application_log_file
        self.error_log_path = self.log_dir / error_log_file
        self.logging_errors: list[str] = []
        self._app_logger = logging.getLogger(f"{logger_name}.{id(self)}")
        self._err_logger = logging.getLogger(f"{logger_name}.errors.{id(self)}")
        self._app_logger.setLevel(getattr(logging, level.upper(), logging.INFO))
        self._err_logger.setLevel(logging.ERROR)
        self._app_logger.propagate = False
        self._err_logger.propagate = False
        self._initialized = False
        self._setup_handlers()

    def _setup_handlers(self) -> None:
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            formatter = logging.Formatter(
                fmt="%(asctime)s | %(levelname)s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S%z",
            )

            app_handler = logging.FileHandler(self.application_log_path, encoding="utf-8")
            app_handler.setFormatter(formatter)
            self._app_logger.addHandler(app_handler)

            err_handler = logging.FileHandler(self.error_log_path, encoding="utf-8")
            err_handler.setFormatter(formatter)
            self._err_logger.addHandler(err_handler)
            self._initialized = True
        except OSError as exc:
            self.logging_errors.append(f"Failed to initialize log files in '{self.log_dir}': {exc}")

    def close(self) -> None:
        """Flush and close all underlying file handlers."""
        for logger in (self._app_logger, self._err_logger):
            for handler in list(logger.handlers):
                try:
                    handler.flush()
                    handler.close()
                except OSError as exc:
                    self.logging_errors.append(f"Failed to close log handler: {exc}")
                finally:
                    logger.removeHandler(handler)

    def _write_jsonl(self, payload: dict[str, Any]) -> bool:
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            line = json.dumps(payload, sort_keys=True, ensure_ascii=False)
            with self.structured_log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            return True
        except (OSError, TypeError, ValueError) as exc:
            self.logging_errors.append(f"Failed to write structured JSONL log: {exc}")
            return False

    def info(self, message: str, event_type: str = "application", **extra: Any) -> None:
        if self._initialized:
            try:
                self._app_logger.info(message)
            except OSError as exc:
                self.logging_errors.append(f"Failed to write application log: {exc}")
        self._write_jsonl(
            {
                "timestamp": utc_now_iso(),
                "record_class": "operational",
                "level": "INFO",
                "event_type": event_type,
                "message": message,
                **extra,
            }
        )

    def warning(self, message: str, event_type: str = "warning", **extra: Any) -> None:
        if self._initialized:
            try:
                self._app_logger.warning(message)
            except OSError as exc:
                self.logging_errors.append(f"Failed to write warning log: {exc}")
        self._write_jsonl(
            {
                "timestamp": utc_now_iso(),
                "record_class": "operational",
                "level": "WARNING",
                "event_type": event_type,
                "message": message,
                **extra,
            }
        )

    def error(self, message: str, event_type: str = "operational_error", **extra: Any) -> None:
        """Log an operational or collection error distinctly from security findings."""
        if self._initialized:
            try:
                self._app_logger.error(message)
                self._err_logger.error(message)
            except OSError as exc:
                self.logging_errors.append(f"Failed to write error log: {exc}")
        self._write_jsonl(
            {
                "timestamp": utc_now_iso(),
                "record_class": "error",
                "level": "ERROR",
                "event_type": event_type,
                "message": message,
                **extra,
            }
        )

    def log_change(self, change: ChangeRecord) -> bool:
        """Record a detected registry change in structured JSONL format."""
        return self._write_jsonl(
            {
                "timestamp": change.timestamp,
                "record_class": "registry_change",
                "event_type": f"change_{change.change_type}",
                "change": change.to_dict(),
            }
        )

    def log_finding(self, finding: SuspiciousFinding) -> bool:
        """Record an explainable suspicious analysis finding."""
        return self._write_jsonl(
            {
                "timestamp": finding.timestamp,
                "record_class": "security_finding",
                "event_type": "suspicious_indicator",
                "finding": finding.to_dict(),
            }
        )

    def log_alert(self, alert: AlertRecord) -> bool:
        """Record an emitted alert in structured JSONL format."""
        if self._initialized:
            try:
                self._app_logger.warning(
                    "ALERT [%s] %s | %s\\%s -> %s (%s)",
                    alert.severity,
                    alert.suspicion_category,
                    alert.hive,
                    alert.key_path,
                    alert.value_name,
                    alert.change_type,
                )
            except OSError as exc:
                self.logging_errors.append(f"Failed to write alert to app log: {exc}")
        return self._write_jsonl(
            {
                "timestamp": alert.timestamp,
                "record_class": "alert",
                "event_type": "registry_alert",
                "alert": alert.to_dict(),
            }
        )

    def log_session_summary(self, summary_dict: dict[str, Any]) -> bool:
        """Record a compact monitoring session summary."""
        if self._initialized:
            try:
                self._app_logger.info(
                    "SESSION COMPLETE | id=%s | mode=%s | changes=%d | findings=%d | alerts=%d | suppressed=%d",
                    summary_dict.get("session_id"),
                    summary_dict.get("mode"),
                    len(summary_dict.get("changes", [])),
                    len(summary_dict.get("findings", [])),
                    len(summary_dict.get("alerts", [])),
                    summary_dict.get("duplicate_alerts_suppressed", 0),
                )
            except OSError as exc:
                self.logging_errors.append(f"Failed to write session summary to app log: {exc}")
        return self._write_jsonl(
            {
                "timestamp": utc_now_iso(),
                "record_class": "session_summary",
                "event_type": "monitoring_summary",
                "session_id": summary_dict.get("session_id"),
                "mode": summary_dict.get("mode"),
                "source": summary_dict.get("source"),
                "cycles_completed": summary_dict.get("cycles_completed"),
                "total_changes": len(summary_dict.get("changes", [])),
                "total_findings": len(summary_dict.get("findings", [])),
                "total_alerts": len(summary_dict.get("alerts", [])),
                "duplicate_alerts_suppressed": summary_dict.get("duplicate_alerts_suppressed", 0),
                "integrity_status": (summary_dict.get("integrity_result") or {}).get("status"),
            }
        )
