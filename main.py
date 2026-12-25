"""Command-line interface for the Windows Registry Change Monitoring System."""

from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from demo.synthetic_data import run_synthetic_demo
from src.baseline_manager import BaselineError, BaselineExistsError, BaselineManager
from src.config_manager import AppConfig, ConfigurationError, load_config
from src.integrity_checker import verify_with_baseline_manager
from src.logger import StructuredLogger
from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_ERROR,
    COLLECTION_STATUS_MISSING,
    COLLECTION_STATUS_OK,
    MonitoringSessionSummary,
    utc_now_iso,
)
from src.monitor import RegistryMonitor
from src.registry_collector import RegistryCollector
from src.report_generator import format_console_summary, generate_reports
from src.rule_engine import RuleEngine

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config.json"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "Windows Registry Change Monitoring System (read-only, least-privilege defensive toolkit)."
        ),
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to JSON configuration file (default: config.json).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, help="Command to execute")

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Capture and save a trusted read-only registry baseline snapshot.",
    )
    baseline_parser.add_argument(
        "--update",
        action="store_true",
        help="Explicitly replace an existing trusted baseline file.",
    )

    monitor_parser = subparsers.add_parser(
        "monitor",
        help="Run polling-based read-only monitoring against configured registry keys.",
    )
    cycle_group = monitor_parser.add_mutually_exclusive_group()
    cycle_group.add_argument(
        "--cycles",
        type=int,
        default=None,
        help="Number of polling cycles to execute (defaults to config default_cycles).",
    )
    cycle_group.add_argument(
        "--continuous",
        action="store_true",
        help="Run continuously until interrupted with Ctrl+C.",
    )
    monitor_parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help="Polling interval in seconds (overrides config polling_interval_seconds).",
    )
    monitor_parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip writing report files at the end of monitoring.",
    )

    subparsers.add_parser(
        "integrity",
        help="Verify current live registry state against the trusted baseline (read-only).",
    )

    subparsers.add_parser(
        "report",
        help="Perform a read-only inspection against the trusted baseline and generate consolidated reports.",
    )

    demo_parser = subparsers.add_parser(
        "demo",
        help="Run a safe demonstration using synthetic registry snapshots (no real registry access).",
    )
    demo_parser.add_argument(
        "--no-report",
        action="store_true",
        help="Skip writing demonstration report files.",
    )

    return parser


def _cmd_baseline(config: AppConfig, update: bool) -> int:
    logger = StructuredLogger(
        log_dir=config.paths.log_dir,
        level=config.logging.level,
        structured_log_file=config.logging.structured_log_file,
        application_log_file=config.logging.application_log_file,
        error_log_file=config.logging.error_log_file,
    )
    collector = RegistryCollector(source="live")
    manager = BaselineManager(
        baseline_path=config.paths.baseline_file,
        previous_snapshot_path=config.paths.previous_snapshot_file,
    )
    try:
        if manager.baseline_exists() and not update:
            print(
                f"Error: Trusted baseline already exists at '{manager.baseline_path}'. "
                "Re-run with 'baseline --update' to explicitly replace it.",
                file=sys.stderr,
            )
            return 2

        targets = config.enabled_targets
        snapshot = collector.collect_snapshot(targets, metadata={"operation": "baseline_capture"})
        saved_path = manager.save_baseline(snapshot, allow_overwrite=update)

        ok_count = sum(1 for r in snapshot.keys.values() if r.status == COLLECTION_STATUS_OK)
        missing_count = sum(1 for r in snapshot.keys.values() if r.status == COLLECTION_STATUS_MISSING)
        denied_count = sum(1 for r in snapshot.keys.values() if r.status == COLLECTION_STATUS_ACCESS_DENIED)
        err_count = sum(1 for r in snapshot.keys.values() if r.status == COLLECTION_STATUS_ERROR)

        logger.info(
            f"Trusted baseline saved to '{saved_path}' (ok={ok_count}, missing={missing_count}, denied={denied_count}, error={err_count}).",
            event_type="baseline_saved",
            updated=update,
        )
        print(f"Trusted baseline saved: {saved_path}")
        print(
            f"Inspection coverage: total={len(snapshot.keys)}, ok={ok_count}, "
            f"missing={missing_count}, access_denied={denied_count}, error={err_count}"
        )
        for key_id, res in sorted(snapshot.keys.items()):
            if res.status != COLLECTION_STATUS_OK:
                msg = f"  [{res.status}] {key_id}: {res.error_message}"
                print(msg)
                logger.error(msg.strip(), event_type=f"baseline_{res.status}", key_id=key_id)
        return 0
    except BaselineExistsError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except BaselineError as exc:
        logger.error(f"Baseline operation failed: {exc}", event_type="baseline_error")
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        logger.close()


def _cmd_monitor(
    config: AppConfig,
    cycles: int | None,
    continuous: bool,
    interval: float | None,
    write_reports: bool,
) -> int:
    if interval is not None and interval <= 0:
        print("Error: --interval must be a positive number.", file=sys.stderr)
        return 2
    if cycles is not None and cycles < 1:
        print("Error: --cycles must be an integer >= 1.", file=sys.stderr)
        return 2

    effective_cycles: int | None
    if continuous:
        effective_cycles = None
    elif cycles is not None:
        effective_cycles = cycles
    elif config.monitoring.continuous_default:
        effective_cycles = None
    else:
        effective_cycles = config.monitoring.default_cycles

    logger = StructuredLogger(
        log_dir=config.paths.log_dir,
        level=config.logging.level,
        structured_log_file=config.logging.structured_log_file,
        application_log_file=config.logging.application_log_file,
        error_log_file=config.logging.error_log_file,
    )
    monitor = RegistryMonitor(config=config, logger=logger)
    try:
        summary = monitor.run(cycles=effective_cycles, interval_seconds=interval)
        print("\n" + format_console_summary(summary))
        if summary.integrity_result is not None:
            print(f"Integrity detail: {summary.integrity_result.summary}")
        if write_reports:
            created = generate_reports(
                summary,
                report_dir=config.paths.report_dir,
                generate_json=config.reporting.generate_json,
                generate_text=config.reporting.generate_text,
                generate_csv=config.reporting.generate_csv,
            )
            for fmt, path in created.items():
                print(f"Report generated ({fmt}): {path}")
        return 0
    finally:
        logger.close()


def _run_integrity_or_report(config: AppConfig, write_reports: bool) -> int:
    start_time = utc_now_iso()
    start_mono = time.monotonic()
    session_prefix = "rep" if write_reports else "chk"
    session_id = f"{session_prefix}_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    logger = StructuredLogger(
        log_dir=config.paths.log_dir,
        level=config.logging.level,
        structured_log_file=config.logging.structured_log_file,
        application_log_file=config.logging.application_log_file,
        error_log_file=config.logging.error_log_file,
    )
    collector = RegistryCollector(source="live")
    baseline_manager = BaselineManager(
        baseline_path=config.paths.baseline_file,
        previous_snapshot_path=config.paths.previous_snapshot_file,
    )
    rule_engine = RuleEngine()
    try:
        targets = config.enabled_targets
        current = collector.collect_snapshot(targets, metadata={"operation": "integrity_check"})
        result = verify_with_baseline_manager(baseline_manager, current)
        findings = rule_engine.analyze_changes(result.changes)
        end_time = utc_now_iso()

        collection_errors = [
            f"{k} [{v.status}]: {v.error_message}"
            for k, v in sorted(current.keys.items())
            if v.status != COLLECTION_STATUS_OK
        ]
        summary = MonitoringSessionSummary(
            project_name=config.project_name,
            session_id=session_id,
            mode="report" if write_reports else "integrity",
            start_time=start_time,
            end_time=end_time,
            duration_seconds=time.monotonic() - start_mono,
            cycles_completed=1,
            terminated_reason="Completed single read-only verification",
            source="live",
            categories=sorted({t.category for t in targets}),
            inspected_locations=result.inspected_keys,
            successful_locations=result.successful_keys,
            missing_locations=result.missing_keys,
            inaccessible_locations=result.inaccessible_keys,
            error_locations=result.error_keys,
            changes=result.changes,
            findings=findings,
            alerts=[],
            duplicate_alerts_suppressed=0,
            integrity_result=result,
            collection_errors=collection_errors,
            operational_errors=list(logger.logging_errors),
        )
        logger.log_session_summary(summary.to_dict())

        print(format_console_summary(summary))
        print(f"Integrity status  : {result.status}")
        print(f"Baseline hash     : {result.baseline_hash or 'Unavailable'}")
        print(f"Current hash      : {result.current_hash or 'Unavailable'}")
        print(f"Summary           : {result.summary}")

        if write_reports:
            created = generate_reports(
                summary,
                report_dir=config.paths.report_dir,
                generate_json=config.reporting.generate_json,
                generate_text=config.reporting.generate_text,
                generate_csv=config.reporting.generate_csv,
            )
            for fmt, path in created.items():
                print(f"Report generated ({fmt}): {path}")

        if result.status == "Baseline unavailable or invalid":
            return 2
        return 0
    finally:
        logger.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    if args.command == "baseline":
        return _cmd_baseline(config, update=args.update)
    if args.command == "monitor":
        return _cmd_monitor(
            config,
            cycles=args.cycles,
            continuous=args.continuous,
            interval=args.interval,
            write_reports=not args.no_report,
        )
    if args.command == "integrity":
        return _run_integrity_or_report(config, write_reports=False)
    if args.command == "report":
        return _run_integrity_or_report(config, write_reports=True)
    if args.command == "demo":
        run_synthetic_demo(config, write_reports=not args.no_report)
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
