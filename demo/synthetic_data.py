"""Safe synthetic registry snapshots and end-to-end demonstration workflow.

All data in this module is 100% synthetic and labeled with source='synthetic'.
Executing run_synthetic_demo() never reads from or writes to the real Windows Registry.
"""

from __future__ import annotations

import copy
import time
from datetime import datetime, timezone
from typing import Callable

from src.alert_manager import AlertManager
from src.change_detector import detect_changes
from src.config_manager import AppConfig
from src.integrity_checker import verify_integrity_against_baseline
from src.logger import StructuredLogger
from src.models import (
    COLLECTION_STATUS_ACCESS_DENIED,
    COLLECTION_STATUS_OK,
    KeyCollectionResult,
    MonitoringSessionSummary,
    RegistrySnapshot,
    RegistryValue,
    utc_now_iso,
)
from src.report_generator import format_console_summary, generate_reports
from src.rule_engine import RuleEngine


def build_synthetic_baseline() -> RegistrySnapshot:
    """Create a realistic, clearly labeled synthetic baseline snapshot."""
    ts = "2026-01-01T00:00:00+00:00"
    keys = {
        "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run": KeyCollectionResult(
            hive="HKEY_CURRENT_USER",
            key_path="Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            category="Autorun",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "OneDrive": RegistryValue(
                    name="OneDrive",
                    data='"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background',
                    value_type="REG_SZ",
                    raw_type_id=1,
                    encoding="plain",
                ),
                "LegacyUpdater": RegistryValue(
                    name="LegacyUpdater",
                    data='"C:\\Program Files\\ExampleCorp\\Updater.exe" --v1',
                    value_type="REG_SZ",
                    raw_type_id=1,
                    encoding="plain",
                ),
                "OldHelper": RegistryValue(
                    name="OldHelper",
                    data='"C:\\Program Files\\OldApp\\Helper.exe"',
                    value_type="REG_SZ",
                    raw_type_id=1,
                    encoding="plain",
                ),
            },
        ),
        "HKEY_CURRENT_USER\\Software\\ExampleApp\\Preferences": KeyCollectionResult(
            hive="HKEY_CURRENT_USER",
            key_path="Software\\ExampleApp\\Preferences",
            category="ApplicationConfig",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "Theme": RegistryValue(
                    name="Theme",
                    data="Light",
                    value_type="REG_SZ",
                    raw_type_id=1,
                    encoding="plain",
                ),
                "FeatureFlags": RegistryValue(
                    name="FeatureFlags",
                    data="01020304",
                    value_type="REG_BINARY",
                    raw_type_id=3,
                    encoding="hex",
                ),
            },
        ),
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System": KeyCollectionResult(
            hive="HKEY_LOCAL_MACHINE",
            key_path="SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            category="SecurityPolicy",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "EnableLUA": RegistryValue(
                    name="EnableLUA",
                    data=1,
                    value_type="REG_DWORD",
                    raw_type_id=4,
                    encoding="plain",
                ),
            },
        ),
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender": KeyCollectionResult(
            hive="HKEY_LOCAL_MACHINE",
            key_path="SOFTWARE\\Policies\\Microsoft\\Windows Defender",
            category="SecurityTool",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "DisableRealtimeMonitoring": RegistryValue(
                    name="DisableRealtimeMonitoring",
                    data=0,
                    value_type="REG_DWORD",
                    raw_type_id=4,
                    encoding="plain",
                ),
            },
        ),
        "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile": KeyCollectionResult(
            hive="HKEY_LOCAL_MACHINE",
            key_path="SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile",
            category="Firewall",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "EnableFirewall": RegistryValue(
                    name="EnableFirewall",
                    data=1,
                    value_type="REG_DWORD",
                    raw_type_id=4,
                    encoding="plain",
                ),
            },
        ),
        "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon": KeyCollectionResult(
            hive="HKEY_LOCAL_MACHINE",
            key_path="SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            category="Shell",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "Shell": RegistryValue(
                    name="Shell",
                    data="explorer.exe",
                    value_type="REG_SZ",
                    raw_type_id=1,
                    encoding="plain",
                ),
            },
        ),
        "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest": KeyCollectionResult(
            hive="HKEY_LOCAL_MACHINE",
            key_path="SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
            category="Privilege",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "UseLogonCredential": RegistryValue(
                    name="UseLogonCredential",
                    data=0,
                    value_type="REG_DWORD",
                    raw_type_id=4,
                    encoding="plain",
                ),
            },
        ),
        "HKEY_LOCAL_MACHINE\\SECURITY\\RestrictedExample": KeyCollectionResult(
            hive="HKEY_LOCAL_MACHINE",
            key_path="SECURITY\\RestrictedExample",
            category="SecurityPolicy",
            status=COLLECTION_STATUS_OK,
            collected_at=ts,
            values={
                "ProtectedValue": RegistryValue(
                    name="ProtectedValue",
                    data=1,
                    value_type="REG_DWORD",
                    raw_type_id=4,
                    encoding="plain",
                ),
            },
        ),
    }
    return RegistrySnapshot(
        keys=keys,
        created_at=ts,
        source="synthetic",
        metadata={"description": "Synthetic baseline for safe demonstration", "read_only": True},
    )


def build_synthetic_timeline() -> list[tuple[str, RegistrySnapshot]]:
    """Build a multi-step sequence of synthetic snapshots demonstrating every required scenario."""
    base = build_synthetic_baseline()

    # Step 1: Benign change (Theme Light -> Dark), added normal startup entry, deleted OldHelper,
    # and LegacyUpdater v1 -> v2 (first distinct change).
    s1 = copy.deepcopy(base)
    s1.created_at = "2026-01-01T00:01:00+00:00"
    run_key = s1.keys["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]
    run_key.values["ExampleStartup"] = RegistryValue(
        name="ExampleStartup",
        data='"C:\\Program Files\\ExampleCorp\\Client.exe" --tray',
        value_type="REG_SZ",
        raw_type_id=1,
        encoding="plain",
    )
    run_key.values["LegacyUpdater"] = RegistryValue(
        name="LegacyUpdater",
        data='"C:\\Program Files\\ExampleCorp\\Updater.exe" --v2',
        value_type="REG_SZ",
        raw_type_id=1,
        encoding="plain",
    )
    run_key.values.pop("OldHelper", None)
    app_key = s1.keys["HKEY_CURRENT_USER\\Software\\ExampleApp\\Preferences"]
    app_key.values["Theme"] = RegistryValue(
        name="Theme",
        data="Dark",
        value_type="REG_SZ",
        raw_type_id=1,
        encoding="plain",
    )

    # Step 2: Distinct second modification on same value (LegacyUpdater v2 -> v3) +
    # synthetic suspicious autorun, security-policy, Defender, firewall, shell, privilege changes,
    # and a simulated access-denied key (must NOT generate a fake deletion!).
    s2 = copy.deepcopy(s1)
    s2.created_at = "2026-01-01T00:02:00+00:00"
    run_key2 = s2.keys["HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]
    run_key2.values["LegacyUpdater"] = RegistryValue(
        name="LegacyUpdater",
        data='"C:\\Program Files\\ExampleCorp\\Updater.exe" --v3',
        value_type="REG_SZ",
        raw_type_id=1,
        encoding="plain",
    )
    run_key2.values["SuspiciousTempEntry"] = RegistryValue(
        name="SuspiciousTempEntry",
        data='powershell.exe -EncodedCommand c3ludGhldGljLWRlbW8= C:\\Users\\Demo\\AppData\\Local\\Temp\\demo.ps1',
        value_type="REG_SZ",
        raw_type_id=1,
        encoding="plain",
    )
    s2.keys["HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"].values[
        "EnableLUA"
    ] = RegistryValue(name="EnableLUA", data=0, value_type="REG_DWORD", raw_type_id=4, encoding="plain")
    s2.keys["HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows Defender"].values[
        "DisableRealtimeMonitoring"
    ] = RegistryValue(
        name="DisableRealtimeMonitoring", data=1, value_type="REG_DWORD", raw_type_id=4, encoding="plain"
    )
    s2.keys[
        "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile"
    ].values["EnableFirewall"] = RegistryValue(
        name="EnableFirewall", data=0, value_type="REG_DWORD", raw_type_id=4, encoding="plain"
    )
    s2.keys["HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"].values[
        "Shell"
    ] = RegistryValue(
        name="Shell",
        data="explorer.exe, C:\\Users\\Public\\synthetic_shell.exe",
        value_type="REG_SZ",
        raw_type_id=1,
        encoding="plain",
    )
    s2.keys["HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest"].values[
        "UseLogonCredential"
    ] = RegistryValue(
        name="UseLogonCredential", data=1, value_type="REG_DWORD", raw_type_id=4, encoding="plain"
    )
    s2.keys["HKEY_LOCAL_MACHINE\\SECURITY\\RestrictedExample"] = KeyCollectionResult(
        hive="HKEY_LOCAL_MACHINE",
        key_path="SECURITY\\RestrictedExample",
        category="SecurityPolicy",
        status=COLLECTION_STATUS_ACCESS_DENIED,
        values={},
        error_message="Simulated read access denied (must not appear as value deletion).",
        collected_at=s2.created_at,
    )

    return [
        ("Step 1: Benign change, added/deleted autorun, and first update (v1 -> v2)", s1),
        ("Step 2: Second distinct update (v2 -> v3), synthetic security indicators, and access denied", s2),
    ]


def run_synthetic_demo(
    config: AppConfig,
    output_fn: Callable[[str], None] = print,
    write_reports: bool = True,
) -> tuple[MonitoringSessionSummary, dict[str, str]]:
    """Run the full monitoring pipeline safely using synthetic data only."""
    start_time = utc_now_iso()
    start_mono = time.monotonic()
    session_id = f"demo_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    baseline = build_synthetic_baseline()
    timeline = build_synthetic_timeline()

    rule_engine = RuleEngine()
    logger = StructuredLogger(
        log_dir=config.paths.log_dir,
        level=config.logging.level,
        structured_log_file="demo_events.jsonl",
        application_log_file="demo_application.log",
        error_log_file="demo_errors.log",
    )
    alert_manager = AlertManager(
        logger=logger,
        enable_duplicate_suppression=True,
        console_alerts=config.logging.console_alerts,
        minimum_console_severity="Informational",
        output_fn=output_fn,
    )

    output_fn("=" * 72)
    output_fn(f"{config.project_name} - SAFE SYNTHETIC DEMONSTRATION")
    output_fn("NOTE: All registry records below are synthetic. Real Windows Registry is untouched.")
    output_fn("=" * 72)

    all_changes = []
    all_findings = []
    collection_errors: list[str] = []
    notes: list[str] = [
        "All records in this report were generated from synthetic data for safe demonstration.",
        "Real Windows Registry keys and trusted baselines were NOT modified.",
    ]

    previous = baseline
    duplicate_candidate = None
    duplicate_findings = None
    latest = baseline

    for step_label, snapshot in timeline:
        output_fn(f"\n--- {step_label} ---")
        latest = snapshot
        for key_id, res in sorted(snapshot.keys.items()):
            if res.status != COLLECTION_STATUS_OK:
                msg = f"{key_id} [{res.status}]: {res.error_message}"
                collection_errors.append(msg)
                logger.error(msg, event_type=f"synthetic_{res.status}", key_id=key_id)

        diff = detect_changes(previous, snapshot, timestamp=snapshot.created_at)
        for key_id, reason in sorted(diff.skipped_keys.items()):
            output_fn(f"  [Skipped] {key_id}: {reason}")
            logger.warning(f"Skipped {key_id}: {reason}", event_type="diff_skipped")

        for change in diff.changes:
            all_changes.append(change)
            findings = rule_engine.analyze_change(change)
            all_findings.extend(findings)
            alert_manager.process_change(change, findings)
            if change.value_name == "Theme":
                duplicate_candidate = change
                duplicate_findings = findings

        previous = snapshot

    # Demonstrate duplicate suppression on repeated identical observation (Theme: Light -> Dark).
    if duplicate_candidate is not None and duplicate_findings is not None:
        output_fn("\n--- Step 3: Replaying identical observation (Theme: Light -> Dark) for duplicate suppression ---")
        suppressed_result = alert_manager.process_change(duplicate_candidate, duplicate_findings)
        if suppressed_result is None:
            output_fn("  Confirmed: Identical duplicate observation was suppressed.")
            notes.append("Duplicate suppression verified on repeated identical synthetic observation (Theme: Light -> Dark).")

    integrity_result = verify_integrity_against_baseline(
        baseline=baseline,
        current=latest,
        baseline_path="<synthetic-baseline-in-memory>",
    )

    inspected = sorted(latest.keys.keys())
    ok_locs = sorted(k for k, v in latest.keys.items() if v.status == COLLECTION_STATUS_OK)
    denied_locs = sorted(k for k, v in latest.keys.items() if v.status == COLLECTION_STATUS_ACCESS_DENIED)
    categories = sorted({res.category for res in baseline.keys.values()})

    end_time = utc_now_iso()
    duration_seconds = time.monotonic() - start_mono
    summary = MonitoringSessionSummary(
        project_name=config.project_name,
        session_id=session_id,
        mode="demo",
        start_time=start_time,
        end_time=end_time,
        duration_seconds=duration_seconds,
        cycles_completed=len(timeline),
        terminated_reason="Completed synthetic demonstration scenario",
        source="synthetic",
        categories=categories,
        inspected_locations=inspected,
        successful_locations=ok_locs,
        missing_locations=[],
        inaccessible_locations=denied_locs,
        error_locations=[],
        changes=all_changes,
        findings=all_findings,
        alerts=list(alert_manager.emitted_alerts),
        duplicate_alerts_suppressed=alert_manager.suppressed_count,
        integrity_result=integrity_result,
        collection_errors=collection_errors,
        operational_errors=list(logger.logging_errors),
        notes=notes,
    )
    logger.log_session_summary(summary.to_dict())
    logger.close()

    output_fn("\n" + format_console_summary(summary))
    output_fn(f"Integrity detail: {integrity_result.summary}")

    report_paths: dict[str, str] = {}
    if write_reports:
        created = generate_reports(
            summary,
            report_dir=config.paths.report_dir,
            generate_json=config.reporting.generate_json,
            generate_text=config.reporting.generate_text,
            generate_csv=config.reporting.generate_csv,
        )
        report_paths = {k: str(v) for k, v in created.items()}
        for fmt, path in report_paths.items():
            output_fn(f"Report generated ({fmt}): {path}")

    return summary, report_paths
