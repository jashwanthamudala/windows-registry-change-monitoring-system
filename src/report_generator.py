"""Consolidated security reporting in console, JSON, text, and optional CSV formats."""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any

from src.models import MonitoringSessionSummary, SEVERITY_ORDER


def compute_report_metrics(session: MonitoringSessionSummary) -> dict[str, Any]:
    """Compute summary statistics for a MonitoringSessionSummary."""
    change_counts = Counter(c.change_type for c in session.changes)
    severity_counts = Counter(f.severity for f in session.findings)
    suspicious_findings = [f for f in session.findings if f.status == "Potentially suspicious"]
    observed_findings = [f for f in session.findings if f.status != "Potentially suspicious"]

    return {
        "total_changes": len(session.changes),
        "added_count": change_counts.get("added", 0),
        "modified_count": change_counts.get("modified", 0),
        "deleted_count": change_counts.get("deleted", 0),
        "total_findings": len(session.findings),
        "suspicious_finding_count": len(suspicious_findings),
        "observed_finding_count": len(observed_findings),
        "total_alerts": len(session.alerts),
        "duplicate_alerts_suppressed": session.duplicate_alerts_suppressed,
        "severity_distribution": {
            sev: severity_counts.get(sev, 0) for sev in SEVERITY_ORDER.keys()
        },
        "inspected_count": len(session.inspected_locations),
        "successful_count": len(session.successful_locations),
        "missing_count": len(session.missing_locations),
        "inaccessible_count": len(session.inaccessible_locations),
        "error_count": len(session.error_locations),
        "collection_error_count": len(session.collection_errors),
        "operational_error_count": len(session.operational_errors),
    }


def build_json_report_payload(session: MonitoringSessionSummary) -> dict[str, Any]:
    """Build the full structured JSON report payload."""
    metrics = compute_report_metrics(session)
    data = session.to_dict()
    recommendations = list(session.recommendations)
    if not recommendations:
        seen_actions: set[str] = set()
        for finding in sorted(
            session.findings,
            key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id),
        ):
            if finding.status == "Potentially suspicious" and finding.recommended_action not in seen_actions:
                recommendations.append(f"[{finding.severity}] {finding.rule_id}: {finding.recommended_action}")
                seen_actions.add(finding.recommended_action)
        if not recommendations:
            recommendations.append(
                "No suspicious rule matches required immediate defensive triage during this session. "
                "Continue periodic baseline integrity checks."
            )

    data["metrics"] = metrics
    data["recommendations"] = recommendations
    data["integrity_status"] = (
        session.integrity_result.status if session.integrity_result is not None else "Not performed"
    )
    return data


def format_console_summary(session: MonitoringSessionSummary) -> str:
    """Build a readable summary suitable for console display."""
    metrics = compute_report_metrics(session)
    integrity_status = (
        session.integrity_result.status if session.integrity_result is not None else "Not performed"
    )
    source_desc = "Synthetic demonstration" if session.source == "synthetic" else "Live registry (read-only)"
    lines = [
        "=" * 72,
        session.project_name,
        "=" * 72,
        f"Session ID          : {session.session_id}",
        f"Mode / Source       : {session.mode} | {source_desc}",
        f"Start time          : {session.start_time}",
        f"End time            : {session.end_time}",
        f"Duration (seconds)  : {session.duration_seconds:.3f}",
        f"Cycles completed    : {session.cycles_completed} ({session.terminated_reason})",
        f"Categories          : {', '.join(session.categories) if session.categories else 'None'}",
        f"Locations inspected : {metrics['inspected_count']} "
        f"(ok={metrics['successful_count']}, missing={metrics['missing_count']}, "
        f"denied={metrics['inaccessible_count']}, error={metrics['error_count']})",
        f"Total changes       : {metrics['total_changes']} "
        f"(added={metrics['added_count']}, modified={metrics['modified_count']}, deleted={metrics['deleted_count']})",
        f"Findings            : {metrics['total_findings']} "
        f"(suspicious={metrics['suspicious_finding_count']}, observed={metrics['observed_finding_count']})",
        f"Alerts emitted      : {metrics['total_alerts']} (duplicates suppressed={metrics['duplicate_alerts_suppressed']})",
        "Severity counts     : "
        + ", ".join(f"{k}={v}" for k, v in metrics["severity_distribution"].items()),
        f"Integrity status    : {integrity_status}",
    ]
    if session.collection_errors or session.operational_errors:
        lines.append(
            f"Errors recorded     : collection={metrics['collection_error_count']}, "
            f"operational={metrics['operational_error_count']}"
        )
    lines.append("=" * 72)
    return "\n".join(lines)


def format_text_report(session: MonitoringSessionSummary) -> str:
    """Build a detailed human-readable text report."""
    payload = build_json_report_payload(session)
    metrics = payload["metrics"]
    integrity = session.integrity_result
    source_desc = "Synthetic demonstration" if session.source == "synthetic" else "Live registry (read-only)"

    lines: list[str] = [
        "=" * 78,
        f"{session.project_name} - Consolidated Security Report",
        "=" * 78,
        f"Session ID          : {session.session_id}",
        f"Mode                : {session.mode}",
        f"Data Source         : {source_desc}",
        f"Start Time (UTC)    : {session.start_time}",
        f"End Time (UTC)      : {session.end_time}",
        f"Duration            : {session.duration_seconds:.3f} seconds",
        f"Cycles Completed    : {session.cycles_completed}",
        f"Termination Reason  : {session.terminated_reason}",
        f"Categories          : {', '.join(session.categories) if session.categories else 'None'}",
        "",
        "1. REGISTRY INSPECTION COVERAGE",
        "-" * 78,
        f"Total configured/inspected : {metrics['inspected_count']}",
        f"Successfully inspected     : {metrics['successful_count']}",
        f"Missing keys               : {metrics['missing_count']}",
        f"Inaccessible (access denied): {metrics['inaccessible_count']}",
        f"Collection errors          : {metrics['error_count']}",
    ]

    for label, locs in (
        ("Successfully inspected locations", session.successful_locations),
        ("Missing locations", session.missing_locations),
        ("Inaccessible locations", session.inaccessible_locations),
        ("Error locations", session.error_locations),
    ):
        if locs:
            lines.append(f"  {label}:")
            for loc in locs:
                lines.append(f"    - {loc}")

    lines.extend(
        [
            "",
            "2. CHANGE & FINDING SUMMARY",
            "-" * 78,
            f"Total detected changes      : {metrics['total_changes']}",
            f"  Added values              : {metrics['added_count']}",
            f"  Modified values           : {metrics['modified_count']}",
            f"  Deleted values            : {metrics['deleted_count']}",
            f"Total rule findings         : {metrics['total_findings']}",
            f"  Potentially suspicious    : {metrics['suspicious_finding_count']}",
            f"  Observed (non-suspicious) : {metrics['observed_finding_count']}",
            f"Emitted alerts              : {metrics['total_alerts']}",
            f"Duplicate alerts suppressed : {metrics['duplicate_alerts_suppressed']}",
            "Severity distribution       :",
        ]
    )
    for sev, count in metrics["severity_distribution"].items():
        lines.append(f"  {sev:<15}: {count}")

    lines.extend(
        [
            "",
            "3. REGISTRY INTEGRITY VERIFICATION",
            "-" * 78,
        ]
    )
    if integrity is not None:
        lines.extend(
            [
                f"Status        : {integrity.status}",
                f"Baseline Path : {integrity.baseline_path}",
                f"Baseline Time : {integrity.baseline_created_at or 'Unavailable'}",
                f"Baseline Hash : {integrity.baseline_hash or 'Unavailable'}",
                f"Current Hash  : {integrity.current_hash or 'Unavailable'}",
                f"Hash Match    : {integrity.hash_match}",
                f"Summary       : {integrity.summary}",
            ]
        )
    else:
        lines.append("Integrity verification was not performed for this session.")

    lines.extend(
        [
            "",
            "4. IMPORTANT FINDINGS (Potentially Suspicious Indicators)",
            "-" * 78,
        ]
    )
    suspicious = sorted(
        [f for f in session.findings if f.status == "Potentially suspicious"],
        key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.timestamp, f.rule_id),
    )
    if suspicious:
        for idx, finding in enumerate(suspicious, start=1):
            lines.extend(
                [
                    f"  [{idx}] [{finding.severity}] {finding.rule_id} - {finding.rule_name}",
                    f"      Timestamp : {finding.timestamp}",
                    f"      Location  : {finding.hive}\\{finding.key_path} -> {finding.value_name}",
                    f"      Change    : {finding.change_type} | Status: {finding.status} | Source: {finding.source}",
                    f"      Reason    : {finding.reason}",
                    f"      Evidence  : {json.dumps(finding.evidence, ensure_ascii=False)}",
                    f"      Action    : {finding.recommended_action}",
                ]
            )
    else:
        lines.append("  No potentially suspicious indicators detected.")

    lines.extend(
        [
            "",
            "5. OBSERVED REGISTRY CHANGES",
            "-" * 78,
        ]
    )
    if session.changes:
        for idx, ch in enumerate(session.changes, start=1):
            lines.append(
                f"  [{idx}] {ch.timestamp} | {ch.change_type.upper():<8} | "
                f"{ch.hive}\\{ch.key_path} -> {ch.value_name} | "
                f"old={ch.old_value!r} ({ch.old_type}) -> new={ch.new_value!r} ({ch.new_type})"
            )
    else:
        lines.append("  No registry value changes observed.")

    lines.extend(
        [
            "",
            "6. COLLECTION & OPERATIONAL ERRORS",
            "-" * 78,
        ]
    )
    if session.collection_errors or session.operational_errors:
        for err in session.collection_errors:
            lines.append(f"  [Collection]  {err}")
        for err in session.operational_errors:
            lines.append(f"  [Operational] {err}")
    else:
        lines.append("  No collection or operational errors recorded.")

    if session.notes:
        lines.extend(["", "7. SESSION NOTES", "-" * 78])
        for note in session.notes:
            lines.append(f"  - {note}")

    lines.extend(["", "8. MONITORING LIMITATIONS", "-" * 78])
    for lim in session.limitations:
        lines.append(f"  - {lim}")

    lines.extend(["", "9. RECOMMENDED DEFENSIVE REVIEW ACTIONS", "-" * 78])
    for rec in payload["recommendations"]:
        lines.append(f"  - {rec}")

    lines.append("=" * 78)
    return "\n".join(lines) + "\n"


def generate_reports(
    session: MonitoringSessionSummary,
    report_dir: str | Path,
    generate_json: bool = True,
    generate_text: bool = True,
    generate_csv: bool = True,
) -> dict[str, Path]:
    """Write consolidated report artifacts into report_dir and return paths created."""
    out_dir = Path(report_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = f"registry_report_{session.session_id}"
    created: dict[str, Path] = {}

    if generate_json:
        json_path = out_dir / f"{stem}.json"
        payload = build_json_report_payload(session)
        json_path.write_text(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")
        created["json"] = json_path

    if generate_text:
        text_path = out_dir / f"{stem}.txt"
        text_path.write_text(format_text_report(session), encoding="utf-8")
        created["text"] = text_path

    if generate_csv:
        csv_path = out_dir / f"registry_changes_{session.session_id}.csv"
        fieldnames = [
            "timestamp",
            "source",
            "category",
            "hive",
            "key_path",
            "value_name",
            "change_type",
            "old_type",
            "old_value",
            "new_type",
            "new_value",
            "details",
        ]
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for ch in session.changes:
                writer.writerow(
                    {
                        "timestamp": ch.timestamp,
                        "source": ch.source,
                        "category": ch.category,
                        "hive": ch.hive,
                        "key_path": ch.key_path,
                        "value_name": ch.value_name,
                        "change_type": ch.change_type,
                        "old_type": ch.old_type or "",
                        "old_value": json.dumps(ch.old_value, ensure_ascii=False)
                        if ch.old_value is not None
                        else "",
                        "new_type": ch.new_type or "",
                        "new_value": json.dumps(ch.new_value, ensure_ascii=False)
                        if ch.new_value is not None
                        else "",
                        "details": "; ".join(ch.details),
                    }
                )
        created["csv"] = csv_path

    return created
