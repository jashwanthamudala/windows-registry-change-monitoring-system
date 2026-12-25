"""Transparent, deterministic, rule-based defensive analysis engine.

All rules are explainable heuristic indicators for defensive review. A rule match
does NOT confirm malware; legitimate software and administrators can also modify
Windows Registry keys.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from src.models import ChangeRecord, SEVERITY_ORDER, SuspiciousFinding


@dataclass(frozen=True)
class DetectionRule:
    """Definition of a single explainable defensive detection rule."""

    rule_id: str
    rule_name: str
    category: str
    severity: str
    status: str  # "Potentially suspicious" | "Observed"
    reason_template: str
    recommended_action: str
    matcher: Callable[[ChangeRecord], dict[str, object] | None]


def _value_text(change: ChangeRecord) -> str:
    """Combine old and new values into searchable lowercase text."""
    parts: list[str] = []
    if change.new_value is not None:
        parts.append(str(change.new_value))
    if change.old_value is not None:
        parts.append(str(change.old_value))
    return " ".join(parts).lower()


def _new_value_text(change: ChangeRecord) -> str:
    return "" if change.new_value is None else str(change.new_value).lower()


def _is_autorun(change: ChangeRecord) -> bool:
    path = change.key_path.lower()
    return (
        change.category.lower() == "autorun"
        or path.endswith("\\currentversion\\run")
        or path.endswith("\\currentversion\\runonce")
        or "\\currentversion\\run\\" in path
        or "\\currentversion\\runonce\\" in path
    )


def _is_security_policy(change: ChangeRecord) -> bool:
    path = change.key_path.lower()
    return (
        change.category.lower() == "securitypolicy"
        or "\\policies\\system" in path
        or "\\policies\\explorer" in path
    )


def _is_security_tool(change: ChangeRecord) -> bool:
    path = change.key_path.lower()
    return (
        change.category.lower() == "securitytool"
        or "windows defender" in path
        or "security center" in path
        or "windows security" in path
    )


def _is_firewall(change: ChangeRecord) -> bool:
    path = change.key_path.lower()
    return change.category.lower() == "firewall" or "firewallpolicy" in path


def _is_shell(change: ChangeRecord) -> bool:
    path = change.key_path.lower()
    return change.category.lower() == "shell" or "\\winlogon" in path


def _is_privilege(change: ChangeRecord) -> bool:
    path = change.key_path.lower()
    return (
        change.category.lower() == "privilege"
        or "\\wdigest" in path
        or "\\control\\lsa" in path
        or "\\policies\\installer" in path
    )


_SUSPICIOUS_PATH_PATTERNS: list[tuple[str, str]] = [
    (r"\\temp\\", "Temporary directory execution path"),
    (r"\\tmp\\", "Temporary directory execution path"),
    (r"\\appdata\\local\\temp\\", "User Temp directory execution path"),
    (r"\\appdata\\roaming\\", "User AppData Roaming execution path"),
    (r"\\downloads\\", "User Downloads directory execution path"),
    (r"\\users\\public\\", "Public user profile execution path"),
    (r"\\programdata\\", "ProgramData execution path (verify publisher)"),
]

_SUSPICIOUS_CMD_PATTERNS: list[tuple[str, str]] = [
    (r"\bpowershell(?:\.exe)?\b", "PowerShell invoked from registry entry"),
    (r"\bpwsh(?:\.exe)?\b", "PowerShell Core invoked from registry entry"),
    (r"\bcmd(?:\.exe)?\s*/c\b", "cmd.exe command interpreter invocation"),
    (r"\bwscript(?:\.exe)?\b|\bcscript(?:\.exe)?\b", "Windows Script Host execution"),
    (r"\bmshta(?:\.exe)?\b", "mshta.exe HTML Application execution"),
    (r"\brundll32(?:\.exe)?\b", "rundll32.exe DLL execution"),
    (r"\bregsvr32(?:\.exe)?\b", "regsvr32.exe component execution"),
    (r"-enc(?:odedcommand)?\b", "Encoded command-line argument detected"),
    (r"downloadstring|invoke-webrequest|\bcurl\b|\bbitsadmin\b", "Network download indicator in command"),
]

_SECURITY_POLICY_CRITICAL_NAMES = {
    "enablelua",
    "consentpromptbehavioradmin",
    "promptonsecuredesktop",
    "disabletaskmgr",
    "disableregistrytools",
    "disablecmd",
    "disableantispyware",
    "enableinstallerdetection",
}

_DEFENDER_TAMPER_NAMES = {
    "disableantispyware",
    "disablerealtimemonitoring",
    "disablebehaviormonitoring",
    "disableioavprotection",
    "disableonaccessprotection",
    "disablescriptscanning",
    "disableintrusionpreventionsystem",
    "disableroutinelytakingaction",
    "submitsamplesconsent",
    "spynetreporting",
}

_SHELL_CRITICAL_NAMES = {"shell", "userinit", "appinit_dlls", "taskman"}

_PRIVILEGE_CRITICAL_NAMES = {
    "uselogoncredential",
    "alwaysinstallelevated",
    "runasppl",
    "filteradministratortoken",
    "lsacfgflags",
    "restrictanonymous",
    "limitblankpassworduse",
}


def _match_autorun_suspicious_path(change: ChangeRecord) -> dict[str, object] | None:
    if not _is_autorun(change) or change.change_type == "deleted":
        return None
    text = _new_value_text(change)
    hits = [desc for pattern, desc in _SUSPICIOUS_PATH_PATTERNS if re.search(pattern, text)]
    if hits:
        return {"matched_path_indicators": hits, "new_value": change.new_value}
    return None


def _match_autorun_suspicious_command(change: ChangeRecord) -> dict[str, object] | None:
    if not _is_autorun(change) or change.change_type == "deleted":
        return None
    text = _new_value_text(change)
    hits = [desc for pattern, desc in _SUSPICIOUS_CMD_PATTERNS if re.search(pattern, text)]
    if hits:
        return {"matched_command_indicators": hits, "new_value": change.new_value}
    return None


def _match_autorun_added(change: ChangeRecord) -> dict[str, object] | None:
    if _is_autorun(change) and change.change_type == "added":
        return {"new_value": change.new_value, "new_type": change.new_type}
    return None


def _match_autorun_modified(change: ChangeRecord) -> dict[str, object] | None:
    if _is_autorun(change) and change.change_type == "modified":
        return {"old_value": change.old_value, "new_value": change.new_value}
    return None


def _match_autorun_deleted(change: ChangeRecord) -> dict[str, object] | None:
    if _is_autorun(change) and change.change_type == "deleted":
        return {"old_value": change.old_value, "old_type": change.old_type}
    return None


def _match_security_policy_critical(change: ChangeRecord) -> dict[str, object] | None:
    if not _is_security_policy(change):
        return None
    if change.value_name.lower() in _SECURITY_POLICY_CRITICAL_NAMES:
        return {
            "value_name": change.value_name,
            "old_value": change.old_value,
            "new_value": change.new_value,
            "change_type": change.change_type,
        }
    return None


def _match_security_policy_general(change: ChangeRecord) -> dict[str, object] | None:
    if _is_security_policy(change) and change.value_name.lower() not in _SECURITY_POLICY_CRITICAL_NAMES:
        return {"value_name": change.value_name, "old_value": change.old_value, "new_value": change.new_value}
    return None


def _match_security_tool_tamper(change: ChangeRecord) -> dict[str, object] | None:
    if not _is_security_tool(change):
        return None
    name_low = change.value_name.lower()
    path_low = change.key_path.lower()
    if name_low in _DEFENDER_TAMPER_NAMES or "exclusions" in path_low:
        return {
            "value_name": change.value_name,
            "old_value": change.old_value,
            "new_value": change.new_value,
            "change_type": change.change_type,
        }
    return None


def _match_security_tool_general(change: ChangeRecord) -> dict[str, object] | None:
    if not _is_security_tool(change):
        return None
    if change.value_name.lower() not in _DEFENDER_TAMPER_NAMES and "exclusions" not in change.key_path.lower():
        return {"value_name": change.value_name, "old_value": change.old_value, "new_value": change.new_value}
    return None


def _match_firewall_disable(change: ChangeRecord) -> dict[str, object] | None:
    if not _is_firewall(change):
        return None
    name_low = change.value_name.lower()
    if name_low == "enablefirewall" and (change.new_value == 0 or change.new_value == "0" or change.change_type == "deleted"):
        return {"old_value": change.old_value, "new_value": change.new_value, "indicator": "Firewall disabled or removed"}
    if name_low == "disablenotifications" and change.new_value in (1, "1"):
        return {"old_value": change.old_value, "new_value": change.new_value, "indicator": "Firewall notifications disabled"}
    return None


def _match_firewall_general(change: ChangeRecord) -> dict[str, object] | None:
    if not _is_firewall(change):
        return None
    if _match_firewall_disable(change) is None:
        return {"old_value": change.old_value, "new_value": change.new_value}
    return None


def _match_shell_critical(change: ChangeRecord) -> dict[str, object] | None:
    if _is_shell(change) and change.value_name.lower() in _SHELL_CRITICAL_NAMES:
        return {
            "value_name": change.value_name,
            "old_value": change.old_value,
            "new_value": change.new_value,
            "change_type": change.change_type,
        }
    return None


def _match_shell_general(change: ChangeRecord) -> dict[str, object] | None:
    if _is_shell(change) and change.value_name.lower() not in _SHELL_CRITICAL_NAMES:
        return {"value_name": change.value_name, "old_value": change.old_value, "new_value": change.new_value}
    return None


def _match_privilege_critical(change: ChangeRecord) -> dict[str, object] | None:
    if _is_privilege(change) and change.value_name.lower() in _PRIVILEGE_CRITICAL_NAMES:
        return {
            "value_name": change.value_name,
            "old_value": change.old_value,
            "new_value": change.new_value,
            "change_type": change.change_type,
        }
    return None


def _match_privilege_general(change: ChangeRecord) -> dict[str, object] | None:
    if _is_privilege(change) and change.value_name.lower() not in _PRIVILEGE_CRITICAL_NAMES:
        return {"value_name": change.value_name, "old_value": change.old_value, "new_value": change.new_value}
    return None


def _match_type_change(change: ChangeRecord) -> dict[str, object] | None:
    if change.change_type == "modified" and change.old_type != change.new_type:
        return {"old_type": change.old_type, "new_type": change.new_type}
    return None


def build_default_rules() -> list[DetectionRule]:
    """Return the built-in catalog of transparent defensive detection rules."""
    return [
        DetectionRule(
            rule_id="RULE-AR-001",
            rule_name="Autorun Entry References Uncommon Path",
            category="Autorun persistence",
            severity="High",
            status="Potentially suspicious",
            reason_template="Startup registry value '{value_name}' points to a user-writable or temporary directory.",
            recommended_action="Verify file origin, digital signature, installer history, and process lineage before taking action.",
            matcher=_match_autorun_suspicious_path,
        ),
        DetectionRule(
            rule_id="RULE-AR-002",
            rule_name="Autorun Entry Uses Script or Interpreter Command",
            category="Autorun persistence",
            severity="High",
            status="Potentially suspicious",
            reason_template="Startup registry value '{value_name}' references a script host, shell interpreter, or encoded command indicator.",
            recommended_action="Inspect the full command line and referenced script/binary in an authorized offline review.",
            matcher=_match_autorun_suspicious_command,
        ),
        DetectionRule(
            rule_id="RULE-AR-003",
            rule_name="New Autorun Entry Observed",
            category="Autorun persistence",
            severity="Medium",
            status="Potentially suspicious",
            reason_template="New startup registry entry '{value_name}' was added. Newly observed autorun entries are not automatically malicious and require verification.",
            recommended_action="Confirm whether this startup entry belongs to a recently installed or approved application.",
            matcher=_match_autorun_added,
        ),
        DetectionRule(
            rule_id="RULE-AR-004",
            rule_name="Autorun Entry Modified",
            category="Autorun persistence",
            severity="Medium",
            status="Potentially suspicious",
            reason_template="Existing startup registry entry '{value_name}' changed from baseline/previous state.",
            recommended_action="Compare the old and new command strings to confirm an expected software update rather than hijacking.",
            matcher=_match_autorun_modified,
        ),
        DetectionRule(
            rule_id="RULE-AR-005",
            rule_name="Autorun Entry Removed",
            category="Autorun persistence",
            severity="Low",
            status="Observed",
            reason_template="Previously recorded startup registry entry '{value_name}' was removed.",
            recommended_action="Verify whether the associated application was intentionally uninstalled or disabled.",
            matcher=_match_autorun_deleted,
        ),
        DetectionRule(
            rule_id="RULE-SP-001",
            rule_name="Critical Security Policy Value Changed",
            category="Security-policy modification",
            severity="High",
            status="Potentially suspicious",
            reason_template="Security policy value '{value_name}' (such as UAC or administrative restriction) was modified or removed.",
            recommended_action="Confirm change against approved system administration or Group Policy logs immediately.",
            matcher=_match_security_policy_critical,
        ),
        DetectionRule(
            rule_id="RULE-SP-002",
            rule_name="Security Policy Key Value Changed",
            category="Security-policy modification",
            severity="Medium",
            status="Potentially suspicious",
            reason_template="A value ('{value_name}') inside a monitored security policy registry key changed.",
            recommended_action="Review policy change records and verify whether the setting aligns with host security policy.",
            matcher=_match_security_policy_general,
        ),
        DetectionRule(
            rule_id="RULE-ST-001",
            rule_name="Security Tool Protection Setting Changed",
            category="Security-tool configuration tampering",
            severity="High",
            status="Potentially suspicious",
            reason_template="Endpoint security value '{value_name}' or exclusion policy was altered.",
            recommended_action="Verify endpoint protection status through authorized security consoles and review audit logs.",
            matcher=_match_security_tool_tamper,
        ),
        DetectionRule(
            rule_id="RULE-ST-002",
            rule_name="Security Tool Configuration Key Changed",
            category="Security-tool configuration tampering",
            severity="Medium",
            status="Potentially suspicious",
            reason_template="Configuration value '{value_name}' under a monitored security tool path changed.",
            recommended_action="Confirm whether the change resulted from an approved security-tool update or policy push.",
            matcher=_match_security_tool_general,
        ),
        DetectionRule(
            rule_id="RULE-FW-001",
            rule_name="Firewall Protection Disabled or Alerts Suppressed",
            category="Firewall configuration tampering",
            severity="High",
            status="Potentially suspicious",
            reason_template="Firewall registry value '{value_name}' indicates firewall disabling or notification suppression.",
            recommended_action="Check active Windows Firewall profile status and confirm whether the change was authorized.",
            matcher=_match_firewall_disable,
        ),
        DetectionRule(
            rule_id="RULE-FW-002",
            rule_name="Firewall Profile Setting Changed",
            category="Firewall configuration tampering",
            severity="Medium",
            status="Potentially suspicious",
            reason_template="Firewall configuration value '{value_name}' changed from baseline/previous state.",
            recommended_action="Inspect the changed firewall parameter and validate against expected network policy.",
            matcher=_match_firewall_general,
        ),
        DetectionRule(
            rule_id="RULE-SH-001",
            rule_name="Critical Windows Shell/Winlogon Value Changed",
            category="Unexpected shell configuration",
            severity="High",
            status="Potentially suspicious",
            reason_template="Critical logon/shell value '{value_name}' was changed, which can alter user session startup.",
            recommended_action="Verify expected value (e.g., explorer.exe / userinit.exe) and review recent system changes.",
            matcher=_match_shell_critical,
        ),
        DetectionRule(
            rule_id="RULE-SH-002",
            rule_name="Shell Configuration Key Changed",
            category="Unexpected shell configuration",
            severity="Low",
            status="Observed",
            reason_template="Shell/Winlogon value '{value_name}' changed from baseline/previous state.",
            recommended_action="Review the modified value to confirm legitimate operating system or user customization.",
            matcher=_match_shell_general,
        ),
        DetectionRule(
            rule_id="RULE-PR-001",
            rule_name="Privilege/Credential Policy Setting Changed",
            category="Privilege-related configuration change",
            severity="High",
            status="Potentially suspicious",
            reason_template="Privilege or credential-related registry setting '{value_name}' was changed.",
            recommended_action="Audit recent administrative activity and verify compliance with least-privilege hardening.",
            matcher=_match_privilege_critical,
        ),
        DetectionRule(
            rule_id="RULE-PR-002",
            rule_name="Privilege Monitoring Key Changed",
            category="Privilege-related configuration change",
            severity="Medium",
            status="Potentially suspicious",
            reason_template="Value '{value_name}' inside a monitored privilege/credential registry path changed.",
            recommended_action="Confirm whether an approved administrative or authentication policy update occurred.",
            matcher=_match_privilege_general,
        ),
        DetectionRule(
            rule_id="RULE-UN-001",
            rule_name="Registry Value Data Type Changed",
            category="Unexpected registry configuration",
            severity="Medium",
            status="Potentially suspicious",
            reason_template="Value '{value_name}' changed data type from {old_type} to {new_type}.",
            recommended_action="Verify why the value type changed, as legitimate updates rarely alter registry value types.",
            matcher=_match_type_change,
        ),
    ]


class RuleEngine:
    """Evaluates detected ChangeRecords against a transparent catalog of defensive rules."""

    def __init__(self, rules: list[DetectionRule] | None = None) -> None:
        self.rules: list[DetectionRule] = list(rules) if rules is not None else build_default_rules()

    def analyze_change(self, change: ChangeRecord) -> list[SuspiciousFinding]:
        """Return all matching findings for a single change record, ordered highest severity first."""
        findings: list[SuspiciousFinding] = []
        for rule in self.rules:
            evidence = rule.matcher(change)
            if evidence is None:
                continue
            reason = rule.reason_template.format(
                value_name=change.value_name,
                old_type=change.old_type,
                new_type=change.new_type,
                change_type=change.change_type,
            )
            findings.append(
                SuspiciousFinding(
                    timestamp=change.timestamp,
                    category=rule.category,
                    severity=rule.severity,
                    rule_id=rule.rule_id,
                    rule_name=rule.rule_name,
                    hive=change.hive,
                    key_path=change.key_path,
                    value_name=change.value_name,
                    change_type=change.change_type,
                    evidence=evidence,
                    reason=reason,
                    recommended_action=rule.recommended_action,
                    status=rule.status,
                    source=change.source,
                )
            )

        if not findings:
            findings.append(
                SuspiciousFinding(
                    timestamp=change.timestamp,
                    category="Unexpected registry configuration",
                    severity="Informational",
                    rule_id="RULE-UN-002",
                    rule_name="Unclassified Registry Change Observed",
                    hive=change.hive,
                    key_path=change.key_path,
                    value_name=change.value_name,
                    change_type=change.change_type,
                    evidence={
                        "old_value": change.old_value,
                        "new_value": change.new_value,
                        "old_type": change.old_type,
                        "new_type": change.new_type,
                    },
                    reason=(
                        f"Registry value '{change.value_name}' was {change.change_type} "
                        "without triggering a higher-severity suspicious indicator rule."
                    ),
                    recommended_action="Record for change history and review only if unexpected for this host.",
                    status="Observed",
                    source=change.source,
                )
            )

        findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id))
        return findings

    def analyze_changes(self, changes: list[ChangeRecord]) -> list[SuspiciousFinding]:
        """Analyze a sequence of ChangeRecords and return all findings."""
        all_findings: list[SuspiciousFinding] = []
        for change in changes:
            all_findings.extend(self.analyze_change(change))
        return all_findings
