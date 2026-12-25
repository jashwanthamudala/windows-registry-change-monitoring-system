"""Tests for transparent rule-based defensive analysis."""

from __future__ import annotations

import unittest

from src.models import ChangeRecord
from src.rule_engine import RuleEngine


def _change(
    hive: str,
    key_path: str,
    value_name: str,
    change_type: str,
    old_value=None,
    new_value=None,
    old_type="REG_SZ",
    new_type="REG_SZ",
    category: str = "General",
) -> ChangeRecord:
    return ChangeRecord(
        timestamp="2026-01-01T00:00:00+00:00",
        hive=hive,
        key_path=key_path,
        value_name=value_name,
        change_type=change_type,
        old_value=old_value,
        new_value=new_value,
        old_type=old_type if change_type != "added" else None,
        new_type=new_type if change_type != "deleted" else None,
        category=category,
        source="synthetic",
    )


class TestRuleEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = RuleEngine()

    def test_autorun_suspicious_multiple_rules(self) -> None:
        ch = _change(
            "HKEY_CURRENT_USER",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Updater",
            "added",
            new_value="powershell.exe -EncodedCommand AAAA C:\\Users\\Demo\\AppData\\Local\\Temp\\x.ps1",
            category="Autorun",
        )
        findings = self.engine.analyze_change(ch)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("RULE-AR-001", rule_ids)
        self.assertIn("RULE-AR-002", rule_ids)
        self.assertIn("RULE-AR-003", rule_ids)
        self.assertEqual(findings[0].severity, "High")
        self.assertEqual(findings[0].status, "Potentially suspicious")

    def test_autorun_normal_addition_not_high(self) -> None:
        ch = _change(
            "HKEY_CURRENT_USER",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "ExampleApp",
            "added",
            new_value='"C:\\Program Files\\ExampleApp\\app.exe"',
            category="Autorun",
        )
        findings = self.engine.analyze_change(ch)
        self.assertEqual(findings[0].rule_id, "RULE-AR-003")
        self.assertEqual(findings[0].severity, "Medium")
        self.assertIn("not automatically malicious", findings[0].reason.lower())

    def test_security_policy_uac_change(self) -> None:
        ch = _change(
            "HKEY_LOCAL_MACHINE",
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            "EnableLUA",
            "modified",
            old_value=1,
            new_value=0,
            old_type="REG_DWORD",
            new_type="REG_DWORD",
            category="SecurityPolicy",
        )
        findings = self.engine.analyze_change(ch)
        self.assertEqual(findings[0].rule_id, "RULE-SP-001")
        self.assertEqual(findings[0].severity, "High")

    def test_security_tool_defender_tampering(self) -> None:
        ch = _change(
            "HKEY_LOCAL_MACHINE",
            "SOFTWARE\\Policies\\Microsoft\\Windows Defender",
            "DisableRealtimeMonitoring",
            "modified",
            old_value=0,
            new_value=1,
            old_type="REG_DWORD",
            new_type="REG_DWORD",
            category="SecurityTool",
        )
        findings = self.engine.analyze_change(ch)
        self.assertEqual(findings[0].rule_id, "RULE-ST-001")
        self.assertEqual(findings[0].severity, "High")

    def test_firewall_disable_indicator(self) -> None:
        ch = _change(
            "HKEY_LOCAL_MACHINE",
            "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\StandardProfile",
            "EnableFirewall",
            "modified",
            old_value=1,
            new_value=0,
            old_type="REG_DWORD",
            new_type="REG_DWORD",
            category="Firewall",
        )
        findings = self.engine.analyze_change(ch)
        self.assertEqual(findings[0].rule_id, "RULE-FW-001")
        self.assertEqual(findings[0].severity, "High")

    def test_shell_winlogon_change(self) -> None:
        ch = _change(
            "HKEY_LOCAL_MACHINE",
            "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "Shell",
            "modified",
            old_value="explorer.exe",
            new_value="explorer.exe, C:\\Users\\Public\\evil.exe",
            category="Shell",
        )
        findings = self.engine.analyze_change(ch)
        self.assertEqual(findings[0].rule_id, "RULE-SH-001")
        self.assertEqual(findings[0].severity, "High")

    def test_privilege_wdigest_change(self) -> None:
        ch = _change(
            "HKEY_LOCAL_MACHINE",
            "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest",
            "UseLogonCredential",
            "modified",
            old_value=0,
            new_value=1,
            old_type="REG_DWORD",
            new_type="REG_DWORD",
            category="Privilege",
        )
        findings = self.engine.analyze_change(ch)
        self.assertEqual(findings[0].rule_id, "RULE-PR-001")
        self.assertEqual(findings[0].severity, "High")

    def test_benign_unknown_change_is_informational_observed(self) -> None:
        ch = _change(
            "HKEY_CURRENT_USER",
            "Software\\ExampleApp\\Preferences",
            "Theme",
            "modified",
            old_value="Light",
            new_value="Dark",
            category="ApplicationConfig",
        )
        findings = self.engine.analyze_change(ch)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "RULE-UN-002")
        self.assertEqual(findings[0].severity, "Informational")
        self.assertEqual(findings[0].status, "Observed")


if __name__ == "__main__":
    unittest.main()
