# Defensive Detection Rules Reference

All rules in `src/rule_engine.py` are deterministic, explainable heuristics. A rule match indicates a change worthy of defensive review—not confirmed malware.

| Rule ID | Name | Category | Severity | Status | Trigger Summary |
| --- | --- | --- | --- | --- | --- |
| `RULE-AR-001` | Autorun Entry References Uncommon Path | Autorun persistence | High | Potentially suspicious | Added/modified autorun value referencing `\Temp\`, `\Tmp\`, `\AppData\Local\Temp\`, `\AppData\Roaming\`, `\Downloads\`, `\Users\Public\`, or `\ProgramData\`. |
| `RULE-AR-002` | Autorun Entry Uses Script or Interpreter Command | Autorun persistence | High | Potentially suspicious | Added/modified autorun value invoking `powershell`, `pwsh`, `cmd /c`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, `-enc`/`-encodedcommand`, or download commands. |
| `RULE-AR-003` | New Autorun Entry Observed | Autorun persistence | Medium | Potentially suspicious | Newly added value in a monitored `Run`/`RunOnce` key (explicitly notes it is not automatically malicious). |
| `RULE-AR-004` | Autorun Entry Modified | Autorun persistence | Medium | Potentially suspicious | Existing startup value modified. |
| `RULE-AR-005` | Autorun Entry Removed | Autorun persistence | Low | Observed | Previously recorded startup value removed. |
| `RULE-SP-001` | Critical Security Policy Value Changed | Security-policy modification | High | Potentially suspicious | Changes to `EnableLUA`, `ConsentPromptBehaviorAdmin`, `PromptOnSecureDesktop`, `DisableTaskMgr`, `DisableRegistryTools`, `DisableCMD`, `DisableAntiSpyware`, or `EnableInstallerDetection`. |
| `RULE-SP-002` | Security Policy Key Value Changed | Security-policy modification | Medium | Potentially suspicious | Any other change under a `SecurityPolicy` key. |
| `RULE-ST-001` | Security Tool Protection Setting Changed | Security-tool configuration tampering | High | Potentially suspicious | Changes to Defender protection flags (`DisableRealtimeMonitoring`, `DisableAntiSpyware`, `DisableBehaviorMonitoring`, etc.) or exclusions path. |
| `RULE-ST-002` | Security Tool Configuration Key Changed | Security-tool configuration tampering | Medium | Potentially suspicious | Any other change under a `SecurityTool` / Defender / Security Center key. |
| `RULE-FW-001` | Firewall Protection Disabled or Alerts Suppressed | Firewall configuration tampering | High | Potentially suspicious | `EnableFirewall` set to `0` or deleted, or `DisableNotifications` set to `1`. |
| `RULE-FW-002` | Firewall Profile Setting Changed | Firewall configuration tampering | Medium | Potentially suspicious | Any other change under a `Firewall` / `FirewallPolicy` key. |
| `RULE-SH-001` | Critical Windows Shell/Winlogon Value Changed | Unexpected shell configuration | High | Potentially suspicious | Changes to `Shell`, `Userinit`, `AppInit_DLLs`, or `Taskman`. |
| `RULE-SH-002` | Shell Configuration Key Changed | Unexpected shell configuration | Low | Observed | Any other change under a `Shell` / `Winlogon` key. |
| `RULE-PR-001` | Privilege/Credential Policy Setting Changed | Privilege-related configuration change | High | Potentially suspicious | Changes to `UseLogonCredential`, `AlwaysInstallElevated`, `RunAsPPL`, `FilterAdministratorToken`, `LsaCfgFlags`, `RestrictAnonymous`, or `LimitBlankPasswordUse`. |
| `RULE-PR-002` | Privilege Monitoring Key Changed | Privilege-related configuration change | Medium | Potentially suspicious | Any other change under a `Privilege` / `WDigest` / `Lsa` / `Policies\Installer` key. |
| `RULE-UN-001` | Registry Value Data Type Changed | Unexpected registry configuration | Medium | Potentially suspicious | Existing registry value changed data type (e.g., `REG_SZ` → `REG_DWORD`). |
| `RULE-UN-002` | Unclassified Registry Change Observed | Unexpected registry configuration | Informational | Observed | Fallback when no other rule matches (keeps benign changes distinguishable from suspicious indicators). |

Multiple rules can match a single change record (for example, adding a PowerShell-in-Temp autorun triggers `RULE-AR-001`, `RULE-AR-002`, and `RULE-AR-003`). All matched findings are logged and included in reports; the alert uses the highest-severity finding as its primary classification.
