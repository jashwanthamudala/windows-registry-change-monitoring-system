# Security and Safety Documentation

## Read-Only, Least-Privilege Guarantee

This toolkit is designed exclusively for defensive monitoring on personal or authorized Windows endpoints:

- **Only read-only access is used**: `winreg.OpenKey(hive_handle, key_path, 0, winreg.KEY_READ)`.
- **No registry-writing APIs exist**: The codebase does not call `SetValue`, `SetValueEx`, `DeleteValue`, `CreateKey`, `DeleteKey`, or request `KEY_WRITE`, `KEY_SET_VALUE`, or `KEY_ALL_ACCESS`.
- **Automated static guard**: `tests/test_collector.py::test_source_tree_contains_no_registry_write_calls` scans every `.py` file under `src/` to verify these forbidden tokens do not appear in executable code.
- **No privilege escalation**: The application never requests elevation or UAC prompts.

## Prohibited Operations

The project does not implement or execute:

- Registry creation, modification, or deletion.
- Real startup-entry creation or persistence mechanisms.
- Antivirus, Defender, or firewall tampering.
- Security-policy weakening.
- Malware, ransomware, or destructive commands.
- External network exfiltration or cloud telemetry.

## False-Positive and False-Negative Safeguards

| Scenario | Safe Behavior |
| --- | --- |
| Key does not exist (`FileNotFoundError`) | Classified as `missing`; never treated as deleted values. |
| Access denied (`PermissionError`) | Classified as `access_denied`; never treated as deleted values; integrity marked `Verification incomplete`. |
| Unexpected OS or runtime error | Classified as `error`; logged to `errors.log` and `record_class="error"` in JSONL. |
| Corrupted or missing baseline | Raises explicit error or returns `Baseline unavailable or invalid`. |
| Accidental baseline overwrite | Blocked by `BaselineExistsError` unless user explicitly runs `baseline --update`. |
| Benign new autorun or app setting | Never automatically labeled confirmed malware; benign unmatched changes receive `Informational` / `Observed`. |
| Logging I/O failure | Caught internally and appended to `logging_errors` without crashing monitoring or emitting fake alerts. |
| Default CLI `monitor` invocation | Uses bounded `default_cycles` (3) so monitoring never enters an unintended infinite loop. |

## Artifact Containment

All generated baselines, previous snapshots, logs, and reports stay inside the project directory (`data/`, `logs/`, `reports/`) by default.

## Limitations

1. Polling-based collection can miss transient registry changes that occur and revert between cycles.
2. Standard-user read-only permissions cannot inspect protected keys (e.g., `HKLM\SECURITY`).
3. Heuristic rule matches identify *potentially suspicious* indicators requiring analyst review; they are not proof of compromise.
4. Subkeys are not recursively enumerated unless explicitly listed in `config.json`.
5. No live alerting transport (email, SIEM, webhook) is enabled by default.
