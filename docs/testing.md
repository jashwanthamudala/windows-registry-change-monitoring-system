# Testing Documentation

## Environment

- **Operating System**: Windows
- **Python**: Python 3.13.14 (invoked via `python3.13` Microsoft Store alias)
- **Test Runner**: Built-in `unittest`

## Automated Test Command

```powershell
python3.13 -m unittest discover -s tests -v
```

## Automated Test Results

Actual executed result after final edits:

- **Total tests executed**: 49
- **Passed**: 49
- **Failed**: 0
- **Skipped**: 0
- **Duration**: ~0.38s

### Coverage Breakdown

| Test File | Scope | Tests | Status |
| --- | --- | --- | --- |
| `tests/test_config.py` | Valid config, hive normalization, missing file, bad JSON, unsupported hive, invalid interval, missing required field, duplicate target, invalid severity | 8 | Passed |
| `tests/test_collector.py` | Multi-type normalization (`REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, `REG_DWORD`, `REG_MULTI_SZ`, `REG_QWORD`, unknown), empty key, missing key, access denied, runtime error, `winreg.KEY_READ`-only verification, deterministic binary hex, disabled targets, static source scan for zero write APIs | 9 | Passed |
| `tests/test_baseline.py` | Roundtrip save/load, accidental overwrite protection, explicit overwrite, missing baseline, corrupted JSON, invalid schema, separation of `previous_snapshot` and trusted baseline | 7 | Passed |
| `tests/test_change_detector.py` | Added/modified/deleted, empty snapshots, data-type swap, binary changes, ordering independence, non-`ok` keys never classified as deletions | 5 | Passed |
| `tests/test_rules.py` | Multi-rule suspicious autorun, normal autorun addition, UAC policy change, Defender tampering, firewall disable, Winlogon `Shell` change, WDigest privilege change, benign informational change | 8 | Passed |
| `tests/test_integrity.py` | Timestamp/order-independent SHA-256 hashing, matching baseline, mismatched baseline, missing/invalid baseline, incomplete verification status | 5 | Passed |
| `tests/test_monitor.py` | Duplicate suppression (`A→B`, replay `A→B`, distinct `B→C`), 4-cycle polling transitions with access-denied recovery & baseline immutability, graceful `KeyboardInterrupt` shutdown | 3 | Passed |
| `tests/test_reporting.py` | JSON/TXT/CSV report generation & metric accuracy, structured JSONL class separation & error log | 2 | Passed |
| `tests/test_integration.py` | Full synthetic demo workflow (`LegacyUpdater` v1→v2 & v2→v3, no fake delete on denied key, duplicate suppression, valid report files), CLI demo & missing config exit code | 2 | Passed |

## Live Read-Only Windows Registry Verification

Executed safely against a temporary config copy (leaving project `data/baselines/` clean for the user):

- `main.py baseline`: Collected **8/8** enabled live targets read-only (`ok=8, missing=0, access_denied=0, error=0`).
- `main.py integrity`: Reported `No detected changes` with matching SHA-256 hash `4af727f42f2f92cf648e1c8418637b491d332e2377be6968af8271303851731d`.
- `main.py monitor --cycles 2 --interval 0.2`: Completed 2 polling cycles, 0 false changes, `No detected changes`, generated JSON/TXT/CSV reports.
- `main.py report`: Completed single read-only verification and generated JSON/TXT/CSV reports.

## Untested / Out-of-Scope Scenarios

- Live mutation of real Windows Registry entries (intentionally prohibited by safety rules; tested using mocks and synthetic snapshots instead).
- Live inspection of keys requiring administrator privileges (e.g., `HKLM\SECURITY`), as the tool operates in least-privilege mode.
- Long-duration (multi-hour) continuous polling soak test.
