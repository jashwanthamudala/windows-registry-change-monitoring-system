# Windows Registry Change Monitoring System

A beginner-friendly, **read-only**, defensive cybersecurity toolkit written in Python that watches selected Windows Registry locations, detects unexpected changes, flags potentially suspicious indicators, logs evidence, and generates consolidated security reports.

> **Safety first:** This tool **never writes to, creates, or deletes** anything in the Windows Registry, and it does **not** require Administrator privileges. It uses Python's standard library only — no external packages, no cloud services, no paid APIs, and no AI models required.

---

## Table of Contents

1. [What Is This Project? (Plain-English Overview)](#1-what-is-this-project-plain-english-overview)
2. [Why Does It Matter?](#2-why-does-it-matter)
3. [Key Features](#3-key-features)
4. [Where to Start (Quick Start for Beginners)](#4-where-to-start-quick-start-for-beginners)
5. [All Commands — How to Run & Stop](#5-all-commands--how-to-run--stop)
6. [How the System Works](#6-how-the-system-works)
7. [Project Structure & What Every File Does](#7-project-structure--what-every-file-does)
8. [Understanding the Generated Output Files](#8-understanding-the-generated-output-files)
9. [Configuration Guide (`config.json`)](#9-configuration-guide-configjson)
10. [Detection Rules Summary](#10-detection-rules-summary)
11. [Security Policy & Safety Guarantees](#11-security-policy--safety-guarantees)
12. [Error Handling & Troubleshooting](#12-error-handling--troubleshooting)
13. [Known Limitations](#13-known-limitations)
14. [Future Enhancements](#14-future-enhancements)
15. [Automated Testing](#15-automated-testing)
16. [Additional Documentation](#16-additional-documentation)
17. [Project Screenshots](#17-project-screenshots)

---

## 1. What Is This Project? (Plain-English Overview)

The **Windows Registry** is like the central settings database of Windows. It stores startup programs, security settings, firewall options, and application preferences.

This project takes a **trusted "before" snapshot** (called a **baseline**) of approved registry keys. Later, whenever you run an integrity check or monitoring session, it takes a new snapshot, compares the two, and tells you:

- **What changed** — values that were **added**, **modified** (data or data type), or **deleted**.
- **Whether it looks risky** — evaluated using clear, explainable defensive rules (never guessing with a black box).
- **Whether the overall registry state matches your baseline** — verified with a deterministic **SHA-256** checksum.
- **What could not be read** — missing or access-denied keys are reported honestly as errors, **never** mislabeled as deleted values.

You can try the entire system safely using the built-in **synthetic demo mode**, which uses fake in-memory records and never touches your real registry.

---

## 2. Why Does It Matter?

In real-world defensive security (blue teaming), unauthorized registry changes can be an early sign of:

- Malware or unwanted software adding itself to startup (`Run` / `RunOnce` keys)
- Security policy weakening (such as UAC changes)
- Tampering with antivirus or endpoint security settings
- Firewall profile changes or disabling
- Unexpected Windows shell (`Winlogon`) modifications
- Privilege- or credential-related setting changes
- Unauthorized system or application configuration edits

> **Important disclaimer:** A registry change or rule match is a **potential indicator for review**, not proof of malware. Legitimate software updates and administrators also modify registry keys.

---

## 3. Key Features

- **100% Read-Only & Least-Privilege**: Opens registry keys exclusively with `winreg.KEY_READ`; no registry-write APIs exist anywhere in `src/`.
- **Zero Third-Party Dependencies**: Built entirely with Python standard-library modules (`winreg`, `json`, `hashlib`, `logging`, `argparse`, `csv`, `unittest`, etc.).
- **Multi-Type Value Support**: Preserves and compares `REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`, `REG_QWORD`, `REG_MULTI_SZ`, `REG_BINARY` (normalized as deterministic lowercase hex), `REG_NONE`, and unknown types (`REG_UNKNOWN_<id>`).
- **Protected Trusted Baselines**: Refuses to overwrite an existing baseline unless you explicitly run `baseline --update`. Keeps the trusted baseline separate from the `previous_snapshot.json` tracking file.
- **Duplicate Alert Suppression**: Suppresses repeated identical observations on the same value while preserving genuinely distinct transitions (e.g., `v1 → v2` followed by `v2 → v3`, or `A → B → A → B`).
- **Transparent Rule Engine**: 16 named defensive rules across 7 categories plus 1 informational fallback rule (`RULE-UN-002`).
- **Deterministic Integrity Checks**: Canonicalizes snapshots (ignoring timestamps and dictionary ordering) before computing SHA-256 digests.
- **Consolidated Reporting**: Prints a readable console summary and saves **JSON**, **TXT**, and **CSV** reports under `reports/`.
- **Safe Synthetic Demo**: Showcases every detection category, duplicate suppression, access-denied handling, and reporting without touching the real Windows Registry.

---

## 4. Where to Start (Quick Start for Beginners)

### Requirements

- **Operating System**: Windows 10 or Windows 11 (required for live `winreg` reading; synthetic demo & unit tests use no live registry calls)
- **Python**: Version **3.11 or newer** (verified on Python **3.13.14**)
- **Permissions**: Standard user account (**Administrator is NOT required**)

### Step 1 — Get the project

```powershell
git clone <your-repo-url>
cd Wind_Registry_Monitoring
```

### Step 2 — Check your Python command

```powershell
python --version
```

> **Tip for Windows users:** If `python --version` fails or opens the Microsoft Store, check `python3.13 --version` (or `py --version`). Use whichever command prints Python 3.11+ in all commands below.

No `pip install` step is needed because this project uses only Python's built-in standard library.

### Step 3 — Run the safe demo first (recommended!)

This runs in under a second, does **not** touch your real Windows Registry, and shows you everything the tool can do:

```powershell
python main.py demo
```

*(Or `python3.13 main.py demo` if that is your Python command.)*

You will see alerts printed in the terminal, duplicate suppression confirmation, an integrity summary, and paths to the newly created JSON, TXT, and CSV reports inside `reports/`.

### Step 4 — Try it on your real Windows Registry (read-only)

```powershell
# 1. Capture your trusted baseline (only reads approved keys)
python main.py baseline

# 2. Check current state against that baseline
python main.py integrity

# 3. Monitor for 5 polling cycles (every 2 seconds)
python main.py monitor --cycles 5 --interval 2

# 4. Generate consolidated JSON, TXT, and CSV reports
python main.py report
```

---

## 5. All Commands — How to Run & Stop

Always run commands through **`main.py`** from inside the project root folder.

| Goal | Command | Stops Automatically? |
| --- | --- | --- |
| View all CLI options | `python main.py --help` | Yes |
| Run safe synthetic demo | `python main.py demo` | Yes |
| Run demo without saving report files | `python main.py demo --no-report` | Yes |
| Capture initial trusted baseline | `python main.py baseline` | Yes |
| Replace an existing trusted baseline | `python main.py baseline --update` | Yes |
| Run a single read-only integrity check | `python main.py integrity` | Yes |
| Generate JSON, TXT, and CSV reports | `python main.py report` | Yes |
| Monitor for default bounded cycles (`3`) | `python main.py monitor` | Yes |
| Monitor for custom cycles & interval | `python main.py monitor --cycles 5 --interval 2.0` | Yes |
| Monitor continuously until stopped | `python main.py monitor --continuous --interval 5.0` | **No — press `Ctrl + C`** |
| Monitor without saving report files | `python main.py monitor --cycles 3 --no-report` | Yes |
| Use a custom config file | `python main.py --config path\to\custom.json integrity` | Yes |
| Run the automated test suite | `python -m unittest discover -s tests -v` | Yes |

### How to Stop Execution

- **Continuous monitoring (`--continuous`)**: Press **`Ctrl + C`** in the terminal. The tool catches `KeyboardInterrupt`, stops cleanly, runs a final integrity check against the trusted baseline, closes log files, prints the session summary, and writes reports.
- **All other commands** (`demo`, `baseline`, `integrity`, `report`, and `monitor` without `--continuous`): Stop **automatically** once finished. Default `monitor` runs only **3 cycles** so it will never get stuck in an accidental infinite loop.

---

## 6. How the System Works

```mermaid
flowchart LR
    CFG["config.json"] --> CM["config_manager.py"]
    CM --> RC["registry_collector.py\n(Read-only KEY_READ)"]
    RC --> BM["baseline_manager.py\n(Trusted baseline vs\nprevious snapshot)"]
    BM --> CD["change_detector.py\n(Added / Modified / Deleted)"]
    CD --> RE["rule_engine.py\n(Heuristic Rules)"]
    CD --> IC["integrity_checker.py\n(SHA-256 + Status)"]
    RE --> AM["alert_manager.py\n(Dedup + Console Alerts)"]
    AM --> LG["logger.py\n(JSONL / App / Error Logs)"]
    IC --> RG["report_generator.py\n(Console / JSON / TXT / CSV)"]
    AM --> RG
```

### Three Snapshots Are Kept Strictly Separate

1. **Trusted Baseline (`data/baselines/trusted_baseline.json`)** — Your approved "known-good" snapshot. Normal monitoring **never** modifies it.
2. **Previous Monitoring Snapshot (`data/snapshots/previous_snapshot.json`)** — Tracks the last successfully collected state of each key across polling cycles so transient read errors don't hide real changes later.
3. **Current Snapshot (in memory)** — Collected fresh on each polling cycle or integrity check.

### Important Safety Rule During Comparison

If a key returns `missing`, `access_denied`, or `error` on a cycle, the change detector **skips** that key instead of treating its values as deleted. At the end of the session, the integrity checker reports **`Verification incomplete`** (or **`Changes detected`** with an explicit incompleteness note) — never a misleading **`No detected changes`**.

---

## 7. Project Structure & What Every File Does

```text
Wind_Registry_Monitoring/
├── main.py                  # Entry point — run all CLI commands through this file
├── config.json              # Central configuration (monitored keys, intervals, paths)
├── requirements.txt         # Notes stdlib-only setup (no pip installs required)
├── README.md                # This guide
├── .gitignore               # Ignores __pycache__ and generated runtime logs/reports
├── src/
│   ├── __init__.py          # Package marker and version
│   ├── models.py            # Shared data structures (snapshots, changes, findings, alerts, reports)
│   ├── config_manager.py    # Loads and validates config.json before anything runs
│   ├── registry_collector.py# Strictly read-only winreg collector and data-type normalizer
│   ├── baseline_manager.py  # Atomic JSON save/load, schema validation, overwrite protection
│   ├── change_detector.py   # Pure snapshot diff engine (works with live or synthetic data)
│   ├── rule_engine.py       # Transparent, deterministic defensive detection rules
│   ├── alert_manager.py     # Alert creation, console output, and duplicate suppression
│   ├── integrity_checker.py # Canonical SHA-256 checksums and baseline comparison
│   ├── report_generator.py  # Builds console summary, JSON, TXT, and CSV reports
│   ├── logger.py            # Structured JSONL logs, app logs, and dedicated error logs
│   └── monitor.py           # Polling loop, cycle control, graceful Ctrl+C handling
├── demo/
│   ├── __init__.py
│   └── synthetic_data.py    # Safe fake snapshots for `python main.py demo`
├── tests/                   # 49 automated unittest cases covering every module
│   ├── test_config.py
│   ├── test_collector.py
│   ├── test_baseline.py
│   ├── test_change_detector.py
│   ├── test_rules.py
│   ├── test_integrity.py
│   ├── test_monitor.py
│   ├── test_reporting.py
│   └── test_integration.py
├── data/
│   ├── baselines/           # Saved trusted baseline JSON (created by `baseline`)
│   └── snapshots/           # Saved previous monitoring snapshot JSON
├── logs/                    # Structured JSONL, application, and error logs
├── reports/                 # Generated JSON, TXT, and CSV security reports
└── docs/
    ├── architecture.md      # Detailed module design, diagrams, and algorithms
    ├── demonstration.md     # Step-by-step walkthrough of `main.py demo`
    ├── rules.md             # Full reference table of all 17 detection rules
    ├── security.md          # Read-only policy, prohibited actions, and safeguards
    └── testing.md           # Automated and live read-only test results
```

---

## 8. Understanding the Generated Output Files

| Folder / File | What It Contains |
| --- | --- |
| `data/baselines/trusted_baseline.json` | Your approved baseline snapshot (keys, value names, data, registry types, encodings, timestamps). |
| `data/snapshots/previous_snapshot.json` | The latest good monitoring snapshot used between polling cycles. |
| `logs/registry_events.jsonl` | Structured one-JSON-object-per-line audit log containing operational events, changes, findings, alerts, errors, and session summaries (`demo_events.jsonl` for demo). |
| `logs/application.log` | Human-readable operational log (`demo_application.log` for demo). |
| `logs/errors.log` | Collection failures and operational errors kept strictly separate from security findings (`demo_errors.log` for demo). |
| `reports/registry_report_<session>.json` | Complete machine-readable report with metrics, severity counts, changes, findings, integrity hashes, errors, and recommendations. |
| `reports/registry_report_<session>.txt` | Easy-to-read consolidated security report for human review or documentation. |
| `reports/registry_changes_<session>.csv` | Spreadsheet-friendly table of every detected registry value change. |

> **Note:** On GitHub, `.gitignore` excludes generated runtime files (`data/baselines/*.json`, `data/snapshots/*.json`, `logs/*`, `reports/*`) so your personal computer's registry entries are **not** accidentally uploaded publicly.

---

## 9. Configuration Guide (`config.json`)

You can customize what gets monitored by editing [`config.json`](config.json) — no source code changes needed:

- **`monitoring.polling_interval_seconds`**: Seconds to wait between polling cycles (must be `> 0`, default `2.0`).
- **`monitoring.default_cycles`**: Default number of cycles when running `monitor` without flags (default `3`).
- **`monitoring.continuous_default`**: Set to `false` by default to prevent accidental infinite loops.
- **`paths`**: Where baselines, snapshots, logs, and reports are stored (relative to the project folder by default).
- **`logging`**: Log verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`), console alert toggle, and log filenames.
- **`alerting.enable_duplicate_suppression`**: `true` by default; prevents repeated identical alerts on the same value.
- **`alerting.minimum_console_severity`**: Minimum severity printed to the console (`Informational`, `Low`, `Medium`, or `High`).
- **`reporting`**: Enable or disable `generate_json`, `generate_text`, and `generate_csv`.
- **`targets`**: List of approved registry locations (`hive`, `key_path`, `category`, `enabled`, `description`).
  - Supported hives: `HKEY_CURRENT_USER` (`HKCU`), `HKEY_LOCAL_MACHINE` (`HKLM`), `HKEY_USERS` (`HKU`), `HKEY_CLASSES_ROOT` (`HKCR`), `HKEY_CURRENT_CONFIG` (`HKCC`).
  - Default enabled targets cover `Run` / `RunOnce` autorun keys (`HKCU` and `HKLM`), `Winlogon` shell settings, `Policies\System`, Windows Firewall `StandardProfile`, and `Windows Defender` policies (`WDigest` is included as a disabled example).

---

## 10. Detection Rules Summary

Every detected change is evaluated against transparent, rule-based checks in `src/rule_engine.py`:

| Category | Example Triggers | Severity Range |
| --- | --- | --- |
| **Autorun persistence** | New/modified/removed `Run`/`RunOnce` entries; temp/user-writable paths; script hosts (`powershell`, `cmd /c`, `mshta`, `rundll32`, `-EncodedCommand`, etc.) | Low – High |
| **Security-policy modification** | Changes to `EnableLUA`, `ConsentPromptBehaviorAdmin`, `DisableTaskMgr`, `DisableRegistryTools`, or `Policies\System` | Medium – High |
| **Security-tool configuration tampering** | Changes to Defender flags (`DisableRealtimeMonitoring`, `DisableAntiSpyware`, exclusions, etc.) | Medium – High |
| **Firewall configuration tampering** | `EnableFirewall` set to `0` or deleted; `DisableNotifications` set to `1`; other `FirewallPolicy` changes | Medium – High |
| **Unexpected shell configuration** | Changes to `Shell`, `Userinit`, `AppInit_DLLs`, `Taskman`, or other `Winlogon` values | Low – High |
| **Privilege-related configuration** | Changes to `UseLogonCredential`, `AlwaysInstallElevated`, `RunAsPPL`, `LsaCfgFlags`, etc. | Medium – High |
| **Unexpected registry configuration** | Registry data-type swaps (e.g., `REG_SZ` → `REG_DWORD`) or benign fallback observation | Informational – Medium |

Multiple rules can match the same change (all findings are logged; the console alert displays the highest-severity rule). See **[docs/rules.md](docs/rules.md)** for the full 17-rule catalog.

---

## 11. Security Policy & Safety Guarantees

This toolkit follows a strict **defensive, read-only, least-privilege** security policy:

- **Read-only registry access**: Calls `winreg.OpenKey(hive_handle, key_path, 0, winreg.KEY_READ)` exclusively.
- **No write operations**: Forbidden APIs (`SetValue`, `SetValueEx`, `DeleteValue`, `CreateKey`, `DeleteKey`, `KEY_WRITE`, `KEY_SET_VALUE`, `KEY_ALL_ACCESS`) are completely absent from `src/` — enforced by an automated static scan test (`tests/test_collector.py`).
- **No elevation requests**: Never asks for Administrator privileges or triggers UAC prompts.
- **No offensive functionality**: Contains no malware, persistence mechanisms, evasion, firewall/AV tampering, or destructive commands.
- **Local-only operation**: All artifacts stay inside the project folder; no network traffic, cloud APIs, or telemetry.
- **Safe defaults**:
  - `monitor` defaults to 3 bounded cycles (not an infinite loop).
  - Existing trusted baselines cannot be overwritten without explicit `--update`.
  - Newly observed autorun entries are labeled *Potentially suspicious* (requiring verification), never *confirmed malware*.
  - Real system safety is preserved during demos and tests using synthetic data and mocks.

See **[docs/security.md](docs/security.md)** for the complete policy.

---

## 12. Error Handling & Troubleshooting

| Problem / Message | Cause & Fix |
| --- | --- |
| `'demo' is not recognized as the name of a cmdlet` | `demo` is an argument to `main.py`, not a standalone command. Run `python main.py demo` (or `python3.13 main.py demo`). |
| `'python' failed to run` or opens Microsoft Store | On Windows with the Microsoft Store alias, run `python3.13` instead of `python` (or disable the Store alias / add Python to `PATH`). |
| `Trusted baseline already exists` | Safety protection against accidental overwrite. Run `python main.py baseline --update` only if you intentionally want to replace your baseline. |
| `Baseline unavailable or invalid` | No baseline has been captured yet (or the JSON file is corrupted). Run `python main.py baseline` first. |
| `access_denied` or `Verification incomplete` | A protected key denied read access to your standard user account. This is expected in least-privilege mode and is **not** counted as deleted values. |
| `missing` key status | A configured registry path does not currently exist on this machine (common for optional policy keys). |
| `Configuration error: ...` | `config.json` has invalid JSON, an unsupported hive, a duplicate target, or a bad interval/cycle value. Check the error message and fix `config.json`. |
| Monitoring seems stuck running | If you used `--continuous`, press **`Ctrl + C`** to stop gracefully and save reports. |

---

## 13. Known Limitations

- **Polling window gap**: Because monitoring is polling-based, a registry value created and deleted/reverted *between* two polling cycles can be missed.
- **Least-privilege visibility**: Standard-user read permissions cannot inspect protected keys such as `HKLM\SECURITY`.
- **Heuristic analysis only**: Rule matches highlight *potentially suspicious* indicators for human review; they cannot confirm malware on their own.
- **Non-recursive scope**: Only the exact key paths enabled in `config.json` are scanned; subkeys are not automatically walked unless explicitly configured.
- **Binary representation**: `REG_BINARY` data is encoded as deterministic lowercase hex for reliable comparison rather than semantically decoded.
- **No built-in remote alerting**: Console, log files, and local reports are supported; email, webhook, and SIEM forwarding are not included.
- **Windows-only live collection**: Live `winreg` collection requires Windows; synthetic demo and unit tests work with mocks/in-memory snapshots.

---

## 14. Future Enhancements

Potential future improvements (not yet implemented):

- **Event-driven monitoring** using read-only Windows APIs (`RegNotifyChangeKeyValue`) or Sysmon Event ID 12/13/14 correlation to eliminate polling gaps.
- **Optional recursive subkey scanning** configurable per target in `config.json`.
- **Externalized detection rules** (load custom rules from JSON/YAML without modifying Python code).
- **HTML security dashboard report** with interactive filtering and charts.
- **Windows Task Scheduler template** for automated read-only periodic integrity checks.
- **Signed/tamper-evident baseline manifests** to detect unauthorized edits to `trusted_baseline.json` itself.
- **Optional alert integrations** (SMTP email, Slack/Teams webhooks, or SIEM syslog forwarding).
- **Live process correlation** (linking detected changes with Windows Security/Sysmon audit events where authorized).

---

## 15. Automated Testing

Run the full built-in `unittest` suite (no extra packages needed):

```powershell
python -m unittest discover -s tests -v
```

### Verified Results

- **Automated tests**: **49 passed, 0 failed, 0 skipped** (~0.38s), covering config validation, read-only collection & static write-API ban, baseline protection, change detection, all 7 rule categories, SHA-256 integrity checks, duplicate suppression, polling recovery, `KeyboardInterrupt` shutdown, logging/reporting, and end-to-end integration.
- **Synthetic demo (`main.py demo`)**: Passed — verified added/modified/deleted detection, distinct `v1 → v2` & `v2 → v3` tracking, duplicate suppression, skipped `access_denied` key without fake deletion, and JSON/TXT/CSV report generation.
- **Live read-only Windows check** (via temporary config copy): `baseline`, `integrity`, `monitor --cycles 2 --interval 0.2`, and `report` all succeeded with **8/8** enabled keys collected read-only and zero registry writes or admin prompts.

> **Note:** Real Windows Registry mutations were intentionally **not** performed during testing to uphold the project's safety policy. See **[docs/testing.md](docs/testing.md)** for full details.

---

## 16. Additional Documentation

- **[docs/architecture.md](docs/architecture.md)** — Module dependency diagram, data models, snapshot recovery, and duplicate-suppression logic.
- **[docs/demonstration.md](docs/demonstration.md)** — Complete walkthrough and sample output of `main.py demo`.
- **[docs/rules.md](docs/rules.md)** — Full catalog of all 17 detection rules (`RULE-AR-001` through `RULE-UN-002`).
- **[docs/security.md](docs/security.md)** — Security policy, prohibited actions, and error-handling guarantees.
- **[docs/testing.md](docs/testing.md)** — Detailed test coverage, live read-only verification notes, and out-of-scope scenarios.

---

## 17. Project Screenshots

### 1. Integrity Verification
Verifies the trusted registry baseline and identifies changes.

![Integrity Verification](docs/screenshots/01-integrity-verification.png)

### 2. Synthetic Detection
Demonstrates registry change detection using synthetic data.

![Synthetic Detection](docs/screenshots/02-synthetic-detection.png)

### 3. High-Severity Detection
Demonstrates detection of a simulated high-severity registry change.

![High-Severity Detection](docs/screenshots/03-high-severity-detection.png)

### 4. Demo Summary
Displays the overall synthetic demonstration results.

![Demo Summary](docs/screenshots/04-demo-summary.png)

---

## Disclaimer

This project is intended solely for **educational, authorized defensive monitoring, and endpoint-integrity verification** on systems you own or have explicit permission to inspect. Do not commit generated snapshots, logs, or reports from your personal computer to a public GitHub repository (`.gitignore` already excludes them by default).

---