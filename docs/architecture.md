# Architecture Documentation

## Design Principles

1. **Least privilege and read-only safety**: Registry access is isolated inside `src/registry_collector.py` using `winreg.KEY_READ` only.
2. **Separation of concerns**: Pure logic modules (`change_detector.py`, `rule_engine.py`, `integrity_checker.py`) have zero live-registry dependencies so they can be verified deterministically with synthetic data.
3. **No circular imports**: All modules depend strictly downward on `src/models.py` and stdlib types.
4. **State separation**:
   - **Trusted baseline** (`data/baselines/trusted_baseline.json`): Immutable during normal monitoring; modified only via `baseline --update`.
   - **Previous monitoring snapshot** (`data/snapshots/previous_snapshot.json`): Tracks the last good per-key state across cycles.
   - **Current monitoring snapshot**: Ephemeral point-in-time snapshot collected per cycle.

## Module Dependency Flow

```mermaid
flowchart TD
    CLI["main.py (CLI)"] --> CFG["config_manager.py"]
    CLI --> DEMO["demo/synthetic_data.py"]
    CLI --> MON["monitor.py"]
    CLI --> COL["registry_collector.py"]
    CLI --> BASE["baseline_manager.py"]
    CLI --> INT["integrity_checker.py"]
    CLI --> REP["report_generator.py"]

    MON --> COL
    MON --> BASE
    MON --> DIFF["change_detector.py"]
    MON --> RULE["rule_engine.py"]
    MON --> ALT["alert_manager.py"]
    MON --> INT
    MON --> LOG["logger.py"]

    DEMO --> DIFF
    DEMO --> RULE
    DEMO --> ALT
    DEMO --> INT
    DEMO --> LOG
    DEMO --> REP

    ALT --> LOG
    INT --> DIFF
    INT --> BASE

    CFG --> MOD["models.py"]
    COL --> MOD
    BASE --> MOD
    DIFF --> MOD
    RULE --> MOD
    ALT --> MOD
    INT --> MOD
    REP --> MOD
    LOG --> MOD
```

## Core Data Models (`src/models.py`)

| Model | Purpose |
| --- | --- |
| `MonitoringTarget` | Validated hive, key path, category, enabled flag, description. |
| `RegistryValue` | Value name, JSON-safe normalized data, canonical type name (`REG_SZ`, `REG_DWORD`, `REG_BINARY`, etc.), numeric `raw_type_id`, and `encoding` (`plain`, `hex`, `list`, `repr`). |
| `KeyCollectionResult` | Collection outcome (`ok`, `missing`, `access_denied`, `error`), values dictionary, optional error message, UTC timestamp. |
| `RegistrySnapshot` | Versioned snapshot containing `created_at`, `source` (`live` or `synthetic`), `metadata`, and `keys` map keyed by `HIVE\Key\Path`. |
| `ChangeRecord` | Structured diff record (`added`, `modified`, `deleted`) including old/new values, old/new types, category, source, and detail strings. |
| `SuspiciousFinding` | Explainable rule evaluation result including `rule_id`, `rule_name`, `category`, `severity`, `evidence`, `reason`, `recommended_action`, and `status`. |
| `AlertRecord` | Timestamped alert with `alert_id`, SHA-256 transition `fingerprint`, value evidence, and primary rule metadata. |
| `IntegrityResult` | Outcome of baseline comparison with status enum, canonical SHA-256 hashes, hash match boolean, changes, coverage lists, and error notes. |
| `MonitoringSessionSummary` | Full consolidated session object consumed by console, JSON, text, and CSV reporters. |

## Snapshot Comparison & Recovery

During polling cycles:
- If Cycle `N` returns `access_denied`, `missing`, or `error` for key `K`, `change_detector.detect_changes()` skips `K` rather than emitting fake value deletions.
- `_merge_last_good_snapshot()` retains Cycle `N-1`'s last `ok` state for key `K` inside `previous_snapshot` so that when `K` becomes readable again on Cycle `N+1`, genuine changes since `N-1` are still caught.
- At session end, `verify_integrity_against_baseline()` inspects the actual **final** snapshot (`latest_snapshot`) against the unchanged trusted baseline so any unreadable key causes `Verification incomplete` (or a `Changes detected` result annotated as incomplete).

## Duplicate Suppression Algorithm (`src/alert_manager.py`)

For each `(hive, key_path.lower(), value_name)`, `AlertManager` tracks the SHA-256 fingerprint of:
`(hive, key_path.lower(), value_name, change_type, old_type, old_value, new_type, new_value, primary_rule_id)`.

- Consecutive identical observations (e.g., `A → B`, then `A → B`) → second alert suppressed, counter incremented.
- Distinct modifications (e.g., `A → B`, then `B → C`) → both emitted.
- Revert and reapply (e.g., `A → B`, then `B → A`, then `A → B`) → all three emitted because the intervening `B → A` changed the stored fingerprint.
