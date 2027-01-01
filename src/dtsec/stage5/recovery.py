"""Stage 5: Snapshot integrity verification, rollback, and dual-state consistency.

Note: Local SHA-256 digest checking verifies integrity against a separately
retained manifest digest. It does NOT provide tamper-proof storage, secure boot,
digital signatures, or cryptographic attestation.
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from dtsec.logging_utils import sha256_file, utc_now_iso


@dataclass
class SimulatedPlantState:
    version: int
    timestamp: str
    pump_status: dict[str, int]
    tank_levels_m: dict[str, float]
    valve_status: dict[str, int]


@dataclass
class SimulatedTwinState:
    version: int
    timestamp: str
    twin_config_hash: str
    estimated_pump_status: dict[str, int]
    estimated_tank_levels_m: dict[str, float]
    estimated_valve_status: dict[str, int]


@dataclass(frozen=True)
class RecoveryOutcome:
    trial_id: str
    case_name: str
    snapshot_id: str
    integrity_valid: bool
    digest_result: str
    rollback_operation: str
    recovery_status: str  # RESTORED | NO_ACTION_HEALTHY | FAIL_CLOSED_MANUAL_REQUIRED
    state_consistent: bool
    consistency_checks_passed: int
    consistency_checks_total: int
    recovery_duration_ms: float
    pre_state_summary: dict[str, Any]
    post_state_summary: dict[str, Any]
    note: str


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, indent=2).encode("utf-8")


def create_snapshot(
    snapshot_dir: Path,
    snapshot_id: str,
    plant: SimulatedPlantState,
    twin: SimulatedTwinState,
    manifest_dir: Path | None = None,
) -> tuple[Path, Path]:
    """Save last-known-good plant & twin JSON files plus a separate SHA-256 manifest."""
    snap_folder = snapshot_dir / snapshot_id
    snap_folder.mkdir(parents=True, exist_ok=True)
    plant_path = snap_folder / "plant_state.json"
    twin_path = snap_folder / "twin_state.json"

    plant_path.write_bytes(_canonical_json_bytes(asdict(plant)))
    twin_path.write_bytes(_canonical_json_bytes(asdict(twin)))

    manifest = {
        "snapshot_id": snapshot_id,
        "created_at_utc": utc_now_iso(),
        "hash_algorithm": "sha256",
        "scope_note": (
            "Integrity check against a separately retained digest only; "
            "not tamper-proof storage or cryptographic attestation."
        ),
        "files": {
            "plant_state.json": sha256_file(plant_path),
            "twin_state.json": sha256_file(twin_path),
        },
    }
    target_manifest_dir = manifest_dir or (snapshot_dir / "_manifests")
    target_manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = target_manifest_dir / f"{snapshot_id}.manifest.json"
    manifest_path.write_bytes(_canonical_json_bytes(manifest))
    return snap_folder, manifest_path


def check_dual_state_consistency(
    plant: SimulatedPlantState,
    twin: SimulatedTwinState,
    level_tol_m: float = 0.05,
) -> tuple[bool, int, int, list[str]]:
    """Run deterministic dual-state consistency checks between simulated plant and twin."""
    checks: list[tuple[str, bool]] = []
    checks.append(("pump_status_match", plant.pump_status == twin.estimated_pump_status))
    checks.append(("valve_status_match", plant.valve_status == twin.estimated_valve_status))
    level_keys_match = set(plant.tank_levels_m.keys()) == set(twin.estimated_tank_levels_m.keys())
    checks.append(("tank_keys_match", level_keys_match))
    if level_keys_match:
        for k in sorted(plant.tank_levels_m.keys()):
            diff = abs(plant.tank_levels_m[k] - twin.estimated_tank_levels_m[k])
            checks.append((f"tank_level_tol_{k}", diff <= level_tol_m))
    else:
        checks.append(("tank_level_tol_missing_keys", False))

    passed = sum(1 for _, ok in checks if ok)
    total = len(checks)
    failed = [name for name, ok in checks if not ok]
    return (passed == total), passed, total, failed


def verify_and_recover(
    *,
    trial_id: str,
    case_name: str,
    snapshot_dir: Path,
    manifest_path: Path,
    snapshot_id: str,
    current_plant: SimulatedPlantState,
    current_twin: SimulatedTwinState,
    level_tol_m: float = 0.05,
) -> RecoveryOutcome:
    """Verify snapshot integrity against separate manifest; restore or fail closed."""
    t0 = time.perf_counter()
    pre_ok, pre_p, pre_t, pre_failed = check_dual_state_consistency(
        current_plant, current_twin, level_tol_m=level_tol_m
    )
    pre_summary = {
        "plant_version": current_plant.version,
        "twin_version": current_twin.version,
        "twin_config_hash": current_twin.twin_config_hash,
        "consistent": pre_ok,
        "failed_checks": pre_failed,
    }

    snap_folder = snapshot_dir / snapshot_id
    if not manifest_path.is_file():
        return RecoveryOutcome(
            trial_id=trial_id,
            case_name=case_name,
            snapshot_id=snapshot_id,
            integrity_valid=False,
            digest_result="MISSING_MANIFEST",
            rollback_operation="SUSPENDED_FAIL_CLOSED",
            recovery_status="FAIL_CLOSED_MANUAL_REQUIRED",
            state_consistent=False,
            consistency_checks_passed=pre_p,
            consistency_checks_total=pre_t,
            recovery_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            pre_state_summary=pre_summary,
            post_state_summary=pre_summary,
            note="Trusted snapshot manifest missing; manual recovery required.",
        )

    if not snap_folder.is_dir():
        return RecoveryOutcome(
            trial_id=trial_id,
            case_name=case_name,
            snapshot_id=snapshot_id,
            integrity_valid=False,
            digest_result="MISSING_SNAPSHOT_DIR",
            rollback_operation="SUSPENDED_FAIL_CLOSED",
            recovery_status="FAIL_CLOSED_MANUAL_REQUIRED",
            state_consistent=False,
            consistency_checks_passed=pre_p,
            consistency_checks_total=pre_t,
            recovery_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            pre_state_summary=pre_summary,
            post_state_summary=pre_summary,
            note="Snapshot files missing; manual recovery required.",
        )

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_files: dict[str, str] = manifest.get("files", {})
    for fname, expected_hash in expected_files.items():
        fpath = snap_folder / fname
        if not fpath.is_file():
            return RecoveryOutcome(
                trial_id=trial_id,
                case_name=case_name,
                snapshot_id=snapshot_id,
                integrity_valid=False,
                digest_result=f"MISSING_FILE:{fname}",
                rollback_operation="SUSPENDED_FAIL_CLOSED",
                recovery_status="FAIL_CLOSED_MANUAL_REQUIRED",
                state_consistent=False,
                consistency_checks_passed=pre_p,
                consistency_checks_total=pre_t,
                recovery_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                pre_state_summary=pre_summary,
                post_state_summary=pre_summary,
                note=f"Snapshot file '{fname}' missing; failed closed.",
            )
        actual_hash = sha256_file(fpath)
        if actual_hash != expected_hash:
            return RecoveryOutcome(
                trial_id=trial_id,
                case_name=case_name,
                snapshot_id=snapshot_id,
                integrity_valid=False,
                digest_result=f"HASH_MISMATCH:{fname}",
                rollback_operation="SUSPENDED_FAIL_CLOSED",
                recovery_status="FAIL_CLOSED_MANUAL_REQUIRED",
                state_consistent=False,
                consistency_checks_passed=pre_p,
                consistency_checks_total=pre_t,
                recovery_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
                pre_state_summary=pre_summary,
                post_state_summary=pre_summary,
                note=f"SHA-256 mismatch on '{fname}'; refused restore and failed closed.",
            )

    # Snapshot digests match manifest
    restored_plant = SimulatedPlantState(
        **json.loads((snap_folder / "plant_state.json").read_text(encoding="utf-8"))
    )
    restored_twin = SimulatedTwinState(
        **json.loads((snap_folder / "twin_state.json").read_text(encoding="utf-8"))
    )

    if pre_ok and current_twin.twin_config_hash == restored_twin.twin_config_hash:
        return RecoveryOutcome(
            trial_id=trial_id,
            case_name=case_name,
            snapshot_id=snapshot_id,
            integrity_valid=True,
            digest_result="MATCH",
            rollback_operation="NONE_NEEDED",
            recovery_status="NO_ACTION_HEALTHY",
            state_consistent=True,
            consistency_checks_passed=pre_p,
            consistency_checks_total=pre_t,
            recovery_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
            pre_state_summary=pre_summary,
            post_state_summary=pre_summary,
            note="Snapshot verified and live simulated plant/twin state already consistent.",
        )

    post_ok, post_p, post_t, post_failed = check_dual_state_consistency(
        restored_plant, restored_twin, level_tol_m=level_tol_m
    )
    post_summary = {
        "plant_version": restored_plant.version,
        "twin_version": restored_twin.version,
        "twin_config_hash": restored_twin.twin_config_hash,
        "consistent": post_ok,
        "failed_checks": post_failed,
    }
    status = "RESTORED" if post_ok else "FAIL_CLOSED_MANUAL_REQUIRED"
    note = (
        "Valid snapshot restored and post-recovery dual-state consistency passed."
        if post_ok
        else "Snapshot matched manifest but plant/twin states inside snapshot are inconsistent; failed closed."
    )
    return RecoveryOutcome(
        trial_id=trial_id,
        case_name=case_name,
        snapshot_id=snapshot_id,
        integrity_valid=True,
        digest_result="MATCH",
        rollback_operation="RESTORE_FROM_SNAPSHOT" if post_ok else "ABORTED_INCONSISTENT_SNAPSHOT",
        recovery_status=status,
        state_consistent=post_ok,
        consistency_checks_passed=post_p,
        consistency_checks_total=post_t,
        recovery_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        pre_state_summary=pre_summary,
        post_state_summary=post_summary,
        note=note,
    )
