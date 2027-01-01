"""Unit tests for Stage 5 SHA-256 snapshot integrity, rollback, and fail-closed logic."""

from __future__ import annotations
from copy import deepcopy

import json

from dtsec.stage5.recovery import (
    SimulatedPlantState,
    SimulatedTwinState,
    create_snapshot,
    verify_and_recover,
)


def _baseline_states() -> tuple[SimulatedPlantState, SimulatedTwinState]:
    plant = SimulatedPlantState(
        version=1,
        timestamp="2026-01-01T00:00:00Z",
        pump_status={"PU1": 1, "PU2": 0},
        tank_levels_m={"T1": 3.20, "T2": 2.80},
        valve_status={"V2": 1},
    )
    twin = SimulatedTwinState(
        version=1,
        timestamp="2026-01-01T00:00:00Z",
        twin_config_hash="cfg-v1-sha256",
        estimated_pump_status={"PU1": 1, "PU2": 0},
        estimated_tank_levels_m={"T1": 3.21, "T2": 2.79},
        estimated_valve_status={"V2": 1},
    )
    return plant, twin


def test_valid_snapshot_restores_modified_twin(tmp_path) -> None:
    plant, twin = _baseline_states()
    snap_dir = tmp_path / "snaps"
    man_dir = tmp_path / "manifests"
    create_snapshot(snap_dir, "SNAP-01", plant, twin, manifest_dir=man_dir)

    tampered_twin = SimulatedTwinState(
        version=2,
        timestamp="2026-01-01T01:00:00Z",
        twin_config_hash="cfg-tampered",
        estimated_pump_status={"PU1": 0, "PU2": 1},
        estimated_tank_levels_m={"T1": 9.99, "T2": 2.79},
        estimated_valve_status={"V2": 1},
    )
    out = verify_and_recover(
        trial_id="T1",
        case_name="modified_twin_state",
        snapshot_dir=snap_dir,
        manifest_path=man_dir / "SNAP-01.manifest.json",
        snapshot_id="SNAP-01",
        current_plant=plant,
        current_twin=tampered_twin,
    )
    assert out.integrity_valid is True
    assert out.recovery_status == "RESTORED"
    assert out.state_consistent is True
    # Verify that the actual live plant was restored.
    assert plant.version == twin.version
    assert plant.pump_status == twin.estimated_pump_status
    assert plant.tank_levels_m == {
        "T1": 3.20,
        "T2": 2.80,
    }
    assert plant.valve_status == twin.estimated_valve_status

    # Verify that the actual live twin was restored.
    assert tampered_twin.version == twin.version
    assert tampered_twin.twin_config_hash == twin.twin_config_hash
    assert tampered_twin.estimated_pump_status == twin.estimated_pump_status
    assert tampered_twin.estimated_tank_levels_m == twin.estimated_tank_levels_m
    assert tampered_twin.estimated_valve_status == twin.estimated_valve_status

def test_tampered_snapshot_fails_closed(tmp_path) -> None:
    plant, twin = _baseline_states()
    snap_dir = tmp_path / "snaps"
    man_dir = tmp_path / "manifests"
    snap_folder, man_path = create_snapshot(snap_dir, "SNAP-02", plant, twin, manifest_dir=man_dir)
    # Tamper with backup file directly
    data = json.loads((snap_folder / "twin_state.json").read_text(encoding="utf-8"))
    data["estimated_tank_levels_m"]["T1"] = 0.01
    (snap_folder / "twin_state.json").write_text(json.dumps(data), encoding="utf-8")
    plant_before = deepcopy(plant)
    twin_before = deepcopy(twin)

    out = verify_and_recover(
        trial_id="T2",
        case_name="tampered_snapshot",
        snapshot_dir=snap_dir,
        manifest_path=man_path,
        snapshot_id="SNAP-02",
        current_plant=plant,
        current_twin=twin,
    )
    assert out.integrity_valid is False
    assert out.recovery_status == "FAIL_CLOSED_MANUAL_REQUIRED"
    assert "HASH_MISMATCH" in out.digest_result
    # Invalid backup must not modify live state.
    assert plant == plant_before
    assert twin == twin_before


def test_missing_manifest_fails_closed(tmp_path) -> None:
    plant, twin = _baseline_states()
    out = verify_and_recover(
        trial_id="T3",
        case_name="missing_manifest",
        snapshot_dir=tmp_path / "snaps",
        manifest_path=tmp_path / "missing.manifest.json",
        snapshot_id="SNAP-MISSING",
        current_plant=plant,
        current_twin=twin,
    )
    assert out.integrity_valid is False
    assert out.recovery_status == "FAIL_CLOSED_MANUAL_REQUIRED"
    assert out.digest_result == "MISSING_MANIFEST"


def test_inconsistent_snapshot_is_not_marked_recovered(tmp_path) -> None:
    plant, twin = _baseline_states()
    twin.estimated_tank_levels_m["T1"] = 9.0  # Inconsistent inside backup itself
    snap_dir = tmp_path / "snaps"
    man_dir = tmp_path / "manifests"
    _, man_path = create_snapshot(snap_dir, "SNAP-04", plant, twin, manifest_dir=man_dir)

    other_twin = SimulatedTwinState(**{**twin.__dict__, "twin_config_hash": "cfg-other"})
    plant_before = deepcopy(plant)
    twin_before = deepcopy(other_twin)
    out = verify_and_recover(
        trial_id="T4",
        case_name="inconsistent_snapshot",
        snapshot_dir=snap_dir,
        manifest_path=man_path,
        snapshot_id="SNAP-04",
        current_plant=plant,
        current_twin=other_twin,
    )
    assert out.integrity_valid is True
    assert out.recovery_status == "FAIL_CLOSED_MANUAL_REQUIRED"
    assert out.state_consistent is False
    # Inconsistent snapshot must leave the live state unchanged.
    assert plant == plant_before
    assert other_twin == twin_before
def test_valid_snapshot_restores_both_live_states_when_drifted(tmp_path) -> None:
    expected_plant, expected_twin = _baseline_states()

    snap_dir = tmp_path / "snaps"
    man_dir = tmp_path / "manifests"

    create_snapshot(
        snap_dir,
        "SNAP-05",
        expected_plant,
        expected_twin,
        manifest_dir=man_dir,
    )

    # Both live objects have drifted but remain internally consistent.
    current_plant = SimulatedPlantState(
        version=2,
        timestamp="2026-01-01T02:00:00Z",
        pump_status={"PU1": 0, "PU2": 1},
        tank_levels_m={"T1": 4.00, "T2": 2.50},
        valve_status={"V2": 0},
    )

    current_twin = SimulatedTwinState(
        version=2,
        timestamp="2026-01-01T02:00:00Z",
        twin_config_hash=expected_twin.twin_config_hash,
        estimated_pump_status={"PU1": 0, "PU2": 1},
        estimated_tank_levels_m={"T1": 4.01, "T2": 2.49},
        estimated_valve_status={"V2": 0},
    )

    out = verify_and_recover(
        trial_id="T5",
        case_name="both_live_states_drifted",
        snapshot_dir=snap_dir,
        manifest_path=man_dir / "SNAP-05.manifest.json",
        snapshot_id="SNAP-05",
        current_plant=current_plant,
        current_twin=current_twin,
    )

    assert out.integrity_valid is True
    assert out.recovery_status == "RESTORED"
    assert out.state_consistent is True

    # Verify actual plant restoration.
    assert current_plant.version == expected_plant.version
    assert current_plant.pump_status == expected_plant.pump_status
    assert current_plant.tank_levels_m == expected_plant.tank_levels_m
    assert current_plant.valve_status == expected_plant.valve_status

    # Verify actual twin restoration.
    assert current_twin.version == expected_twin.version
    assert current_twin.twin_config_hash == expected_twin.twin_config_hash
    assert current_twin.estimated_pump_status == expected_twin.estimated_pump_status
    assert current_twin.estimated_tank_levels_m == expected_twin.estimated_tank_levels_m
    assert current_twin.estimated_valve_status == expected_twin.estimated_valve_status